"""Jelly JSON and source loading, location strings, function range index, text helpers."""

import bisect
import contextlib
import functools
import json
import re
import sys
from collections import defaultdict
from pathlib import Path


def load_jelly(path):
    print(f"[*] loading Jelly JSON: {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    print(f"    files     : {len(data.get('files', []))}")
    print(f"    functions : {len(data.get('functions', {}))}")
    print(f"    fun2fun   : {len(data.get('fun2fun', []))}")
    return data


_ASTRAL_RE = re.compile("[\U00010000-\U0010FFFF]")


def load_sources(src_dir, file_list):
    src_path = Path(src_dir)
    sources = {}
    for idx, rel_path in enumerate(file_list):
        candidate = src_path / rel_path
        if candidate.exists():
            try:
                text  = candidate.read_text(encoding="utf-8", errors="replace")
                # Jelly columns count UTF-16 units. Widen non-BMP chars to two so Python offsets line up.
                text  = _ASTRAL_RE.sub("��", text)
                lines = text.splitlines()
                is_bundle = any(len(line) > 100000 for line in lines)
                sources[idx] = {"lines": lines, "text": text, "is_bundle": is_bundle}
                print(f"    [ok] [{idx}] {rel_path} ({len(lines)} lines, {'BUNDLE' if is_bundle else 'normal'})")
            except Exception as e:
                print(f"    [!!] [{idx}] {rel_path} unreadable: {e}")
        else:
            print(f"    [--] [{idx}] {rel_path} missing")
    return sources


def load_inputs(jelly_path, src_dir):
    """Progress output goes to stderr so it stays off the caller's stdout (MCP stdio)."""
    with contextlib.redirect_stdout(sys.stderr):
        data = load_jelly(str(jelly_path))
        return data, load_sources(str(src_dir or "."), data.get("files", []))


@functools.lru_cache(maxsize=131072)
def parse_func_location(loc_str):
    parts = loc_str.split(":")
    if len(parts) != 5:
        return None
    try:
        return {
            "file_idx":  int(parts[0]),
            "start_row": int(parts[1]),
            "start_col": int(parts[2]),
            "end_row":   int(parts[3]),
            "end_col":   int(parts[4]),
        }
    except ValueError:
        return None


def format_location(loc_str, file_list):
    parts = loc_str.split(":")
    if len(parts) < 2:
        return loc_str
    try:
        fidx  = int(parts[0])
        row   = parts[1]
        fname = file_list[fidx] if fidx < len(file_list) else f"file[{fidx}]"
        return f"{fname}:{row}"
    except (ValueError, IndexError):
        return loc_str


def _extract_func_span(lines, loc):
    sr = loc["start_row"] - 1
    if sr < 0 or sr >= len(lines):
        return ""
    if loc["start_row"] == loc["end_row"]:
        line = lines[sr]
        return line[max(0, loc["start_col"] - 1):min(len(line), loc["end_col"])]
    er = min(len(lines), loc["end_row"])
    chunk = lines[sr:er]
    if not chunk:
        return ""
    first = chunk[0][max(0, loc["start_col"] - 1):]
    if len(chunk) == 1:
        return first
    last = chunk[-1][:loc["end_col"]]
    return "\n".join([first, *chunk[1:-1], last])


def get_source(loc_str, sources):
    loc = parse_func_location(loc_str)
    if not loc:
        return ""
    fidx = loc["file_idx"]
    if fidx not in sources:
        return ""
    return _extract_func_span(sources[fidx]["lines"], loc)


def _line_starts(lines, trailing_row=False):
    starts, acc = [], 0
    for ln in lines:
        starts.append(acc)
        acc += len(ln) + 1
    if trailing_row:
        starts.append(acc)
    return starts


def _cached_file_text(fidx, sources, cache):
    tkey = f"__text__{fidx}"
    text = cache.get(tkey)
    if text is None:
        text = "\n".join(sources[fidx].get("lines", []))
        cache[tkey] = text
    return text


def _func_source_cached(fid, jelly, sources, cache):
    if fid in cache:
        return cache[fid]
    loc = jelly.get("functions", {}).get(str(fid))
    src = get_source(loc, sources) if loc else ""
    cache[fid] = src
    return src


@functools.lru_cache(maxsize=None)
def _compile_cached(pattern):
    """Unbounded cache. Big bundles overflow re's internal 512-entry cache."""
    return re.compile(pattern)


def _file_texts(sources, trailing_row):
    """{fidx: (text, line start offsets)}.

    trailing_row adds the start of the row after the last newline, since Jelly sometimes ends a function there.
    """
    return {fidx: ("\n".join(src["lines"]), _line_starts(src["lines"], trailing_row))
            for fidx, src in sources.items()}


def _balanced_body(text, open_idx, limit=20000):
    """Body between the '{' at text[open_idx] and its matching '}'. None if unclosed within limit."""
    depth, quote, esc = 0, None, False
    end = min(len(text), open_idx + limit)
    for i in range(open_idx, end):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return None


def _split_top_level(body):
    """Split on top-level commas. Returns [(piece, start offset)]."""
    out, depth, quote, esc, start = [], 0, None, False, 0
    for i, ch in enumerate(body):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((body[start:i], start))
            start = i + 1
    out.append((body[start:], start))
    return out


# Max entries to walk back through the start-sorted array when looking for an enclosing function.
# Function ranges nest, so the innermost one starts shortly before the call site.
_ENCLOSING_SCAN_CAP = 600


def _build_function_range_index(jelly):
    by_file_row = defaultdict(list)
    multiline_by_file = defaultdict(list)
    for fid, func_loc in jelly.get("functions", {}).items():
        func = parse_func_location(func_loc)
        if not func:
            continue
        if func["start_row"] == func["end_row"]:
            by_file_row[(func["file_idx"], func["start_row"])].append(
                (func["start_col"], func["end_col"], int(fid), str(fid))
            )
        else:
            multiline_by_file[func["file_idx"]].append(
                (func["start_row"], func["start_col"],
                 func["end_row"], func["end_col"], int(fid), str(fid))
            )
    # Single-line bundles put tens of thousands of functions in one row bucket, hence the bisect keys.
    by_file_row_sorted = {}
    for key, items in by_file_row.items():
        items.sort(key=lambda it: it[0])
        by_file_row_sorted[key] = ([it[0] for it in items], items)
    multiline_sorted = {}
    for fidx, funcs in multiline_by_file.items():
        funcs.sort(key=lambda f: (f[0], f[1]))
        keys = [(f[0], f[1]) for f in funcs]
        multiline_sorted[fidx] = (keys, funcs)
    return by_file_row_sorted, multiline_sorted


def _find_enclosing_function(call_loc, jelly, range_index=None):
    """id of the smallest function containing call_loc."""
    call = parse_func_location(call_loc)
    if not call:
        return None
    if range_index is None:
        range_index = _build_function_range_index(jelly)
    by_file_row, multiline_sorted = range_index
    candidates = []

    row_entry = by_file_row.get((call["file_idx"], call["start_row"]))
    if row_entry:
        cols, items = row_entry
        # A single-line function can only contain calls that end on the same row
        if call["end_row"] <= call["start_row"]:
            i = bisect.bisect_right(cols, call["start_col"]) - 1
            scanned = 0
            while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
                start_col, end_col, fid_num, fid = items[i]
                if end_col >= call["end_col"]:
                    candidates.append((0, end_col - start_col, fid_num, fid))
                i -= 1
                scanned += 1

    keys_funcs = multiline_sorted.get(call["file_idx"])
    if keys_funcs:
        keys, funcs = keys_funcs
        i = bisect.bisect_right(keys, (call["start_row"], call["start_col"])) - 1
        scanned = 0
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sr, sc, er, ec, fid_num, fid = funcs[i]
            ends_after = (er > call["end_row"]) or (er == call["end_row"] and ec >= call["end_col"])
            if ends_after:
                candidates.append((er - sr, ec, fid_num, fid))
            i -= 1
            scanned += 1

    return min(candidates)[3] if candidates else None


# Minified one-letter names aren't unique per file, but rebuilding the scope chain from Jelly's
# function ranges lets us resolve them to the nearest scope's declaration.
def _containing_functions(target_loc_str, range_index, exclude_fid=None, cap=12):
    """Function ids containing target_loc_str, innermost first (lexical scope chain order)."""
    call = parse_func_location(target_loc_str)
    if not call:
        return []
    by_file_row, multiline_sorted = range_index
    cands = []  # (row_span, col_or_size, fid)
    row_entry = by_file_row.get((call["file_idx"], call["start_row"]))
    if row_entry and call["end_row"] <= call["start_row"]:
        cols, items = row_entry
        hi = bisect.bisect_right(cols, call["start_col"])
        i, scanned = hi - 1, 0
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sc, ec, fnum, fid = items[i]
            if ec >= call["end_col"] and str(fid) != str(exclude_fid):
                cands.append((0, ec - sc, str(fid)))
            i -= 1
            scanned += 1
    keys_funcs = multiline_sorted.get(call["file_idx"])
    if keys_funcs:
        keys, funcs = keys_funcs
        hi = bisect.bisect_right(keys, (call["start_row"], call["start_col"]))
        i, scanned = hi - 1, 0
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sr, sc, er, ec, fnum, fid = funcs[i]
            ends_after = (er > call["end_row"]) or (er == call["end_row"] and ec >= call["end_col"])
            if ends_after and str(fid) != str(exclude_fid):
                cands.append((er - sr, ec, str(fid)))
            i -= 1
            scanned += 1
    cands.sort()
    out, seen = [], set()
    for _, _, fid in cands:
        if fid not in seen:
            seen.add(fid)
            out.append(fid)
        if len(out) >= cap:
            break
    return out


def _span_offset_to_loc(aloc, span_text, offset, nl_positions=None):
    """Map an offset in a function span to a zero-length file loc_str (_extract_func_span layout, 1-based cols).

    Pass nl_positions (newline offsets in span_text) to bisect instead of counting on huge spans.
    """
    if nl_positions is None:
        before = span_text[:offset]
        nl = before.count("\n")
        last = before.rfind("\n")
    else:
        nl = bisect.bisect_left(nl_positions, offset)
        last = nl_positions[nl - 1] if nl > 0 else -1
    if nl == 0:
        row = aloc["start_row"]
        col = aloc["start_col"] + offset
    else:
        row = aloc["start_row"] + nl
        col = offset - (last + 1) + 1
    return f"{aloc['file_idx']}:{row}:{col}:{row}:{col}"


def _function_start_index(jelly):
    """Per-file function start index: fidx -> (keys[(row,col)], items[(row,col,erow,ecol,fid)])."""
    per = defaultdict(list)
    for fid, loc_str in jelly.get("functions", {}).items():
        loc = parse_func_location(loc_str)
        if loc:
            per[loc["file_idx"]].append((loc["start_row"], loc["start_col"],
                                         loc["end_row"], loc["end_col"], str(fid)))
    out = {}
    for fidx, items in per.items():
        items.sort()
        out[fidx] = ([(it[0], it[1]) for it in items], items)
    return out


_FUNC_START_TOL = 7   # allowed gap between declaration and Jelly's function start column ("async " etc.)


def _position_helpers(texts, jelly, range_index, fn_index):
    """Offset <-> (row, col) conversion and function lookup, shared by module, callback and DI edge recovery."""
    def rc(fidx, off):
        starts = texts[fidx][1]
        r = bisect.bisect_right(starts, off) - 1
        return r + 1, off - starts[r] + 1          # 1-based (row, col)

    def off_of(fidx, row, col):
        return texts[fidx][1][row - 1] + col - 1

    def enclosing(fidx, off):
        row, col = rc(fidx, off)
        return _find_enclosing_function(f"{fidx}:{row}:{col}:{row}:{col}", jelly, range_index)

    def fid_starting_near(fidx, off):
        idx = fn_index.get(fidx)
        if not idx:
            return None
        row, col = rc(fidx, off)
        keys, items = idx
        i = bisect.bisect_left(keys, (row, col))
        if i < len(items) and items[i][0] == row and items[i][1] <= col + _FUNC_START_TOL:
            return items[i][4]
        return None

    return rc, off_of, enclosing, fid_starting_near
