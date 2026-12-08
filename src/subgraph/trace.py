import bisect
import re
from collections import defaultdict

from .sources import (
    _build_function_range_index,
    _cached_file_text,
    _containing_functions,
    _find_enclosing_function,
    _func_source_cached,
    _line_starts,
    _span_offset_to_loc,
    _split_top_level,
    get_source,
    parse_func_location,
)

_IDENT_RE = re.compile(r'[A-Za-z_$][\w$]*')


def get_callsite_snippet(callsite_loc, sources):
    loc = parse_func_location(callsite_loc)
    if not loc:
        return "", 0
    fidx = loc["file_idx"]
    if fidx not in sources:
        return "", 0
    src = sources[fidx]
    if src["is_bundle"]:
        row = loc["start_row"] - 1
        if row >= len(src["lines"]):
            return "", 0
        line = src["lines"][row]
        cs = max(0, loc["start_col"] - 200)
        ce = min(len(line), loc["end_col"] + 100)
        return line[cs:ce], cs
    lines = src["lines"]
    start = max(0, loc["start_row"] - 3)
    end = min(len(lines), loc["end_row"] + 3)
    return "\n".join(lines[start:end]), 0


def extract_call_args(snippet, call_col_abs, snippet_col_start):
    offset = call_col_abs - snippet_col_start
    if offset < 0 or offset >= len(snippet):
        return []
    sub = snippet[offset:]
    open_pos = sub.find("(")
    if open_pos < 0:
        return []

    args = []
    start = open_pos + 1
    stack = ["("]
    quote = None
    escaped = False
    pairs = {")": "(", "]": "[", "}": "{"}
    for pos in range(start, len(sub)):
        ch = sub[pos]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch in "([{":
            stack.append(ch)
            continue
        if ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return []
            stack.pop()
            if not stack:
                tail = sub[start:pos].strip()
                if tail:
                    args.append(tail)
                return args
            continue
        if ch == "," and len(stack) == 1:
            args.append(sub[start:pos].strip())
            start = pos + 1
    return []


def trace_value(var_name, source, depth=5, decl_search=None):
    if not var_name or depth <= 0:
        return "?"

    if re.fullmatch(r'[\d_e.]+', var_name):
        return _int_str(var_name)

    if re.fullmatch(r'["\'].*["\']', var_name):
        return var_name.strip("\"'")

    patterns = [
        rf'(?:const|let|var)\s+{re.escape(var_name)}\s*=\s*([^,;\n}}]+)',
        rf'{re.escape(var_name)}\s*:\s*([^,;\n}}]+)',
        rf'{re.escape(var_name)}\s*=\s*([^,;\n}}]+)',
    ]
    for i, pat in enumerate(patterns):
        if i == 0 and decl_search is not None:
            m = decl_search(re.compile(pat), var_name)
        else:
            m = re.search(pat, source)
        if m:
            val = m.group(1).strip()
            if re.fullmatch(r'[\d_e.]+', val):
                return _int_str(val)
            if re.fullmatch(r'["\'].*["\']', val):
                return val.strip("\"'")
            if re.fullmatch(r'[a-zA-Z_$][\w$]*', val):
                return trace_value(val, source, depth - 1, decl_search)
            return val

    return "?"


def _int_str(v):
    try:
        return str(int(float(v)))
    except (ValueError, OverflowError):
        return v


def _normalize_literal(value):
    v = (value or "").strip().strip("\"'")
    return _int_str(v) if re.fullmatch(r"[0-9][0-9_.eE+]*", v) else v


def _clean_lit(v):
    if v is None:
        return None
    s = str(v).strip().strip("\"'")
    if not s or s == "?":
        return None
    if re.fullmatch(r'[0-9][0-9a-fx._eE+]*', s):
        return _normalize_literal(s)
    if (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.\-/+=]{0,39}', s)
            and re.search(r'[-./+= 0-9]', s)
            and not re.search(r'[(){}\[\];]', s)):
        return s
    return None


def _is_noise_crossproc_lit(vl):
    return isinstance(vl, str) and re.fullmatch(r'0+(?:\.0+)?', vl.strip()) is not None


def _split_commas_top(s):
    return [part for part, _ in _split_top_level(s)]


def _extract_formal_params(source):
    if not source:
        return []
    s = source.lstrip()
    m = re.match(r'(?:async\s+)?function\s*[A-Za-z_$][\w$]*\s*\(([^)]*)\)', s) \
        or re.match(r'(?:async\s+)?function\s*\(([^)]*)\)', s) \
        or re.match(r'(?:async\s+)?\(([^()]*)\)\s*(?:=>|\{)', s) \
        or re.match(r'(?:async\s+)?(?:static\s+)?(?:get\s+|set\s+)?\*?\s*#?[A-Za-z_$][\w$]*\s*\(([^)]*)\)\s*\{', s)
    if not m:
        m2 = re.match(r'(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>', s)
        return [m2.group(1)] if m2 else []
    raw = m.group(1).strip()
    if not raw:
        return []
    params = []
    for part in _split_commas_top(raw):
        part = part.strip().lstrip(".")
        nm = re.match(r'[A-Za-z_$][\w$]*', part)
        params.append(nm.group(0) if nm else None)
    return params


# Indexed once per file; running the decl pattern per name over a multi-MB bundle is too slow.
_DECL_HEAD_RE = re.compile(r'(?=(?:const|let|var)\s+([\w$]+))')
_DECL_NAME_RE = re.compile(r'[\w$]+')

_DECL_INIT = (r'(?:[\w$.]+\([^()]{0,40}\)|-?[0-9][\w.+-]*|"[^"\n]{0,80}"'
              r"|'[^'\n]{0,80}'|[\w$.]+)")
_DECL_ITEM = r'[\w$]+\s*=\s*' + _DECL_INIT
_DECL_LIST_RE = re.compile(r'(?:const|let|var)\s+' + _DECL_ITEM + r'(?:\s*,\s*' + _DECL_ITEM + r')+')
_DECL_ITEM_NAME_RE = re.compile(r'(?:^|,)\s*(?:(?:const|let|var)\s+)?([\w$]+)\s*=')


def _decl_pattern(name, litlen):
    return re.compile(
        r'(?:const|let|var)\s+(?:' + _DECL_ITEM + r'\s*,\s*){0,24}' + re.escape(name) +
        r'\s*=\s*([0-9][0-9a-fx._eE+]*|["\'][^"\']{0,' + str(litlen) + r'}["\'])'
    )


def _file_decl_index(fidx, sources, cache):
    ikey = ("__decl_index__", fidx)
    entry = cache.get(ikey)
    if entry is None:
        text = _cached_file_text(fidx, sources, cache)
        line_starts = _line_starts(sources[fidx].get("lines", []))
        by_name = defaultdict(list)
        for m in _DECL_HEAD_RE.finditer(text):
            by_name[m.group(1)].append(m.start())
        for m in _DECL_LIST_RE.finditer(text):
            for nm in _DECL_ITEM_NAME_RE.findall(m.group(0))[1:]:
                by_name[nm].append(m.start())
        for k in by_name:
            by_name[k] = sorted(set(by_name[k]))
        entry = (text, line_starts, by_name)
        cache[ikey] = entry
    return entry


def _indexed_finditer(pat, text, positions, lo=0, hi=None, base=0):
    if hi is None:
        hi = base + len(text)
    out = []
    last_end = 0
    i = bisect.bisect_left(positions, lo)
    n = len(positions)
    while i < n:
        p = positions[i]
        if p >= hi:
            break
        rel = p - base
        if rel >= last_end:
            m = pat.match(text, rel)
            if m:
                out.append(m)
                last_end = m.end()
        i += 1
    return out


def _anc_span_bounds(loc_str, name, sources, cache):
    if not _DECL_NAME_RE.fullmatch(name or ""):
        return None
    loc = parse_func_location(loc_str)
    if not loc or loc["file_idx"] not in sources:
        return None
    sc, ec = loc["start_col"], loc["end_col"]
    if sc < 0 or ec < 0:
        return None
    _, line_starts, by_name = _file_decl_index(loc["file_idx"], sources, cache)
    lines = sources[loc["file_idx"]]["lines"]
    sr = loc["start_row"] - 1
    if sr < 0 or sr >= len(lines):
        return None
    x = max(0, sc - 1)
    if loc["start_row"] == loc["end_row"]:
        a = line_starts[sr] + min(x, len(lines[sr]))
        b = max(a, line_starts[sr] + min(len(lines[sr]), ec))
    else:
        er = min(len(lines), loc["end_row"])
        if er <= sr:
            return None
        a = line_starts[sr] + min(x, len(lines[sr]))
        if er - sr == 1:
            b = line_starts[sr] + len(lines[sr])
        else:
            b = line_starts[er - 1] + min(ec, len(lines[er - 1]))
    positions = by_name.get(name, ())
    i = bisect.bisect_left(positions, a)
    j = bisect.bisect_left(positions, b)
    return a, b, positions[i:j]


def _unique_file_const(name, func_id, jelly, sources, cache):
    if not name or len(name) < 2:
        return None
    loc = parse_func_location(jelly.get("functions", {}).get(str(func_id), ""))
    if not loc:
        return None
    fidx = loc["file_idx"]
    fdata = sources.get(fidx)
    if not fdata:
        return None
    memo = cache.setdefault("__ufc_memo__", {})
    mkey = (name, fidx)
    if mkey in memo:
        return memo[mkey]
    pat = _decl_pattern(name, 40)
    if _DECL_NAME_RE.fullmatch(name):
        text, _, by_name = _file_decl_index(fidx, sources, cache)
        raw = [m.group(1) for m in _indexed_finditer(pat, text, by_name.get(name, ()))]
    else:
        raw = pat.findall(_cached_file_text(fidx, sources, cache))
    vals = {_normalize_literal(v) for v in raw}
    result = next(iter(vals)) if len(vals) == 1 else None
    memo[mkey] = result
    return result


def _scope_const_anc_result(name, anc, functions, sources, jelly, range_index, cache):
    memo = cache.setdefault("__anc_dv__", {})
    key = (name, str(anc))
    cached = memo.get(key)
    if cached is not None:
        return cached
    res = ("skip", None)
    anc_loc = functions.get(str(anc))
    if anc_loc:
        bounds = _anc_span_bounds(anc_loc, name, sources, cache)
        if bounds is not None and not bounds[2]:
            memo[key] = res
            return res
        span_cache = cache.setdefault("__anc_span__", {})
        sk = str(anc)
        span = span_cache.get(sk)
        if span is None:
            span = get_source(anc_loc, sources)
            span_cache[sk] = span
        if bounds is not None and len(span) != bounds[1] - bounds[0]:
            bounds = None
        if span and name in span:
            nl_cache = cache.setdefault("__anc_nl__", {})
            nlp = nl_cache.get(sk)
            if nlp is None:
                nlp = []
                i = span.find("\n")
                while i != -1:
                    nlp.append(i)
                    i = span.find("\n", i + 1)
                nl_cache[sk] = nlp
            pat = _decl_pattern(name, 48)
            if bounds is not None:
                a, b, positions = bounds
                matches = _indexed_finditer(pat, span, positions, lo=a, hi=b, base=a)
            else:
                matches = list(pat.finditer(span))
            if matches:
                aloc = parse_func_location(anc_loc)
                direct_vals = set()
                for m in matches:
                    mloc = _span_offset_to_loc(aloc, span, m.start(), nlp)
                    enc = _find_enclosing_function(mloc, jelly, range_index)
                    if str(enc) == str(anc):
                        direct_vals.add(_normalize_literal(m.group(1)))
                if len(direct_vals) == 1:
                    res = ("found", next(iter(direct_vals)))
                elif len(direct_vals) > 1:
                    res = ("ambiguous", None)
    memo[key] = res
    return res


def _scope_const(name, func_id, jelly, sources, range_index, cache, max_levels=8):
    if not name:
        return None
    memo = cache.setdefault("__scope_const_memo__", {})
    mkey = (name, str(func_id))
    if mkey in memo:
        return memo[mkey]
    result = None
    functions = jelly.get("functions", {})
    floc_str = functions.get(str(func_id))
    if floc_str:
        anc_cache = cache.setdefault("__anc_funcs__", {})
        ak = str(func_id)
        ancestors = anc_cache.get(ak)
        if ancestors is None:
            ancestors = _containing_functions(floc_str, range_index, exclude_fid=str(func_id))
            anc_cache[ak] = ancestors
        for anc in ancestors[:max_levels]:
            kind, val = _scope_const_anc_result(name, anc, functions, sources, jelly, range_index, cache)
            if kind != "skip":
                result = val
                break
    memo[mkey] = result
    return result


def _make_decl_search(func_id, src, jelly, sources, cache):
    loc_str = jelly.get("functions", {}).get(str(func_id))

    def search(pat, name):
        bounds = _anc_span_bounds(loc_str, name, sources, cache) if loc_str else None
        if bounds is None or bounds[1] - bounds[0] != len(src):
            return pat.search(src)
        a, _, positions = bounds
        for p in positions:
            m = pat.match(src, p - a)
            if m:
                return m
        return None
    return search


def trace_value_interproc(name, func_id, jelly, sources, call_site_map,
                          node_map, cache, depth=6, visited=None):
    if visited is None:
        visited = set()
    if not name or depth <= 0:
        return ("?", "?")
    key = (name, func_id)
    if key in visited:
        return ("?", "?")
    visited.add(key)

    src = (node_map.get(func_id, {}) or {}).get("source") if node_map else None
    if not src:
        src = _func_source_cached(func_id, jelly, sources, cache)

    local = trace_value(name, src, decl_search=_make_decl_search(func_id, src, jelly, sources, cache))
    if local != "?":
        return (local, "local")

    params = _extract_formal_params(src)
    if name in params:
        k = params.index(name)
        for site in call_site_map.get("by_callee", {}).get(func_id, []):
            caller = site.get("caller")
            args = site.get("arguments", []) or []
            if not caller or k >= len(args):
                continue
            arg = (args[k] or "").strip()
            lit = _clean_lit(arg) if re.fullmatch(r'[\d_e.]+|["\'].*["\']', arg) else None
            if lit is not None and not _is_noise_crossproc_lit(lit):
                return (lit, "interproc")
            if _IDENT_RE.fullmatch(arg):
                val, _ = trace_value_interproc(
                    arg, caller, jelly, sources, call_site_map,
                    node_map, cache, depth - 1, visited)
                vl = _clean_lit(val)
                if vl is not None and not _is_noise_crossproc_lit(vl):
                    return (vl, "interproc")
        return ("?", "?")

    range_index = cache.get("__range_index__")
    if range_index is None:
        range_index = _build_function_range_index(jelly)
        cache["__range_index__"] = range_index
    val = _scope_const(name, func_id, jelly, sources, range_index, cache)
    if val is not None:
        vl = _clean_lit(val)
        if vl is not None and not _is_noise_crossproc_lit(vl):
            return (vl, "scope-const")

    val = _unique_file_const(name, func_id, jelly, sources, cache)
    if val is not None:
        vl = _clean_lit(val)
        if vl is not None and not _is_noise_crossproc_lit(vl):
            return (vl, "module-const")

    return ("?", "?")
