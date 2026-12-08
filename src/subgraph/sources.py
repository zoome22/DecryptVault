"""Jelly JSON, 소스 로딩, 위치 문자열 해석, 함수 범위 인덱스와 텍스트 헬퍼."""

import bisect
import contextlib
import functools
import json
import re
import sys
from collections import defaultdict
from pathlib import Path


def load_jelly(path):
    print(f"[*] 젤리 JSON 로딩: {path}")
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
                # Jelly 열 번호는 UTF-16 단위다. BMP 밖 문자를 두 글자로 넓혀 파이썬 오프셋과 맞춘다.
                text  = _ASTRAL_RE.sub("��", text)
                lines = text.splitlines()
                is_bundle = any(len(line) > 100000 for line in lines)
                sources[idx] = {"lines": lines, "text": text, "is_bundle": is_bundle}
                print(f"    [ok] [{idx}] {rel_path} ({len(lines)} lines, {'BUNDLE' if is_bundle else 'normal'})")
            except Exception as e:
                print(f"    [!!] [{idx}] {rel_path} 읽기 실패: {e}")
        else:
            print(f"    [--] [{idx}] {rel_path} 파일 없음")
    return sources


def load_inputs(jelly_path, src_dir):
    """Jelly JSON 과 소스를 함께 읽는다. 진행 출력은 호출측 stdout(MCP stdio)을 피해 stderr 로 보낸다."""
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
    """함수의 소스를 start_row/col ~ end_row/col 로 잘라낸다(여러 줄에 걸친 함수는 그 줄 전체)."""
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
    """re 내부 캐시(512개)를 넘는 번들에서도 같은 패턴을 다시 컴파일하지 않게 한다."""
    return re.compile(pattern)


def _file_texts(sources, trailing_row):
    """파일별 (텍스트, 줄 시작 오프셋). trailing_row 는 Jelly 가 함수 끝을 마지막 개행 뒤 행으로
    줄 때를 위해 그 행의 시작도 넣는다."""
    return {fidx: ("\n".join(src["lines"]), _line_starts(src["lines"], trailing_row))
            for fidx, src in sources.items()}


def _balanced_body(text, open_idx, limit=20000):
    """text[open_idx] 의 '{' 와 짝이 맞는 중괄호 안쪽 문자열. 못 닫으면 None."""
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
    """객체 리터럴 안쪽을 최상위 콤마로 나눈다. (조각, 시작 오프셋) 목록."""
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


# 감싸는 함수를 찾을 때 시작 위치 정렬 배열을 거꾸로 훑는 상한. 함수 범위는 중첩 구조라
# 가장 안쪽 함수는 호출 지점 바로 앞에서 시작한 것들 가운데 있다.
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
    # 한 줄짜리 번들은 함수 수만 개가 한 행 버킷에 몰리므로 bisect 용 키 배열을 둔다.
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
    """Jelly 위치 call_loc 를 감싸는 가장 작은 함수의 id."""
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
        # 한 줄짜리 함수는 같은 행에서 끝나는 호출만 감쌀 수 있다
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


# minify 단문자 변수는 파일 전체에서 유일하지 않지만, Jelly 함수 범위로 스코프 체인을
# 복원하면 가장 가까운 스코프의 선언으로 풀 수 있다.
def _containing_functions(target_loc_str, range_index, exclude_fid=None, cap=12):
    """target_loc_str 를 감싸는 함수들을 안쪽부터(렉시컬 스코프 체인 순서) 돌려준다."""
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
    """함수 span 안의 offset 을 파일 기준 길이 0 loc_str 로 바꾼다(_extract_func_span 규약, 1-based 열).
    nl_positions(span_text 의 개행 위치)를 주면 거대 span 에서 bisect 로 찾는다."""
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
    """파일별 함수 시작 위치 인덱스: fidx → (keys[(row,col)], items[(row,col,erow,ecol,fid)])."""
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


_FUNC_START_TOL = 7   # 선언 위치와 Jelly 함수 시작 열의 허용 차("async " 접두 등)


def _position_helpers(texts, jelly, range_index, fn_index):
    """파일 오프셋 ↔ (row, col) 변환과 함수 조회. 모듈, 콜백, DI 간선 복원이 같이 쓴다."""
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
