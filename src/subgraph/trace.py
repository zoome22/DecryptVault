"""호출 인자, 지역 선언, 스코프 상수로 값을 역추적하고 노드별 파라미터 맵을 만든다."""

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
    """호출 지점 주변 소스와 그 시작 열. 번들은 인자 문맥을 위해 앞쪽 200열을 함께 자른다."""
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
    """스니펫에서 호출 인자를 뽑는다. 열은 모두 줄 기준이며 스니펫은 snippet_col_start 에서 시작한다."""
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
    """source 안에서 var_name 의 선언값을 리터럴이 나올 때까지 따라간다. 못 찾으면 "?".
    decl_search(pattern, name) 를 주면 첫 패턴의 re.search 를 선언 인덱스 검색으로 대신한다."""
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
    """'3e5' · '1_000' 같은 숫자 문자열을 정수 문자열로. 변환이 안 되면 그대로."""
    try:
        return str(int(float(v)))
    except (ValueError, OverflowError):
        return v


def _normalize_literal(value):
    v = (value or "").strip().strip("\"'")
    return _int_str(v) if re.fullmatch(r"[0-9][0-9_.eE+]*", v) else v


# 호출 인자 값의 provenance:
#   literal      : 인자 자체가 리터럴
#   local        : 호출자 안의 지역 선언(trace_value)
#   interproc    : 호출자의 형식 파라미터 → 상위 호출부 인자로 역추적
#   scope-const  : 감싸는 렉시컬 스코프에 유일하게 선언된 상수
#   module-const : 같은 파일에 유일하게 정의된 상수
#   ?            : 못 풀었음

def _clean_lit(v):
    """숫자, 알고리즘명 같은 리터럴 값이면 정규화해 돌려주고, 코드 조각이나 식별자면 None."""
    if v is None:
        return None
    s = str(v).strip().strip("\"'")
    if not s or s == "?":
        return None
    if re.fullmatch(r'[0-9][0-9a-fx._eE+]*', s):
        return _normalize_literal(s)
    # SHA-256, aes-128-ctr 처럼 구분자나 숫자가 있고 코드 문자가 없는 문자열만 값으로 본다.
    if (re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.\-/+=]{0,39}', s)
            and re.search(r'[-./+= 0-9]', s)
            and not re.search(r'[(){}\[\];]', s)):
        return s
    return None


def _is_noise_crossproc_lit(vl):
    """역추적으로 끌어온 값 중 의미 없는 0 을 거른다. minify 단문자 변수는 0 으로 풀리는 일이 흔하다."""
    return isinstance(vl, str) and re.fullmatch(r'0+(?:\.0+)?', vl.strip()) is not None


def _split_commas_top(s):
    """괄호, 따옴표 안은 건드리지 않고 최상위 콤마로 나눈다."""
    return [part for part, _ in _split_top_level(s)]


def _extract_formal_params(source):
    """함수 머리에서 형식 파라미터 이름을 순서대로 뽑는다. 이름을 못 뽑은 자리는 None."""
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
        part = part.strip().lstrip(".")        # ...rest
        nm = re.match(r'[A-Za-z_$][\w$]*', part)
        params.append(nm.group(0) if nm else None)
    return params


# 선언 위치 인덱스. 이름마다 수십 MB 파일 전체에 선언 패턴을 돌리지 않도록, 파일당 한 번
# 'const|let|var 식별자' 시작 위치를 식별자별로 모아 두고 그 후보에서만 패턴을 match 한다.
# 선언 패턴은 NAME 뒤에 \s*= 가 와야 하므로 후보 집합은 실제 매치 위치를 모두 포함한다.
_DECL_HEAD_RE = re.compile(r'(?=(?:const|let|var)\s+([\w$]+))')
_DECL_NAME_RE = re.compile(r'[\w$]+')

# 쉼표로 이어진 선언 목록(`const a=n(1),i="jwk",s="AES-GCM"`)의 둘째 이후 선언자.
# minify 번들은 상수를 한 선언문에 몰아 쓴다. 앞 선언자의 초기값은 중첩 없는 단순 형태만 건너뛴다.
_DECL_INIT = (r'(?:[\w$.]+\([^()]{0,40}\)|-?[0-9][\w.+-]*|"[^"\n]{0,80}"'
              r"|'[^'\n]{0,80}'|[\w$.]+)")
_DECL_ITEM = r'[\w$]+\s*=\s*' + _DECL_INIT
_DECL_LIST_RE = re.compile(r'(?:const|let|var)\s+' + _DECL_ITEM + r'(?:\s*,\s*' + _DECL_ITEM + r')+')
_DECL_ITEM_NAME_RE = re.compile(r'(?:^|,)\s*(?:(?:const|let|var)\s+)?([\w$]+)\s*=')


def _decl_pattern(name, litlen):
    """`const/let/var` 선언문에서 name 의 리터럴 초기값을 잡는 패턴(선언 목록 중간 포함)."""
    return re.compile(
        r'(?:const|let|var)\s+(?:' + _DECL_ITEM + r'\s*,\s*){0,24}' + re.escape(name) +
        r'\s*=\s*([0-9][0-9a-fx._eE+]*|["\'][^"\']{0,' + str(litlen) + r'}["\'])'
    )


def _file_decl_index(fidx, sources, cache):
    """fidx 파일의 (텍스트, 줄 시작 오프셋, {식별자: [선언 시작 위치...]}). cache 에 둔다."""
    ikey = ("__decl_index__", fidx)
    entry = cache.get(ikey)
    if entry is None:
        text = _cached_file_text(fidx, sources, cache)
        line_starts = _line_starts(sources[fidx].get("lines", []))
        by_name = defaultdict(list)
        for m in _DECL_HEAD_RE.finditer(text):
            by_name[m.group(1)].append(m.start())
        # 선언 목록의 둘째 이후 선언자도 '그 선언문의 시작 위치'로 색인한다.
        for m in _DECL_LIST_RE.finditer(text):
            for nm in _DECL_ITEM_NAME_RE.findall(m.group(0))[1:]:
                by_name[nm].append(m.start())
        for k in by_name:
            by_name[k] = sorted(set(by_name[k]))
        entry = (text, line_starts, by_name)
        cache[ikey] = entry
    return entry


def _indexed_finditer(pat, text, positions, lo=0, hi=None, base=0):
    """pat.finditer(text) 와 같은 매치 목록을 후보 positions 의 [lo, hi) 만 검사해 만든다.
    positions 는 파일 좌표이고 text 는 파일 좌표 base 에서 시작한다."""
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
    """get_source(loc_str) 가 차지하는 파일 구간 [a, b) 와 그 안의 name 선언 후보 위치.
    인덱스를 쓸 수 없으면 None(호출부는 전체 스캔)."""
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
    """func_id 의 파일에서 name 의 리터럴 선언값이 하나뿐일 때 그 값. 한 글자 이름은 믿지 않는다."""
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
    """조상 함수 anc 본문에 직접 선언된 name 을 푼다: ('found', 값) | ('ambiguous', None) | ('skip', None)."""
    # 메가라인 번들에서는 많은 함수가 같은 거대 모듈 래퍼를 조상으로 공유한다
    memo = cache.setdefault("__anc_dv__", {})
    key = (name, str(anc))
    cached = memo.get(key)
    if cached is not None:
        return cached
    res = ("skip", None)
    anc_loc = functions.get(str(anc))
    if anc_loc:
        # 선언 후보가 하나도 없으면 거대 span 을 잘라 보지 않고 바로 skip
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
            bounds = None                  # 좌표가 어긋나면 전체 스캔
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
                    if str(enc) == str(anc):   # 더 안쪽 함수의 선언은 이 스코프가 아니다
                        direct_vals.add(_normalize_literal(m.group(1)))
                if len(direct_vals) == 1:
                    res = ("found", next(iter(direct_vals)))
                elif len(direct_vals) > 1:
                    res = ("ambiguous", None)
    memo[key] = res
    return res


def _scope_const(name, func_id, jelly, sources, range_index, cache, max_levels=8):
    """자유변수 name 을 func_id 를 감싸는 가장 가까운 스코프의 직접 선언 리터럴로 푼다.
    그 스코프에서 값이 둘 이상이면 None."""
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
    """src(func_id 의 소스)에서 선언 패턴 search 를 선언 인덱스로 대신하는 함수를 만든다."""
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
    """name 의 값을 지역 선언 → 파라미터 역추적 → 스코프, 파일 상수 순으로 푼다. (value, provenance)."""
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

    # 형식 파라미터면 호출부의 같은 자리 인자로 거슬러 올라간다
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
        # 파라미터는 같은 이름의 바깥 상수로 풀지 않는다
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
