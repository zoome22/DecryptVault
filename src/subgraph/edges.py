"""Recover name-wrapper, callback-argument and DI-injection edges; build the call site map."""

import bisect
import re
from collections import defaultdict

from .crossmodule import _JS_ID
from .sources import (
    _balanced_body,
    _build_function_range_index,
    _compile_cached,
    _file_texts,
    _find_enclosing_function,
    _function_start_index,
    _position_helpers,
    parse_func_location,
)
from .trace import extract_call_args, get_callsite_snippet

# Two kinds of calls Jelly misses, recovered from source syntax. Existing edges are not re-added.
#
#   name wrapper    esbuild's H = (a, b) => D(a, "name", {…}) (D = Object.defineProperty) returns its
#                   first argument, so with V = H(<function literal>, "…"), V(…) calls that function.
#                   Jelly doesn't follow defineProperty's return value. Linked only when V is assigned
#                   once in the file and never rebound.
#   callback arg    A function literal with no caller that is an argument to another call
#                   (f(…, x => …)) gets an edge from the function making that call.

_NAME_HELPER_RE = re.compile(
    r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*\(\s*(' + _JS_ID + r')\s*,\s*' + _JS_ID
    + r'\s*\)\s*=>\s*(' + _JS_ID + r')\(\s*\2\s*,\s*["\']name["\']')
_CALLBACK_HEAD_RE = re.compile(
    r'(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|' + _JS_ID + r'\s*=>)')
_NOT_CALLEE = {"if", "for", "while", "switch", "catch", "function", "return", "typeof",
               "await", "yield", "new", "in", "of", "do", "else", "case", "void", "delete"}
_PARAM_LIST_RE = re.compile(r'\(([^()]{0,300})\)\s*(?:=>|\{)')
_CALLBACK_BACKSCAN = 4000   # max chars to scan back from a callback for the opening paren
_BRACKET_RE = re.compile(r'[()\[\]{}]')


class _NewEdgeSink:
    """Collects new edges and their call site records, skipping ones Jelly already has or we already added."""

    def __init__(self, rc, callee_of):
        self.rc, self.callee_of = rc, callee_of
        self.edges, self.records = set(), []
        self.counts = defaultdict(int)

    def add(self, caller, callee, name, fidx, off, etype):
        caller, callee = str(caller or ""), str(callee)
        if not caller or caller == callee or callee in self.callee_of.get(caller, ()) \
                or (caller, callee) in self.edges:
            return
        row, col1 = self.rc(fidx, off)
        col0 = col1 - 1
        self.edges.add((caller, callee))
        self.counts[etype] += 1
        self.records.append({"caller": caller, "callee": callee, "edge_type": etype, "method": name,
                             "location": f"{fidx}:{row}:{col0}:{row}:{col0 + len(name)}"})


def _name_helpers(text):
    """Names H where H = (a, b) => D(a, "name", …) and D = Object.defineProperty."""
    helpers = set()
    for m in _NAME_HELPER_RE.finditer(text):
        if re.search(r'(?<![\w$.])' + re.escape(m.group(3)) + r'\s*=\s*Object\.defineProperty\b', text):
            helpers.add(m.group(1))
    return helpers


def _helper_bound_names(fidx, text, helpers, fid_starting_at):
    """V -> {fid} from V = H(<function literal>, …). Only names bound to exactly one function."""
    hx = "|".join(re.escape(h) for h in sorted(helpers, key=len, reverse=True))
    bound = defaultdict(set)
    for m in re.finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*(?:' + hx + r')\(\s*', text):
        if _CALLBACK_HEAD_RE.match(text, m.end()):
            fid = fid_starting_at(fidx, m.end())
            if fid:
                bound[m.group(1)].add(fid)
    return {n: f for n, f in bound.items() if len(f) == 1}


def _bound_name_usage(text, bound):
    """One pass over the file: assignment count and call offsets per name, plus names rebound
    by a function declaration or parameter."""
    n_assign, calls, rebound = defaultdict(int), defaultdict(list), set()
    for m in re.finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*(=(?![=>])|\()', text):
        name = m.group(1)
        if name in bound:
            if m.group(2) == "(":
                calls[name].append(m.start())
            else:
                n_assign[name] += 1
    for m in re.finditer(r'function\s*\*?\s*(' + _JS_ID + r')\s*\(', text):
        if m.group(1) in bound:
            rebound.add(m.group(1))
    for pm in _PARAM_LIST_RE.finditer(text):
        rebound.update(n for n in re.findall(_JS_ID, pm.group(1)) if n in bound)
    for m in re.finditer(r'(?<![\w$])(' + _JS_ID + r')\s*=>', text):
        if m.group(1) in bound:
            rebound.add(m.group(1))
    return n_assign, calls, rebound


def _name_wrapper_edges(fidx, text, sink, fid_starting_at, enclosing):
    """Edge from the function enclosing V(…) to the literal bound to V. Returns the file's helper names."""
    helpers = _name_helpers(text)
    if not helpers:
        return helpers
    bound = _helper_bound_names(fidx, text, helpers, fid_starting_at)
    if not bound:
        return helpers
    n_assign, calls, rebound = _bound_name_usage(text, bound)
    for name, fids in bound.items():
        if n_assign[name] != 1 or name in rebound:
            continue
        target = next(iter(fids))
        for pos in calls[name]:
            sink.add(enclosing(fidx, pos), target, name, fidx, pos, "name_wrapper_call")
    return helpers


def _argument_list_open(text, s, j):
    """Offset of the '(' opening the argument list holding the callback (starts at s, previous
    non-space char at j), or -1. Walks bracket positions backwards since a per-char loop is slow on
    large bundles."""
    if text[j] == "(":
        return j
    depth, k = 0, -1
    lo = max(0, s - _CALLBACK_BACKSCAN)
    for pos in reversed([m.start() for m in _BRACKET_RE.finditer(text, lo, j)]):
        ch = text[pos]
        if ch in ")]}":
            depth += 1
        elif depth == 0:
            k = pos
            break
        else:
            depth -= 1
    return k


def _callee_before(text, k, helpers):
    """(name, offset) of the callee before '(' at k. If it isn't an identifier, the ')' or ']'
    itself. None if it's not a call we link."""
    e = k - 1
    while e >= 0 and text[e].isspace():
        e -= 1
    if e < 0:
        return None
    if text[e] in ")]":
        return text[e], k
    nm = re.search(_JS_ID + r'$', text[max(0, e - 80):e + 1])
    if not nm or nm.group(0) in _NOT_CALLEE or nm.group(0) in helpers:
        return None
    name = nm.group(0)
    before = text[max(0, e - len(name) - 12):e - len(name) + 1]
    if re.search(r'function\s*\*?\s*$', before):
        return None
    return name, e - len(name) + 1


def _callback_argument_edges(functions, caller_of, texts, off_of, enclosing, helpers_by_file, sink):
    """Caller-less function literal passed as an argument: edge from the function making the call."""
    for fid, loc_str in functions.items():
        fid = str(fid)
        if caller_of.get(fid):
            continue
        loc = parse_func_location(loc_str)
        if not loc or loc["file_idx"] not in texts:
            continue
        fidx = loc["file_idx"]
        text = texts[fidx][0]
        s = off_of(fidx, loc["start_row"], loc["start_col"])
        if not _CALLBACK_HEAD_RE.match(text, s):
            continue
        j = s - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0 or text[j] not in "(,":
            continue
        k = _argument_list_open(text, s, j)
        if k < 0 or text[k] != "(":
            continue
        callee = _callee_before(text, k, helpers_by_file.get(fidx, ()))
        if callee is None:
            continue
        name, off = callee
        sink.add(enclosing(fidx, k), fid, name, fidx, off, "callback_argument")


def build_helper_callback_edges(jelly, sources, caller_of, callee_of):
    """Name-wrapper and callback-argument edges. Returns (edge set, records)."""
    functions = jelly.get("functions", {})
    range_index = _build_function_range_index(jelly)
    fn_index = _function_start_index(jelly)
    texts = _file_texts(sources, trailing_row=False)
    rc, off_of, enclosing, fid_starting_at = _position_helpers(texts, jelly, range_index, fn_index)
    sink = _NewEdgeSink(rc, callee_of)

    helpers_by_file = {}
    for fidx, (text, _) in texts.items():
        helpers_by_file[fidx] = _name_wrapper_edges(fidx, text, sink, fid_starting_at, enclosing)
    _callback_argument_edges(functions, caller_of, texts, off_of, enclosing, helpers_by_file, sink)

    print(f"    [*] wrapper/callback sites {dict(sink.counts)} -> {len(sink.edges)} edges")
    return sink.edges, sink.records


# DI property injection. The decorator helper call H([inject(Svc)], Target.prototype, "prop", 2) puts
# an Svc instance on this.prop at runtime. Jelly misses it, so this.prop.m(…) -> Svc.m has no edge.
# Linked only when Svc resolves to a class with a method of that name. Token and constructor
# injection are not handled.
_DI_PROP_DECL_RE = re.compile(
    r'\(\[([^\[\]]{1,300})\]\s*,\s*(' + _JS_ID + r')\.prototype\s*,\s*"(' + _JS_ID + r')"\s*,'
    r'\s*(?:\d+|void 0|null|undefined)\s*\)')
_DI_INJECT_ITEM_RE = re.compile(r'(' + _JS_ID + r')\(\s*(' + _JS_ID + r')\s*\)')
_DI_CLASS_DEF_RE = re.compile(
    r'(?:\bclass\s+(' + _JS_ID + r')|(?<![\w$.])(' + _JS_ID + r')\s*=\s*class\b(?:\s+' + _JS_ID + r')?)'
    r'(?:\s+extends\b[^{]{0,200})?\s*\{')
_DI_METHOD_NAME_RE = re.compile(
    r'\s*(?:static\s+)?(?:async\s+)?(?:get\s+|set\s+)?\*?\s*(' + _JS_ID + r')\s*\(')
_DI_CLASS_BODY_LIMIT = 2_000_000


def _balanced_close(text, open_idx, limit):
    """Offset of the '}' matching the '{' at open_idx, or None."""
    body = _balanced_body(text, open_idx, limit=limit)
    return None if body is None else open_idx + 1 + len(body)


class _DIClassIndex:
    """Per-file class definitions, body spans and top-level methods (name -> Jelly fid)."""

    def __init__(self, fidx, text, fn_index, rc, off_of):
        self.fidx, self.text = fidx, text
        self.fn_index, self.rc, self.off_of = fn_index, rc, off_of
        self.class_defs = defaultdict(list)          # name -> [offset of opening '{']
        for m in _DI_CLASS_DEF_RE.finditer(text):
            self.class_defs[m.group(1) or m.group(2)].append(m.end() - 1)
        self._span_cache, self._method_cache = {}, {}

    def class_span(self, open_idx):
        if open_idx not in self._span_cache:
            close = _balanced_close(self.text, open_idx, _DI_CLASS_BODY_LIMIT)
            self._span_cache[open_idx] = (open_idx, close) if close else None
        return self._span_cache[open_idx]

    def pick_def(self, name, at, preceding_only):
        opens = self.class_defs.get(name) or []
        before = [o for o in opens if o < at]
        if before:
            return before[-1]
        return None if preceding_only or not opens else min(opens, key=lambda o: abs(o - at))

    def class_methods(self, open_idx):
        """Top-level method name -> Jelly fid for the class body."""
        if open_idx in self._method_cache:
            return self._method_cache[open_idx]
        fidx, text = self.fidx, self.text
        out = {}
        span = self.class_span(open_idx)
        idx = self.fn_index.get(fidx)
        if span and idx:
            keys, items = idx
            lo = bisect.bisect_left(keys, self.rc(fidx, span[0]))
            hi = bisect.bisect_right(keys, self.rc(fidx, span[1]))
            top_end = -1
            for srow, scol, erow, ecol, fid in items[lo:hi]:
                s_off, e_off = self.off_of(fidx, srow, scol), self.off_of(fidx, erow, ecol)
                # skip nested functions. Jelly end columns are exclusive, so adjacent methods have end == start.
                if s_off < top_end:
                    continue
                top_end = e_off
                nm = _DI_METHOD_NAME_RE.match(text, s_off)
                if nm and nm.group(1) not in ("function", "constructor"):
                    out.setdefault(nm.group(1), fid)
        self._method_cache[open_idx] = out
        return out


def _di_file_edges(fidx, text, decls, classes, enclosing, sink):
    """For each injection decl, link this.prop.m(…) in the target class body to Svc's method m."""
    for d in decls:
        target, prop = d.group(2), d.group(3)
        t_open = classes.pick_def(target, d.start(), preceding_only=True)
        t_span = classes.class_span(t_open) if t_open is not None else None
        if not t_span:
            continue
        call_re = _compile_cached(r'this\s*\.\s*' + re.escape(prop) + r'\s*(?:\?\.|\.)\s*(' + _JS_ID + r')\s*\(')
        calls = [(cm.group(1), cm.start(1)) for cm in call_re.finditer(text, t_span[0], t_span[1])]
        if not calls:
            continue
        for item in _DI_INJECT_ITEM_RE.finditer(d.group(1)):
            svc = item.group(2)
            s_open = classes.pick_def(svc, d.start(), preceding_only=False)
            methods = classes.class_methods(s_open) if s_open is not None else {}
            for name, off in calls:
                callee = methods.get(name)
                if callee:
                    sink.add(enclosing(fidx, off), callee, name, fidx, off, "di_property_injection")


def build_di_injection_edges(jelly, sources, caller_of, callee_of):
    """this.prop.m(…) -> Svc.m edges from DI property injection. Returns (edge set, records)."""
    range_index = _build_function_range_index(jelly)
    fn_index = _function_start_index(jelly)
    texts = _file_texts(sources, trailing_row=True)
    rc, off_of, enclosing, _ = _position_helpers(texts, jelly, range_index, fn_index)
    sink = _NewEdgeSink(rc, callee_of)

    for fidx, (text, _) in texts.items():
        decls = list(_DI_PROP_DECL_RE.finditer(text))
        if not decls:
            continue
        classes = _DIClassIndex(fidx, text, fn_index, rc, off_of)
        _di_file_edges(fidx, text, decls, classes, enclosing, sink)

    print(f"    [*] DI injection sites {dict(sink.counts)} -> {len(sink.edges)} edges")
    return sink.edges, sink.records


def _callsite_code_and_args(location, sources, method_hint=None):
    snippet, snippet_start = get_callsite_snippet(location, sources)
    if not snippet:
        return "", []
    loc = parse_func_location(location)
    if not loc:
        return "", []
    call_col = loc["start_col"]
    if method_hint:
        marker = f".{method_hint}("
        relative = snippet.find(marker, max(0, call_col - snippet_start - 20))
        if relative >= 0:
            call_col = snippet_start + relative + 1
    args = extract_call_args(snippet, call_col, snippet_start)
    compact = " ".join(snippet.split())
    return compact[:600], args


# output keeps only 20 per callee, so stop collecting early for hot callees
_MAX_SITES_PER_CALLEE = 40


def build_call_site_map(jelly, sources, cross_records=None, relevant_fids=None):
    calls    = jelly.get("calls", {})
    call2fun = jelly.get("call2fun", [])
    cid2func = {str(p[0]): str(p[1]) for p in call2fun if len(p) >= 2}
    cid2loc  = {str(k): v for k, v in calls.items()}
    by_callee = defaultdict(list)
    by_edge = defaultdict(list)
    range_index = _build_function_range_index(jelly)
    relevant_fids = set(relevant_fids or [])
    for cid, loc in cid2loc.items():
        callee = cid2func.get(cid)
        if callee is None or (relevant_fids and callee not in relevant_fids):
            continue
        if len(by_callee[callee]) >= _MAX_SITES_PER_CALLEE:
            continue
        caller = _find_enclosing_function(loc, jelly, range_index)
        code, args = _callsite_code_and_args(loc, sources)
        record = {
            "call_id": cid,
            "caller": caller,
            "callee": callee,
            "edge_type": "jelly_resolved",
            "location": loc,
            "code": code,
            "arguments": args,
        }
        by_callee[callee].append(record)
        if caller:
            by_edge[f"{caller}->{callee}"].append(record)

    for raw in cross_records or []:
        record = dict(raw)
        if relevant_fids and record.get("callee") not in relevant_fids:
            continue
        record["code"], record["arguments"] = _callsite_code_and_args(
            record.get("location", ""), sources, record.get("method"))
        by_callee[record["callee"]].append(record)
        by_edge[f'{record["caller"]}->{record["callee"]}'].append(record)

    return {"by_callee": dict(by_callee), "by_edge": dict(by_edge)}
