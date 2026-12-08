"""번들러(webpack 계열) 모듈 레지스트리를 거치는 호출 간선을 소스 문법으로 복원한다."""

import bisect
import re
from collections import defaultdict

from .sources import (
    _balanced_body,
    _build_function_range_index,
    _compile_cached,
    _file_texts,
    _function_start_index,
    _position_helpers,
    _split_top_level,
    parse_func_location,
)

# 모듈 간 호출 보완. Jelly 는 번들 모듈 레지스트리(숫자·경로 ID require)를 거치는 호출을
# 풀지 못한다. webpack 계열 출력 문법을 모듈 구간 단위로 읽어 그 간선을 복원한다.
# 축약 이름(module·exports·require 자리)은 모듈 머리의 매개변수에서 읽는다.
#
#   모듈 머리   KEY:(m,e,r)=>{ · KEY:((m,e,r)=>{ · KEY:function(m,e,r){ · KEY:m=>{ · KEY(m,e,r){
#               구간은 머리에 이어지는 모듈 함수의 Jelly 범위다. 모듈 밖 코드는 파일별로 한 구간.
#   내보내기   r.d(e,{name:()=>local}) · r.d(e,"name",function(){return local})        (ESM)
#               m.exports={name:local} · e.name=local · e.name=function(){…}
#               Object.defineProperty(e,"name",{…get:function(){return local}})     (CommonJS)
#               값이 alias.name 이면 그 모듈로 따라간다(재내보내기).
#   가져오기   alias=r(KEY) · w=r.n(alias) (w() 가 모듈)
#               모듈 밖에서는 __webpack_require__ 또는 .d/.n/.o/.r 헬퍼가 붙은 이름을 쓴다.
#   호출       alias.name(…) · (0,alias.name)(…) · w().name(…)
#               g().name(…)  (g 가 모듈을 돌려주는 인자 없는 함수일 때)
#               v=new alias.Cls … v.method(…)  (v 를 만든 함수 안에서)   → webpack_instance_method
#
# 메가라인 번들에서 같은 축약 이름이 모듈마다 다른 대상을 가리키므로 별칭·호출은 자기 구간
# (안쪽 모듈 제외) 안에서만 푼다. 같은 KEY 의 정의가 여럿이고 고를 수 없으면 잇지 않는다.

_JS_ID = r'[A-Za-z_$][\w$]*'
_MOD_KEY = r'\d{2,7}|"[^"\\\n]{0,200}[./][^"\\\n]{0,200}"'
_MOD_HEAD_RE = re.compile(
    r'[{,]\s*(?P<key>' + _MOD_KEY + r')\s*(?:'
    r':\s*\(?\s*(?:function\s*)?\(\s*(?P<pa>(?:' + _JS_ID + r'\s*,\s*){0,3}' + _JS_ID + r')?\s*\)\s*(?:=>\s*)?\{'
    r'|:\s*(?P<pb>' + _JS_ID + r')\s*=>\s*\{'
    r'|\(\s*(?P<pc>(?:' + _JS_ID + r'\s*,\s*){0,3}' + _JS_ID + r')?\s*\)\s*\{'
    r')'
)
# 내보내기 값: 지역 이름(local) 또는 다른 모듈의 내보내기(alias.name)
_EXPORT_VALUE = r'(' + _JS_ID + r')(?:\.(' + _JS_ID + r'))?'
_ESM_PAIR_RE = re.compile(
    r'(?:(' + _JS_ID + r')|"([^"]+)")\s*:\s*(?:\(\)\s*=>\s*' + _EXPORT_VALUE
    + r'|function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE + r'\s*;?\s*\})'
)
_FUNC_VALUE_RE = re.compile(r'(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|' + _JS_ID + r'\s*=>)')
_CLASS_METHOD_HEAD_RE = re.compile(r'(?:static\s+)?(?:async\s+)?\*?\s*(' + _JS_ID + r')\s*\(')
_GETTER_RE = re.compile(r'(?:function\s+(' + _JS_ID + r')|(?<![\w$.])(' + _JS_ID + r'))\s*\(\s*\)\s*\{\s*'
                         r'return\s+([^;{}]{1,160}?)\s*;?\s*\}')
_RUNTIME_HELPER_RE = re.compile(r'(?<![\w$.])(' + _JS_ID + r')\.([dnor])\s*=\s*(?:function\b|\(|' + _JS_ID + r'\s*=>)')
_WEBPACK_RUNTIME_REQUIRE = "__webpack_require__"


def _norm_mod_key(raw):
    return raw[1:-1] if raw.startswith('"') else raw.lstrip("0") or "0"


def _subtract_spans(lo, hi, holes):
    """[lo,hi) 에서 holes(정렬된 (s,e))를 뺀 구간 목록."""
    segs, cur = [], lo
    for s, e in holes:
        if e <= cur or s >= hi:
            continue
        if s > cur:
            segs.append((cur, s))
        cur = max(cur, e)
    if cur < hi:
        segs.append((cur, hi))
    return segs


def _finditer(pattern, text, segs, need=None):
    """구간별 정규식 탐색. need(매치에 반드시 들어가는 고정 문자열)가 없는 구간은 건너뛴다."""
    rx = pattern if hasattr(pattern, "finditer") else _compile_cached(pattern)
    for s, e in segs:
        if need is not None and text.find(need, s, e) < 0:
            continue
        yield from rx.finditer(text, s, e)


def _put_export(raw, name, local, prop):
    if prop:
        raw.setdefault(name, ("reexport", local, prop))
    else:
        raw.setdefault(name, ("local", local))


def _alt_of(names):
    return "|".join(re.escape(a) for a in sorted(names, key=len, reverse=True))


def _carve_inner_modules(mods):
    """모듈을 시작 순으로 정렬하고, 안쪽 모듈은 바깥 모듈의 구간(segs)에서 뺀다."""
    mods.sort(key=lambda d: (d["s"], -d["e"]))
    for i, d in enumerate(mods):
        holes, j = [], i + 1
        while j < len(mods) and mods[j]["s"] < d["e"]:
            holes.append((mods[j]["s"], mods[j]["e"]))
            j += 1
        d["segs"] = _subtract_spans(d["s"], d["e"], holes)


def _outside_scope(fidx, text, mods):
    """파일의 모듈 밖 구간. require 이름은 __webpack_require__ 와 .d/.n/.o/.r 헬퍼가 셋 이상 붙은 이름."""
    top = []
    for d in mods:
        if not top or d["s"] >= top[-1][1]:
            top.append((d["s"], d["e"]))
    outside = _subtract_spans(0, len(text), top)
    helpers = defaultdict(set)
    for hm in _RUNTIME_HELPER_RE.finditer(text):
        helpers[hm.group(1)].add(hm.group(2))
    req_names = {_WEBPACK_RUNTIME_REQUIRE} | {n for n, hs in helpers.items() if len(hs) >= 3}
    return {"fidx": fidx, "key": None, "params": [], "s": 0, "e": len(text),
            "segs": outside, "req": sorted(req_names)}


class _CrossModuleResolver:
    """모듈 구간·내보내기·가져오기 표를 만들고 그것으로 모듈 간 호출 간선을 잇는다."""

    def __init__(self, jelly, sources):
        self.functions = jelly.get("functions", {})
        range_index = _build_function_range_index(jelly)
        self.fn_index = _function_start_index(jelly)
        self.texts = _file_texts(sources, trailing_row=True)
        self.rc, self.off_of, self.enclosing, self.fid_starting_near = _position_helpers(
            self.texts, jelly, range_index, self.fn_index)
        self.scopes, self.modules = [], []
        self.by_key = defaultdict(list)
        self._identical, self._resolved, self._class_methods = {}, {}, {}
        self.edges, self.records = set(), []
        self.n_sites = defaultdict(int)

    def func_span(self, fid):
        loc = parse_func_location(self.functions.get(str(fid), ""))
        if not loc or loc["file_idx"] not in self.texts:
            return None
        return (self.off_of(loc["file_idx"], loc["start_row"], loc["start_col"]),
                self.off_of(loc["file_idx"], loc["end_row"], loc["end_col"]))

    # ── 구간 ──

    def _module_function_span(self, fidx, m):
        """머리 안(KEY ~ 본문 '{')에서 시작하는 함수 가운데 가장 바깥 것(모듈 함수)의 구간."""
        best = None
        idx = self.fn_index.get(fidx)
        if idx:
            keys, items = idx
            r0, c0 = self.rc(fidx, m.start("key"))
            r1, c1 = self.rc(fidx, m.end())
            i = bisect.bisect_left(keys, (r0, c0))
            while i < len(items) and (items[i][0], items[i][1]) < (r1, c1):
                sp = self.func_span(items[i][4])
                if sp and (best is None or sp[1] > best[1]):
                    best = sp
                i += 1
        return best

    def _file_modules(self, fidx, text):
        mods = []
        for m in _MOD_HEAD_RE.finditer(text):
            params = m.group("pa") or m.group("pb") or m.group("pc") or ""
            best = self._module_function_span(fidx, m)
            if not best or best[1] <= m.end():
                continue
            mods.append({"fidx": fidx, "key": _norm_mod_key(m.group("key")),
                         "params": [p.strip() for p in params.split(",") if p.strip()],
                         "s": m.end(), "e": best[1]})
        return mods

    def collect_scopes(self):
        """구간: 모듈별 구간과 파일별 모듈 밖 구간."""
        for fidx, (text, _) in self.texts.items():
            mods = self._file_modules(fidx, text)
            _carve_inner_modules(mods)
            self.scopes.extend(mods)
            self.scopes.append(_outside_scope(fidx, text, mods))
        self.modules = [sc for sc in self.scopes if sc["key"] is not None]

    # ── 내보내기·가져오기 ──

    def _esm_exports(self, text, segs, R, E, raw):
        for dm in _finditer(r'(?<![\w$.])' + re.escape(R) + r'\.d\(\s*' + re.escape(E) + r'\s*,\s*\{',
                            text, segs, need=R + ".d("):
            body = _balanced_body(text, dm.end() - 1)
            for pm in _ESM_PAIR_RE.finditer(body or ""):
                _put_export(raw, pm.group(1) or pm.group(2), pm.group(3) or pm.group(5), pm.group(4) or pm.group(6))
        for dm in _finditer(r'(?<![\w$.])' + re.escape(R) + r'\.d\(\s*' + re.escape(E)
                            + r'\s*,\s*"([^"]+)"\s*,\s*function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE,
                            text, segs, need=R + ".d("):
            _put_export(raw, dm.group(1), dm.group(2), dm.group(3))

    def _cjs_object_exports(self, sc, text, segs, M, raw):
        """m.exports = {…} 객체 리터럴."""
        for dm in _finditer(r'(?<![\w$.])' + re.escape(M) + r'\.exports\s*=\s*\{', text, segs,
                            need=M + ".exports"):
            ob = dm.end() - 1
            body = _balanced_body(text, ob)
            for piece, poff in _split_top_level(body or ""):
                km = re.match(r'\s*(?:(' + _JS_ID + r')|"([^"]+)")\s*(:)?\s*', piece)
                if not km:
                    continue
                name = km.group(1) or km.group(2)
                if not km.group(3):                       # {a, b} 단축 표기
                    if km.group(1) and km.end() == len(piece.rstrip()):
                        raw.setdefault(name, ("local", name))
                    continue
                vstart = ob + 1 + poff + km.end()
                rest = piece[km.end():]
                vm = re.match(_EXPORT_VALUE + r'\s*$', rest.strip()) if rest.strip() else None
                if vm:
                    _put_export(raw, name, vm.group(1), vm.group(2))
                elif _FUNC_VALUE_RE.match(rest):
                    fid = self.fid_starting_near(sc["fidx"], vstart)
                    if fid:
                        raw.setdefault(name, ("fid", fid))

    def _cjs_assign_exports(self, sc, text, segs, M, E, raw):
        """e.name = … · m.exports.name = … · Object.defineProperty(e, "name", {get…})."""
        for tgt in (x for x in (E, M + ".exports") if x):
            for am in _finditer(r'(?<![\w$.])' + re.escape(tgt) + r'\.(' + _JS_ID + r')\s*=\s*', text, segs,
                                need=tgt + "."):
                vstart = am.end()
                vm = re.match(_EXPORT_VALUE + r'\s*(?=[,;)}\n]|$)', text[vstart:vstart + 200])
                if vm and vm.group(1) not in ("void", "function", "async", "new", "typeof"):
                    _put_export(raw, am.group(1), vm.group(1), vm.group(2))
                elif _FUNC_VALUE_RE.match(text, vstart):
                    fid = self.fid_starting_near(sc["fidx"], vstart)
                    if fid:
                        raw.setdefault(am.group(1), ("fid", fid))
        if E:
            for dm in _finditer(r'Object\.defineProperty\(\s*' + re.escape(E) + r'\s*,\s*"([^"]+)"\s*,\s*\{'
                                r'[^{}]{0,120}?get\s*:\s*function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE,
                                text, segs, need="Object.defineProperty("):
                _put_export(raw, dm.group(1), dm.group(2), dm.group(3))

    def _collect_exports(self, sc, text, reqs):
        """export name → ("local", name) | ("reexport", alias, name) | ("fid", fid)."""
        segs, params = sc["segs"], sc["params"]
        M = params[0] if len(params) > 0 else None
        E = params[1] if len(params) > 1 else None
        raw = {}
        if sc["key"] is not None and reqs and E:
            self._esm_exports(text, segs, reqs[0], E, raw)
        # ESM 모듈(r.d 표가 있음)은 CommonJS 내보내기를 쓰지 않는다. 안쪽 함수의 같은 축약
        # 이름(t.x=…)을 내보내기로 잘못 읽지 않도록 건너뛴다.
        is_esm = bool(raw)
        if sc["key"] is not None and M and not is_esm:
            self._cjs_object_exports(sc, text, segs, M, raw)
            self._cjs_assign_exports(sc, text, segs, M, E, raw)
        return raw

    def _collect_imports(self, text, segs, reqs):
        """(aliases, interop, getters): 이름 → 모듈 KEY."""
        aliases, interop, getters = {}, {}, {}
        for R in reqs:
            for am in _finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*' + re.escape(R)
                                + r'\(\s*(' + _MOD_KEY + r')\s*\)', text, segs, need=R + "("):
                aliases.setdefault(am.group(1), _norm_mod_key(am.group(2)))
            for im in _finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*' + re.escape(R)
                                + r'\.n\(\s*(' + _JS_ID + r')\s*\)', text, segs, need=R + ".n("):
                if im.group(2) in aliases:
                    interop.setdefault(im.group(1), aliases[im.group(2)])
        if aliases:
            for gm in _finditer(_GETTER_RE, text, segs):
                name = gm.group(1) or gm.group(2)
                if name in ("if", "for", "while", "switch", "catch", "function", "return"):
                    continue
                last = gm.group(3).split("||")[-1].strip()
                vm = re.fullmatch(r'(' + _JS_ID + r')\s*(\(\s*\))?', last)
                if not vm:
                    continue
                if vm.group(2) and vm.group(1) in interop:
                    getters.setdefault(name, interop[vm.group(1)])
                elif not vm.group(2) and vm.group(1) in aliases:
                    getters.setdefault(name, aliases[vm.group(1)])
        return aliases, interop, getters

    def collect_tables(self):
        """모듈별 내보내기, 구간별 가져오기."""
        for sc in self.scopes:
            text = self.texts[sc["fidx"]][0]
            params = sc["params"]
            reqs = sc.get("req") or ([params[2]] if len(params) > 2 else [])
            sc["raw_exports"] = self._collect_exports(sc, text, reqs)
            sc["aliases"], sc["interop"], sc["getters"] = self._collect_imports(text, sc["segs"], reqs)
        for mod in self.modules:
            if mod["raw_exports"]:
                self.by_key[mod["key"]].append(mod)

    # ── 이름 풀기 ──

    def resolve_local(self, mod, name):
        """모듈 구간 안의 선언으로 name 을 (fid, is_class) 로 푼다."""
        text = self.texts[mod["fidx"]][0]
        n = re.escape(name)
        for pat, kind in (
            (r'(?:async\s+)?function\s*\*?\s*' + n + r'\s*\(', "func"),
            (r'(?<![\w$.])' + n + r'\s*=\s*(?=' + _FUNC_VALUE_RE.pattern + r')', "assign"),
            (r'\bclass\s+' + n + r'\b', "class"),
        ):
            for dm in _finditer(pat, text, mod["segs"], need=name):
                at = dm.end() if kind == "assign" else dm.start()
                fid = self.fid_starting_near(mod["fidx"], at)
                if fid:
                    return fid, kind == "class"
        return None, False

    def all_identical(self, defs):
        """정의들이 본문까지 같은 복사본인가(진입점마다 공유 청크를 다시 실은 번들)."""
        k = tuple(id(d) for d in defs)
        if k not in self._identical:
            first = self.texts[defs[0]["fidx"]][0][defs[0]["s"]:defs[0]["e"]]
            self._identical[k] = all(self.texts[d["fidx"]][0][d["s"]:d["e"]] == first for d in defs[1:])
        return self._identical[k]

    def pick(self, key, fidx, at=None):
        """KEY 의 정의 하나. 같은 파일, 같은 줄(메가라인 번들의 청크) 순으로 좁히고,
        그래도 여럿이면 모두 같은 복사본일 때만 첫 것을 쓴다."""
        defs = self.by_key.get(key) or []
        cands = [d for d in defs if d["fidx"] == fidx] or defs
        if len(cands) > 1 and at is not None:
            row = self.rc(fidx, at)[0]
            near = [d for d in cands if d["fidx"] == fidx and self.rc(fidx, d["s"])[0] == row]
            cands = near or cands
        if len(cands) == 1:
            return cands[0]
        if cands and self.all_identical(cands):
            return cands[0]
        return None

    def resolve_export(self, mod, name, depth=0):
        """(fid, is_class), 못 풀면 (None, False). 재내보내기는 4단계까지 따라간다."""
        k = (id(mod), name)
        if k in self._resolved:
            return self._resolved[k]
        self._resolved[k] = (None, False)
        ent = mod["raw_exports"].get(name)
        res = (None, False)
        if ent and ent[0] == "fid":
            res = (ent[1], False)
        elif ent and ent[0] == "local":
            res = self.resolve_local(mod, ent[1])
        elif ent and ent[0] == "reexport" and depth < 4:
            key = mod["aliases"].get(ent[1])
            tgt = self.pick(key, mod["fidx"], mod["s"]) if key else None
            if tgt:
                res = self.resolve_export(tgt, ent[2], depth + 1)
        self._resolved[k] = res
        return res

    def class_methods(self, class_fid):
        if class_fid in self._class_methods:
            return self._class_methods[class_fid]
        methods = {}
        loc = parse_func_location(self.functions.get(str(class_fid), ""))
        if loc and loc["file_idx"] in self.texts:
            fidx = loc["file_idx"]
            text = self.texts[fidx][0]
            keys, items = self.fn_index[fidx]
            i = bisect.bisect_right(keys, (loc["start_row"], loc["start_col"]))
            while i < len(items) and (items[i][0], items[i][1]) <= (loc["end_row"], loc["end_col"]):
                at = self.off_of(fidx, items[i][0], items[i][1])
                mm = _CLASS_METHOD_HEAD_RE.match(text, at, min(len(text), at + 200))
                if mm and mm.group(1) not in ("function", "constructor") and mm.group(1) not in methods:
                    methods[mm.group(1)] = items[i][4]
                i += 1
        self._class_methods[class_fid] = methods
        return methods

    # ── 호출 지점 ──

    def add(self, caller, callee, method, fidx, dot_off, etype):
        if not caller or str(caller) == str(callee):
            return
        row, col1 = self.rc(fidx, dot_off)
        col0 = col1 - 1                      # get_callsite_snippet 은 0-based 열을 쓴다
        self.edges.add((str(caller), str(callee)))
        self.records.append({
            "caller": str(caller), "callee": str(callee), "edge_type": etype, "method": method,
            "location": f"{fidx}:{row}:{col0}:{row}:{col0 + len(method) + 1}",
        })

    def _scope_targets(self, sc):
        """(종류, 이름) → 대상 모듈. 종류는 alias · interop · getter."""
        tgt = {}
        for kind, table in (("alias", sc["aliases"]), ("interop", sc["interop"]), ("getter", sc["getters"])):
            for name, key in table.items():
                mod = self.pick(key, sc["fidx"], sc["s"] if sc["key"] is not None else None)
                if mod is not None:
                    tgt[(kind, name)] = mod
        return tgt

    @staticmethod
    def _call_patterns(names):
        pats = []
        if names["alias"]:
            a = _alt_of(names["alias"])
            pats.append(("alias", r'\(\s*0\s*,\s*(' + a + r')\.(' + _JS_ID + r')\s*\)\s*\('))
            pats.append(("alias", r'(?<![\w$.])(' + a + r')\.(' + _JS_ID + r')\s*\('))
        if names["interop"]:
            a = _alt_of(names["interop"])
            pats.append(("interop", r'(?<![\w$.])(' + a + r')\(\s*\)\.(' + _JS_ID + r')\s*\('))
            pats.append(("interop", r'\(\s*0\s*,\s*(' + a + r')\(\s*\)\.(' + _JS_ID + r')\s*\)\s*\('))
        if names["getter"]:
            a = _alt_of(names["getter"])
            pats.append(("getter", r'(?<![\w$])(' + a + r')\(\s*\)\s*\.\s*(' + _JS_ID + r')\s*\('))
        return pats

    def _scan_export_calls(self, fidx, text, segs, tgt, names):
        for kind, pat in self._call_patterns(names):
            for cm in _finditer(pat, text, segs):
                mod = tgt[(kind, cm.group(1))]
                callee, is_class = self.resolve_export(mod, cm.group(2))
                if not callee or is_class:
                    continue
                self.n_sites[kind] += 1
                dot = text.index(".", cm.end(1), cm.end(2))
                self.add(self.enclosing(fidx, cm.start()), callee, cm.group(2), fidx, dot, "webpack_export_alias")

    def _scan_instance_calls(self, fidx, text, segs, tgt, alias_names):
        """v = new alias.Cls … v.method(…) 를 v 를 만든 함수 안에서 잇는다."""
        new_re = re.compile(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*new\s+(' + _alt_of(alias_names)
                            + r')\.(' + _JS_ID + r')\b')
        for nm in _finditer(new_re, text, segs):
            class_fid, is_class = self.resolve_export(tgt[("alias", nm.group(2))], nm.group(3))
            if not class_fid or not is_class:
                continue
            methods = self.class_methods(class_fid)
            scope = self.enclosing(fidx, nm.start()) if methods else None
            span = self.func_span(scope) if scope else None
            if not span:
                continue
            var_re = re.compile(r'(?<![\w$.])' + re.escape(nm.group(1)) + r'\.(' + _JS_ID + r')\s*\(')
            for vm in var_re.finditer(text, span[0], span[1]):
                callee = methods.get(vm.group(1))
                if not callee:
                    continue
                self.n_sites["instance"] += 1
                self.add(self.enclosing(fidx, vm.start()), callee, vm.group(1), fidx,
                         vm.start() + len(nm.group(1)), "webpack_instance_method")

    def scan_calls(self):
        for sc in self.scopes:
            fidx = sc["fidx"]
            text = self.texts[fidx][0]
            tgt = self._scope_targets(sc)
            if not tgt:
                continue
            names = {k: [n for (kk, n) in tgt if kk == k] for k in ("alias", "interop", "getter")}
            self._scan_export_calls(fidx, text, sc["segs"], tgt, names)
            if names["alias"]:
                self._scan_instance_calls(fidx, text, sc["segs"], tgt, names["alias"])

    def report(self):
        scopes, records = self.scopes, self.records
        n_exports = sum(len(m["raw_exports"]) for m in self.modules)
        n_aliases = sum(len(sc["aliases"]) for sc in scopes)
        print(f"    [*] 모듈 {len(self.modules)}개, 내보내기 {n_exports}개, 가져오기 별칭 {n_aliases}개 "
              f"(상호운용 {sum(len(sc['interop']) for sc in scopes)}, 게터 {sum(len(sc['getters']) for sc in scopes)})")
        n_inst = len({(r["caller"], r["callee"]) for r in records if r["edge_type"] == "webpack_instance_method"})
        print(f"    [*] 모듈 간 호출 지점 {dict(self.n_sites)} → 간선 {len(self.edges)}개 (인스턴스 메서드 {n_inst}개)")


def build_cross_module_edges(jelly, sources):
    """번들러 모듈 간 호출을 소스 문법으로 복원한다. 반환: (edge set, records)."""
    resolver = _CrossModuleResolver(jelly, sources)
    resolver.collect_scopes()
    resolver.collect_tables()
    resolver.scan_calls()
    resolver.report()
    return resolver.edges, resolver.records
