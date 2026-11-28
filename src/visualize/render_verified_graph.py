#!/usr/bin/env python3
"""검증된 복호화 결과를 인터랙티브 함수 그래프로 렌더링한다.

세 가지를 한눈에 보여준다.
  1) 이 지갑의 복호화 알고리즘이 무엇인가  (scheme + 단계 요약 + 저장소 접근)
  2) LLM이 왜 그렇게 해석했는가           (llm_analysis)
  3) 실제 코드는 무엇인가 (XAI)            (선택/증거 함수의 원본 소스 재추출)

좌→우 구조도 그래프 + 옆 탭(요약 / LLM 추론 / 코드). 고정 UI 라벨은 한/영 토글(?lang=ko),
내용(값·파라미터·알고리즘)은 불변. PNG(논문용)는 같은 페이지를 ?paper=1[&lang=ko] 로 캡처한다.
"""
from __future__ import annotations
import argparse, functools, html, json, re, shutil, subprocess, sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[2]  # 프로젝트 루트
for _p in (BASE, BASE / "src"):             # src/ = jelly_subgraph_v2·algorithm 위치
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
# 단계 라벨·색·모양의 단일 출처 = 서브그래프(out/subgraph/demo.html) 범례 vocabulary 그대로.
# 범례 5종: storage(파랑 다이아) · intermediate(회색 사각) · key_derivation(주황 육각)
#          · decrypt(빨강 원) · plaintext(보라 삼각).
ROLE_COLORS = {"storage": "#2980b9", "intermediate": "#3d4260", "key_derivation": "#e67e22",
               "decrypt": "#e74c3c", "plaintext": "#8e44ad"}
ROLE_SHAPES = {"storage": "diamond", "intermediate": "square", "key_derivation": "hexagon",
               "decrypt": "circle", "plaintext": "triangle"}


def subrole(kind: str, is_last: bool) -> str:
    """파이프라인 단계 kind → 서브그래프 역할명(영문). 서브그래프에 역할이 없는 kind
    (orchestrate·codify·중간 verify)는 서브그래프 자신의 디폴트 intermediate 로 떨어진다
    (nodeColor() 가 역할 없을 때 #3d4260 로 떨어지는 것과 동일 — 임의 고정값이 아님).
    verify 는 마지막 단계일 때만 plaintext(복원 종점), 중간이면 intermediate(MAC 검증 등)."""
    if kind == "storage":
        return "storage"
    if kind == "kdf":
        return "key_derivation"
    if kind == "decrypt":
        return "decrypt"
    if kind == "verify":
        return "plaintext" if is_last else "intermediate"
    return "intermediate"  # orchestrate · codify · 그 외


# 고정 UI 문자열의 한/영 쌍. 내용(값·파라미터·키·알고리즘)이 아니라 화면 라벨만 토글한다.
# 역할 표시 라벨: 색/모양 키는 서브그래프 vocabulary(storage/intermediate/…)를 쓰되, intermediate 는
# 메타데이터 파싱 단계라 'parse/파싱'으로 보여준다(나머지는 키 그대로).
ROLE_EN = {"intermediate": "parse"}
ROLE_KO = {"storage": "저장소", "intermediate": "파싱", "verify": "검증", "key_derivation": "키 유도",
           "decrypt": "복호화", "plaintext": "평문"}
I18N = {
    "flowSuffix":   {"en": "decrypt flow", "ko": "복호화 알고리즘"},
    "statusSel":    {"en": "LLM-selected", "ko": "LLM 선택"},
    "tabSum":       {"en": "Summary · Algorithm", "ko": "요약·알고리즘"},
    "tabWhy":       {"en": "LLM reasoning", "ko": "LLM 추론 (왜)"},
    "tabCode":      {"en": "Code (XAI)", "ko": "코드 (XAI)"},
    "algoLabel":    {"en": "Algorithm (expression form)", "ko": "알고리즘 (주석 없는 수식형)"},
    "storageLabel": {"en": "storage", "ko": "저장소"},
    "readValues":   {"en": "read values", "ko": "읽은 값"},
    "codeIntro":    {"en": "Function sources the LLM actually read (XAI). Click one to show its source below.",
                     "ko": "LLM이 실제로 열람한 함수 소스(XAI). 클릭하면 아래 상세에 원본이 표시됩니다."},
    "openDec":      {"en": "Open codified decryptor ↗", "ko": "코드화된 복호화기 열기 ↗"},
    "openSrc":      {"en": "Open all related sources ↗", "ko": "전체 관련 소스 열기 ↗"},
    "toolAll":      {"en": "Show all", "ko": "전체 보기"},
    "toolSel":      {"en": "Selected decrypt", "ko": "선택 복호화"},
    "detailTitle":  {"en": "Select a function node", "ko": "함수 노드를 선택하세요"},
    "detailSub":    {"en": "Click a graph node to see its id, evidence and source.",
                     "ko": "그래프 노드를 클릭하면 id·근거·원본 소스를 볼 수 있습니다."},
    "kvEvidence":   {"en": "evidence", "ko": "근거"},
    "kvFile":       {"en": "file", "ko": "파일"},
    "kvRole":       {"en": "role", "ko": "역할"},
    "kvAuto":       {"en": "auto-extracted", "ko": "자동추출"},
    "origSource":   {"en": "original source", "ko": "원본 소스"},
    "outsidePkg":   {"en": "outside compact package", "ko": "컴팩트 패키지 외"},
    "whySummary":   {"en": "Summary", "ko": "요약"},
    "whyReason":    {"en": "Why this function", "ko": "이 함수를 고른 이유"},
    "whyRecon":     {"en": "Reconstructed flow", "ko": "재구성한 복호화 흐름"},
    "whyRejected":  {"en": "Rejected candidates", "ko": "기각한 후보"},
    "whyUncertain": {"en": "Uncertainty · boundary", "ko": "불확실성·경계"},
    "whyRaw":       {"en": "Selection response (verbatim)", "ko": "선택 응답 원문"},
    "viewSrc":      {"en": "view source", "ko": "소스 보기"},
    "selectedMark": {"en": " · selected", "ko": " · 선택됨"},
    "noNode":       {"en": "An evidence function with no direct graph node. See the full-source window.",
                     "ko": "그래프 단계에 직접 노드가 없는 근거 함수입니다. 전체 소스 창에서 확인하세요."},
    "modalCodify":  {"en": "CODIFY output", "ko": "CODIFY 출력"},
    "modalSrc":     {"en": "Source evidence", "ko": "소스 근거"},
    "modalAllFns":  {"en": "All related functions", "ko": "전체 관련 함수"},
    "close":        {"en": "Close", "ko": "닫기"},
    "selectPrompt": {"en": "Select a function node", "ko": "함수 노드를 선택하세요"},
}

# 결과물에서 뺄 수 있는 부분(기본은 모두 생성). 뺀 부분은 화면에서 숨기는 게 아니라 html 에 싣지 않는다.
EXCLUDABLE = {
    "algorithm": "요약·알고리즘 탭(수식형 알고리즘·단계·저장소 줄)과 PNG 의 알고리즘",
    "reasoning": "LLM 추론 탭(선택 응답 원문 포함)",
    "selection_response": "LLM 추론 탭의 선택 응답 원문만",
    "code": "코드(XAI) 탭과 노드 상세의 원본 소스(복호화기·전체 관련 소스 포함)",
    "decryptor": "코드화된 복호화기 소스만",
    "png": "PNG(영·한) 모두",
    "png_en": "영문 PNG",
    "png_ko": "한글 PNG",
}


def parse_exclude(value) -> list[str]:
    """'a,b' 문자열이나 목록을 검증된 제외 목록으로 바꾼다. 모르는 이름은 거부한다."""
    items = value.split(",") if isinstance(value, str) else list(value or [])
    out = [str(x).strip() for x in items if str(x).strip()]
    bad = [x for x in out if x not in EXCLUDABLE]
    if bad:
        raise ValueError(f"unknown exclude {bad}; allowed: {', '.join(EXCLUDABLE)}")
    return list(dict.fromkeys(out))


@functools.lru_cache(maxsize=None)
def beautify(code):
    """jsbeautifier가 있으면 예쁘게, 없으면 원본 소스를 그대로 반환(선택적 의존). 그래프·근거 소스가
    같은 함수를 함께 보이므로 결과를 캐시한다."""
    try:
        import jsbeautifier
    except Exception:
        return code or ""
    opts = jsbeautifier.default_options()
    opts.indent_size = 2
    opts.wrap_line_length = 100
    opts.preserve_newlines = True
    try:
        return jsbeautifier.beautify(code or "", opts)
    except Exception:
        return code or ""


def source_facts(code):
    """소스에서 지갑에 특화되지 않은 데이터플로 근거(인자·저장소 호출·키/필드)를 추출한다."""
    code = code or ""
    relevant = re.compile(r"storage|vault|encrypt|decrypt|cipher|secret|seed|mnemonic|"
                          r"password|salt|nonce|iv|kdf|key|data", re.I)
    facts = []

    def add(kind, value):
        value = re.sub(r"\s+", " ", value).strip()
        item = f"{kind}: {value}"
        if value and item not in facts:
            facts.append(item)

    sig = re.search(r"(?:async\s+)?function[^\(]*\(([^)]*)\)", code)
    if sig:
        for value in sig.group(1).split(','):
            if value.strip():
                add("parameter", value)
    for m in re.finditer(r"(?:storage|localStorage|sessionStorage|chrome\.storage|browser\.storage)"
                         r"[\w.]*\s*\.\s*(?:get|getItem|set|setItem)\s*\(([^\n;]{1,240})", code, re.I):
        add("storage call", m.group(0))
    for quote, value in re.findall(r"(['\"])(.*?)\1", code):
        if relevant.search(value) and len(value) <= 120 and (not re.search(r"\s", value) or value.startswith(".")):
            add("literal/key", value)
    for value in re.findall(r"\.([A-Za-z_$][\w$]{1,80})", code):
        if relevant.search(value):
            add("field/method", value)
    return facts


_LOADED: dict = {}


def _flow_inputs(flow):
    """흐름의 입력(Jelly JSON·소스)을 한 번만 읽는다(그래프·근거 소스가 함께 쓴다)."""
    from jelly_subgraph_v2 import load_inputs
    inputs = flow.get("inputs", {})
    key = (str(BASE / inputs["jelly"]), str(BASE / inputs["src_dir"]))
    if key not in _LOADED:
        _LOADED[key] = load_inputs(*key)
    return _LOADED[key]


def original_sources(flow, function_ids, symbols):
    """컴팩트 LLM 패키지가 아니라 원본 Jelly 위치에서 소스를 복원한다."""
    from jelly_subgraph_v2 import get_source
    data, sources = _flow_inputs(flow)
    source_texts = [x.get("text", "") if isinstance(x, dict) else x for x in sources.values()]
    out = {}

    def resolved_constants(code):
        facts = []
        for ident in re.findall(r"(?:get|getItem)\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)", code):
            prop = ident.rsplit('.', 1)[-1]
            for text in source_texts:
                m = re.search(rf"(?:var|let|const)?\s*{re.escape(ident)}\s*=\s*(['\"])(.*?)\1", text)
                if not m:
                    m = re.search(rf"{re.escape(prop)}\s*[:=]\s*(['\"])(.*?)\1", text)
                if m:
                    facts.append(f"확인된 저장소 키: {ident} = {m.group(2)}")
                    break
        return facts

    for fid in function_ids:
        loc = data.get("functions", {}).get(str(fid))
        if loc:
            pretty = beautify(get_source(loc, sources))
            out[str(fid)] = {"code": pretty, "file": loc, "role": "소스 근거 함수",
                             "resolved_facts": resolved_constants(pretty)}
    # Jelly 함수 id가 없는 심볼(예: Phantom $m4_M1)도 소스 근거다. 균형 잡힌 본문을 추출한다.
    for symbol in symbols:
        for idx, source_entry in sources.items():
            text = source_entry.get("text", "") if isinstance(source_entry, dict) else source_entry
            start = text.find(f"function {symbol}")
            if start < 0:
                continue
            brace = text.find("{", start)
            if brace < 0:
                continue
            depth = 0
            quote = None
            esc = False
            end = None
            for pos in range(brace, len(text)):
                ch = text[pos]
                if quote:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == quote:
                        quote = None
                    continue
                if ch in "'\"`":
                    quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = pos + 1
                        break
            code = text[start:end] if end else text[start:start + 12000]
            file_name = data.get("files", [])[idx] if idx < len(data.get("files", [])) else f"file[{idx}]"
            pretty = beautify(code)
            out[symbol] = {"code": pretty, "file": file_name, "role": "소스 근거 심볼",
                           "resolved_facts": resolved_constants(pretty)}
            break
    return out


def resolve_decryptor(flow):
    """codify 가 연결한 복호화기 소스 파일을 찾는다.

    codify 는 'src/decryptors/x.py :: fn(args)' 형식, 옛 fixture 는 'decryptors/x.py',
    생성 복호화기는 decryptor_path(절대/상대)로 준다. 어느 형식이든 받는다.
    """
    cands = [flow.get("decryptor_path") or "", str(flow.get("decryptor") or "").split("::", 1)[0]]
    for raw in cands:
        raw = raw.strip()
        if not raw:
            continue
        p = Path(raw)
        for c in ([p] if p.is_absolute() else [BASE / p, BASE / "src" / p]):
            if c.is_file():
                return c
    return None


def storage_access(flow, inventory):
    """저장소 백엔드 → 키/레코드 → 읽은 필드를 한 줄 근거로 만든다.

    분석 데이터가 구체 위치('store': 'localStorage → keyringState' 등)를 담고 있으면
    그걸 권위값으로 쓰고(지갑 무관 — 어떤 flow 든 store 가 있으면 그대로 표시), 없으면
    단계 텍스트/소스 스캔으로 백엔드·키를 추정한다. 알아내지 못한 부분은 빈 값으로 두고
    채움 문구를 만들지 않는다(그림에 추측·자리표시 문장이 들어가지 않도록).
    """
    stage = next((s for s in flow.get("stages", []) if s.get("kind") == "storage"), {})
    text = f"{stage.get('title', '')} {stage.get('subtitle', '')}".lower()
    if "indexeddb" in text:
        backend = "IndexedDB"
    elif "localstorage" in text:
        backend = "localStorage"
    elif any(k in text for k in ("chrome.storage", "browser.storage", "storage.local",
                                 "extension storage", "확장")):
        backend = "chrome.storage.local"
    else:
        backend = ""
    facts = [x for item in inventory for x in item.get("facts", [])]
    resolved = [x.split(" = ", 1)[1] for x in facts if x.startswith("확인된 저장소 키:") and " = " in x]
    calls = [x.split(": ", 1)[1] for x in facts if x.startswith("storage call:")]
    key = resolved[0] if resolved else (calls[0] if calls else "")
    if len(key) > 50 or any(ch in key for ch in "()[]?="):
        symbols = re.findall(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+", key)
        preferred = [x for x in symbols if "key" in x.lower()]
        key = preferred[-1] if preferred else ""
    # 구체 위치가 데이터에 있으면 그것이 '어디서'의 권위값. 없으면 아는 부분(backend·키)만 조립.
    store = (stage.get("store") or "").strip() or " · ".join(x for x in (backend, key) if x)
    fields = stage.get("subtitle", "") or ""
    return {"backend": backend, "store": store, "fields": fields}


def algorithm_steps(flow):
    """stages 에서 {role, detail} 단계 목록을 만든다(role 라벨은 뷰어가 한/영 토글)."""
    supplied = flow.get("llm_analysis", {}).get("algorithm_summary")
    if isinstance(supplied, list) and supplied:
        return [{"role": "", "detail": str(x)} for x in supplied]
    non_codify = [s for s in flow.get("stages", []) if s.get("kind") != "codify"]
    return [{"role": subrole(s.get("kind", ""), i == len(non_codify) - 1),
             "detail": s.get("subtitle", "") or s.get("title", "")}
            for i, s in enumerate(non_codify)]


def graph_data(flow):
    wanted = [str(x) for s in flow["stages"] for x in s.get("functions", [])]
    symbols = [str(x) for s in flow["stages"] for x in s.get("symbols", [])]
    src = original_sources(flow, wanted, symbols)
    nodes = []
    groups = []
    # 분석의 단계는 모두 보인다. 한 함수가 이웃한 두 단계(예: 복호화와 평문 해석)를 함께 하면 두 열에
    # 같은 함수가 나오지만, 역할이 다른 단계이므로 합치지 않는다.
    stages = [s for s in flow["stages"] if s.get("kind") != "codify"]
    si = 0
    for s in stages:
        # 흐름은 단계가 반복될 수 있다(다단계 vault: 비밀번호→기기키→seed 처럼 kdf·decrypt 가 라운드마다
        # 되풀이). 그래서 같은 프리미티브 함수(scrypt·secretbox.open)가 서로 다른 라운드의 두 단계 열에
        # 나올 수 있고, 그것은 중복이 아니라 반복이다 — 함수 id 로 전역 중복 제거를 하지 않는다.
        # 다만 '한 단계' 안의 여러 함수는 그 단계의 제목·세부를 공유해 똑같은 카드가 여러 장 생기므로
        # (한 라운드를 이루는 중첩 호출 사슬), 한 단계의 함수 앵커는 카드 하나로 합치고 id 를 함께 적는다.
        syms = [str(x) for x in s.get("symbols", [])]
        fns = [str(x) for x in s.get("functions", [])]
        anchors = ([("symbol", x) for x in syms[:1]] if not fns else []) \
                  or ([("function", fns)] if fns else [("runtime", s.get("title", ""))])
        group = []
        for ai, (typ, a) in enumerate(anchors):
            ids = a if typ == "function" else [a]
            primary = ids[0]
            n = src.get(primary, {})
            nid = f"s{si}n{ai}"
            group.append(nid)
            if typ == "function":
                # 합친 함수들의 소스를 머리글과 함께 이어 붙여, 카드를 눌러 모두 보게 한다.
                parts = []
                for fid in ids:
                    info = src.get(fid, {})
                    body = info.get("code") or "(소스 없음)"
                    parts.append(f"// ── func {fid}"
                                 + (f" · {info.get('file')}" if info.get("file") else "") + " ──\n" + body)
                code = "\n\n".join(parts)
                label = "func " + " · ".join(ids)
            else:
                code = n.get("code") or (f"런타임/실행 증거 (JavaScript 함수 아님)\n\n단계: {s.get('title', '')}\n"
                                         f"값: {s.get('subtitle', '')}\n증거: {s.get('evidence', '')}")
                label = a if typ == "symbol" else ""
            facts = (n.get("resolved_facts", []) + source_facts(code)) if typ != "runtime" else []
            nodes.append({
                "id": nid, "stage": si, "kind": s.get("kind", "orchestrate"),
                "kindLabel": s.get("kind_label"),
                "label": label,
                "title": s.get("title", ""), "title_ko": s.get("title_ko") or s.get("title", ""),
                "subtitle": s.get("subtitle", ""),
                "evidence": s.get("evidence", ""), "facts": facts, "code": code,
                "file": n.get("file", ""), "anchorType": typ, "anchor": primary,
                "anchors": ids if typ == "function" else [a],
                "role": n.get("role") or s.get("kind", ""),
            })
        groups.append(group)
        si += 1
    # 단계 수가 확정된 뒤 각 노드에 서브그래프 역할명을 붙인다(마지막 단계만 plaintext).
    stage_count = len(groups)
    for nd in nodes:
        nd["subrole"] = subrole(nd["kind"], nd["stage"] == stage_count - 1)
        # 중간 verify(MAC·태그 검증)는 색은 intermediate 를 쓰되 열 이름은 '검증'으로 보인다.
        nd["labelRole"] = "verify" if nd["kind"] == "verify" and nd["subrole"] == "intermediate" else nd["subrole"]
    edges = [{"source": a, "target": b}
             for i in range(len(groups) - 1) for a in groups[i] for b in groups[i + 1]]
    return {"nodes": nodes, "edges": edges, "stageCount": stage_count}


def render(wallet, flow, target, exclude=()):
    exclude = set(parse_exclude(exclude))
    flow = dict(flow)
    flow.setdefault("wallet_key", wallet)
    analysis = dict(flow.get("llm_analysis", {}))
    sel = flow.get("selection_record") or {}
    if sel.get("response"):
        analysis["selection_response"] = sel["response"]
    graph = graph_data(flow)

    evidence_ids = [str(x) for x in flow.get("evidence_functions", [])]
    evidence_map = original_sources(flow, evidence_ids, [])
    missing = [x for x in evidence_ids if x not in evidence_map]
    if missing:
        raise ValueError(f"LLM 근거 소스 누락 함수 id: {missing}")
    graph_sources = {n["anchor"]: {"code": n["code"], "file": n["file"]}
                     for n in graph["nodes"] if n["anchorType"] != "runtime"}
    all_sources = {**evidence_map, **graph_sources}
    inventory = [{"id": fid, "file": info.get("file", ""),
                  "facts": info.get("resolved_facts", []) + source_facts(info.get("code", ""))}
                 for fid, info in all_sources.items()]
    store = storage_access(flow, inventory)
    steps = algorithm_steps(flow)
    # 주석 없는 수식형 알고리즘 — export_verified_flow 가 단일 생성기(src/algorithm)로 뽑아 흐름에
    # 담은 것을 쓴다. 담기지 않은 흐름(옛 fixture 등)일 때만 같은 생성기로 뽑는다.
    algo = flow.get("algorithm") or []
    if not algo:
        try:
            from algorithm import for_flow as _algo_for_flow   # BASE/src 는 모듈 머리에서 sys.path 에 있다
            algo = _algo_for_flow(flow, BASE)
        except Exception:
            algo = []

    decryptor_path = resolve_decryptor(flow)
    decryptor_code = (decryptor_path.read_text(encoding="utf-8", errors="replace")
                      if decryptor_path else "복호화기 소스 파일을 찾지 못함.")
    related_sources = "\n\n".join(
        f"// ── {fid} · {info['file']} ──\n"
        + "// 자동 추출 근거\n" + "\n".join(f"// - {x}" for x in info.get('resolved_facts', []) + source_facts(info['code']))
        + f"\n\n{info['code']}" for fid, info in all_sources.items())

    _raw = flow.get("title", wallet) or wallet
    # 지갑 이름만 남긴다: 'X verified …' / 'X decrypt flow' / 'X 복호화 …' 꼬리를 뗀다(뷰어가 꼬리를 다시 붙임).
    _name = re.split(r"\s+(?:verified\b|decrypt(?:ion)?\s+flow\b|복호화)", _raw, maxsplit=1,
                     flags=re.I)[0].strip() or _raw

    # 뺀 부분은 payload(html 에 실리는 흐름 원본 포함)에서도 지운다. 그래프의 저장소 노드는 storage 를 쓰므로 둔다.
    if exclude & {"algorithm", "reasoning", "selection_response"}:
        flow["llm_analysis"] = dict(flow.get("llm_analysis") or {})
        flow["selection_record"] = dict(flow.get("selection_record") or {})
    if "algorithm" in exclude:
        algo, steps = [], []
        for k in ("algorithm", "algorithm_text", "algorithm_error"):
            flow.pop(k, None)
        flow["llm_analysis"].pop("algorithm_summary", None)
    if "reasoning" in exclude:
        analysis, flow["llm_analysis"] = {}, {}
        flow["selection_record"].pop("response", None)
    if "selection_response" in exclude:
        analysis.pop("selection_response", None)
        flow["selection_record"].pop("response", None)
    if "code" in exclude:
        graph = {**graph, "nodes": [{**n, "code": ""} for n in graph["nodes"]]}
        decryptor_code = related_sources = ""
    if "decryptor" in exclude:
        decryptor_code = ""

    data = {
        "flow": flow, "graph": graph, "colors": ROLE_COLORS, "shapes": ROLE_SHAPES, "analysis": analysis,
        "steps": steps, "storage": store, "decryptorCode": decryptor_code,
        "relatedSources": related_sources, "algorithm": algo,
        "walletName": _name, "i18n": I18N, "roleKo": ROLE_KO, "roleEn": ROLE_EN,
    }
    html_parts = sorted(exclude & {"algorithm", "reasoning", "selection_response", "code", "decryptor"})
    if html_parts:
        data["exclude"] = html_parts
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")

    e = lambda x: html.escape(str(x), quote=True)
    page = _PAGE
    page = page.replace("__TITLE__", e(f"{_name} decrypt flow"))
    page = page.replace("__CONTEXT__", e(flow.get("context", "")))
    page = page.replace("__SELECTED__", e(flow.get("selected_function", "")))
    page = page.replace("__SCHEME__", e(flow.get("scheme", "")))
    page = page.replace("__DECRYPTOR__", e(flow.get("decryptor") or flow.get("decryptor_path", "")))
    page = page.replace("__DATA__", payload)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(page, encoding="utf-8")
    return target


def render_png(html_path, lang="en"):
    """Chromium 계열 브라우저로 논문용 PNG 를 생성한다. lang='ko'면 고정 UI 라벨이 한글."""
    candidates = [shutil.which("chrome"), shutil.which("google-chrome"), shutil.which("chromium"),
                  shutil.which("msedge"), r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                  r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                  r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
    browser = next((str(x) for x in candidates if x and Path(x).exists()), None)
    if not browser:
        return None, "Chrome/Chromium/Edge 실행 파일을 찾지 못함"
    suffix = "" if lang == "en" else f"_{lang}"
    png = html_path.with_name(html_path.stem + suffix + ".png").resolve()
    query = "?paper=1" + ("" if lang == "en" else f"&lang={lang}")
    proc = subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                           "--window-size=2600,1680", f"--screenshot={png}",
                           html_path.resolve().as_uri() + query],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode or not png.exists():
        return None, (proc.stderr or proc.stdout)[-1000:]
    return png, None


# ── 단일 페이지 템플릿 (한국어, 구조도 그래프 + 옆 탭) ───────────────────────────
_PAGE = r'''<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title><style>
*{box-sizing:border-box}
:root{
--ink:#0f1729;--ink2:#334155;--muted:#667085;--faint:#98a2b3;
--surface:#fff;--bg:#eef1f7;--panel:#fafbfe;--line:#e5e9f1;
--accent:#4f46e5;--accentw:#eef0ff;--accenti:#4338ca;--accentb:#e0e3ff;
--code:#0b1324;--codeink:#dbe3f4;--codekw:#fcae6a;--codeop:#b7aefc;--codevault:#5fe0e8;
--r:14px;
--shadow:0 1px 2px rgba(16,24,40,.05),0 12px 28px -14px rgba(16,24,40,.22);
--shadow-sm:0 1px 2px rgba(16,24,40,.06),0 4px 10px -6px rgba(16,24,40,.14)}
html,body{margin:0;height:100%;font-family:"KoPubWorldDotum","KoPubWorld돋움체","Malgun Gothic","Segoe UI",sans-serif;font-weight:500;color:var(--ink);background:var(--bg);-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
.app{height:100%;display:grid;grid-template-rows:auto 1fr}
header{background:var(--surface);border-bottom:1px solid var(--line);padding:16px 28px;display:grid;grid-template-columns:1fr auto;gap:16px;align-items:center}
.eyebrow{font-size:10px;font-weight:800;letter-spacing:.16em;color:var(--accenti);text-transform:uppercase}
h1{font-size:20px;font-weight:800;line-height:1.2;margin:3px 0 2px;letter-spacing:-.01em}.sub{font-size:11.5px;color:var(--muted);font-weight:500}
.status{text-align:right;background:var(--accentw);border:1px solid var(--accentb);border-radius:12px;padding:8px 14px}
.status b{display:block;color:var(--accenti);font-size:13px;font-family:"Cascadia Code",Consolas,monospace}.status span{font-size:10px;color:var(--muted)}
.body{min-height:0;display:grid;grid-template-columns:minmax(600px,1fr) 400px}
.canvas-wrap{position:relative;overflow:auto;background-color:#f4f6fb;background-image:radial-gradient(circle,#dde3ee 1.1px,transparent 1.4px);background-size:26px 26px}
#graph{min-width:1000px;min-height:560px;width:100%;height:100%;display:block}
.toolbar{position:sticky;left:16px;top:14px;z-index:3;display:flex;gap:7px;width:max-content;background:rgba(255,255,255,.72);backdrop-filter:blur(6px);padding:5px;border-radius:12px;box-shadow:var(--shadow-sm)}
.toolbar button{border:1px solid var(--line);background:var(--surface);border-radius:8px;padding:7px 12px;font-size:10.5px;font-weight:700;color:var(--ink2);cursor:pointer;transition:.15s}
.toolbar button:hover{border-color:var(--accent);color:var(--accenti);box-shadow:var(--shadow-sm)}
.edge{stroke:#aeb7c7;stroke-width:2;fill:none;marker-end:url(#arrow)}
.edge.selected{stroke:var(--accent);stroke-width:3;marker-end:url(#arrowSel)}
.stage-label{font-size:11.5px;font-weight:800;letter-spacing:.08em}
.node rect.card{fill:#fff;stroke-width:1.5;filter:drop-shadow(0 6px 14px rgba(15,23,42,.10));cursor:pointer;transition:filter .15s}
.node:hover rect.card{filter:drop-shadow(0 10px 20px rgba(15,23,42,.17))}
.node.selected rect.card{stroke-width:2.5;filter:drop-shadow(0 0 0 3px rgba(79,70,229,.15)) drop-shadow(0 10px 22px rgba(15,23,42,.18))}
.node .fid{font:700 11px "Cascadia Code",Consolas,monospace;fill:var(--muted)}
.node .ntitle{font-size:13px;font-weight:800;fill:var(--ink)}.node .nsub{font-size:10.5px;font-weight:500;fill:var(--ink2)}
aside{background:var(--surface);border-left:1px solid var(--line);overflow:auto;display:flex;flex-direction:column}
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--surface);z-index:2;padding:0 8px}
.tabs button{flex:1;border:0;background:transparent;padding:14px 6px;font-size:11px;font-weight:700;color:var(--muted);cursor:pointer;border-bottom:2.5px solid transparent;transition:.15s}
.tabs button:hover{color:var(--ink2)}
.tabs button.active{color:var(--accenti);border-bottom-color:var(--accent)}
.panel{display:none;padding:18px}.panel.active{display:block}
.chip{display:inline-block;border-radius:999px;background:var(--accentw);color:var(--accenti);padding:5px 11px;font-size:10px;font-weight:800;margin:0 4px 8px 0;border:1px solid var(--accentb)}
.steps{list-style:none;padding:0;margin:14px 0 0;counter-reset:st}
.steps li{position:relative;padding:10px 12px 10px 36px;margin-bottom:8px;background:var(--panel);border:1px solid var(--line);border-radius:10px;font-size:11px;line-height:1.45;color:var(--ink2)}
.steps li:before{counter-increment:st;content:counter(st);position:absolute;left:10px;top:9px;width:18px;height:18px;border-radius:6px;background:var(--accentw);color:var(--accenti);font-size:9px;font-weight:800;display:flex;align-items:center;justify-content:center}
.storage-line{margin-top:12px;font-size:10px;color:var(--ink2);background:#f0f6ff;border:1px solid #d6e4fb;border-radius:10px;padding:10px 11px;line-height:1.5}
.algo-label{font-size:10px;font-weight:800;letter-spacing:.1em;color:var(--muted);text-transform:uppercase;margin:16px 0 7px}
pre.algo{white-space:pre;background:var(--code);color:var(--codeink);border:1px solid #1e293b;border-radius:12px;padding:15px 16px;font:12px/1.65 "Cascadia Code",Consolas,monospace;overflow:auto;max-height:none;margin:0;box-shadow:var(--shadow-sm)}
pre.algo .kw{color:var(--codekw)}pre.algo .op{color:var(--codeop);font-weight:700}pre.algo .vault{color:var(--codevault)}
pre.algo .miss{color:#ef4444;font-weight:700}
.why h4{font-size:11.5px;margin:16px 0 5px;color:var(--accenti);font-weight:800}.why h4:first-child{margin-top:4px}
.why p{font-size:11px;line-height:1.6;margin:0;color:var(--ink2)}
.why ul{margin:5px 0 0;padding-left:18px;font-size:11px;line-height:1.55;color:var(--ink2)}
.code-list>.sub{margin:0 0 12px}
.code-list button{display:block;width:100%;text-align:left;border:1px solid var(--line);background:var(--surface);border-radius:10px;padding:10px 12px;margin-bottom:8px;font-size:11px;font-weight:600;color:var(--ink2);cursor:pointer;transition:.15s}
.code-list button:hover{border-color:var(--accent);color:var(--accenti);box-shadow:var(--shadow-sm)}
.code-list button.code-btn{width:100%;margin-top:9px;border:0;border-radius:10px;padding:11px;font-size:11px;font-weight:700;color:#fff;cursor:pointer;transition:.15s}
.code-btn:hover{filter:brightness(1.12)}
#detail{border-top:1px solid var(--line);padding:16px 18px;background:var(--panel)}#detail h3{font-size:15px;margin:6px 0}
.kv{display:grid;grid-template-columns:58px 1fr;gap:7px 8px;font-size:10px;margin:10px 0;color:var(--ink2)}.kv b{color:var(--muted);font-weight:700}
pre{white-space:pre-wrap;word-break:break-word;background:var(--code);color:var(--codeink);padding:13px;border-radius:11px;font:10px/1.55 "Cascadia Code",Consolas,monospace;max-height:340px;overflow:auto}
.modal{position:fixed;inset:0;z-index:20;background:rgba(15,23,42,.55);backdrop-filter:blur(3px);display:none;align-items:center;justify-content:center;padding:34px}.modal.open{display:flex}
.code-window{width:min(1100px,95vw);height:min(820px,90vh);background:#fff;border-radius:16px;box-shadow:0 30px 80px rgba(0,0,0,.4);display:grid;grid-template-rows:auto 1fr;overflow:hidden}
.code-head{display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--line)}.code-head h2{font-size:15px;margin:0}
.code-head button{border:0;background:var(--line);border-radius:8px;padding:8px 13px;font-weight:700;cursor:pointer}.code-head button:hover{background:#dde3ee}
.code-window pre{margin:0;border-radius:0;max-height:none;height:100%;padding:20px;font-size:11px}
.paper-banner{display:none}
/* 논문 캡처 모드: 헤더 + 알고리즘 배너 크게, 그래프 유지, 사이드/툴바 숨김 */
body.paper{background:#fff}
/* 배너는 콘텐츠 높이만, 그래프(.body)가 남은 세로를 채우게 한다(배너 늘어남 방지). */
body.paper .app{grid-template-rows:auto auto 1fr}
body.paper aside,body.paper .toolbar{display:none}
body.paper .body{grid-template-columns:1fr}
body.paper header{padding:22px 40px}
body.paper header h1{font-size:30px}body.paper .status b{font-size:17px}
body.paper .paper-banner{display:block;padding:30px 40px 36px;background:linear-gradient(180deg,#f6f7ff,#fbfcff);border-bottom:1px solid var(--line)}
body.paper .paper-banner .pb-eyebrow{font-size:14px;font-weight:800;letter-spacing:.14em;color:var(--accenti);text-transform:uppercase}
body.paper .paper-banner h2{font-size:44px;font-weight:800;margin:0 0 18px;letter-spacing:-.015em;color:var(--ink)}
body.paper pre.algo{font-size:30px;line-height:1.66;padding:28px 34px;border-radius:16px}
body.paper #graph{min-height:420px}
body.paper .node .fid{font-size:14.5px}
body.paper .node .ntitle{font-size:21px;font-weight:800}
body.paper .node .nsub{font-size:16.5px;fill:var(--ink2)}
body.paper .stage-label{font-size:23px;letter-spacing:.1em;font-weight:800}
body.paper .edge{stroke-width:2.5}
.hdr-right{display:flex;align-items:center;gap:14px}
#langBtn{font:inherit;font-size:12px;font-weight:700;padding:6px 13px;border:1px solid var(--line);border-radius:999px;background:var(--surface);color:var(--ink2);cursor:pointer}
#langBtn:hover{border-color:var(--accent);color:var(--accent)}
body.paper #langBtn{display:none}
@media(max-width:950px){.body{grid-template-columns:1fr}aside{border-left:0;border-top:1px solid var(--line)}}
</style></head><body>
<div class="app">
<header>
<div><h1 id="pageTitle">__TITLE__</h1><div class="sub">__CONTEXT__</div></div>
<div class="hdr-right">
<button id="langBtn" type="button">한글</button>
<div class="status"><b>func __SELECTED__</b><span data-i18n="statusSel">LLM 선택</span></div>
</div>
</header>
<div class="paper-banner">
<h2>__SCHEME__</h2>
<pre class="algo" id="pbAlgo"></pre>
</div>
<div class="body">
<main class="canvas-wrap"><div class="toolbar"><button id="all" data-i18n="toolAll">전체 보기</button><button id="selected" data-i18n="toolSel">선택 복호화</button></div><svg id="graph"></svg></main>
<aside>
<div class="tabs"><button data-tab="sum" class="active" data-i18n="tabSum">요약·알고리즘</button><button data-tab="why" data-i18n="tabWhy">LLM 추론 (왜)</button><button data-tab="code" data-i18n="tabCode">코드 (XAI)</button></div>
<div class="panel active" id="panel-sum">
<span class="chip">__SCHEME__</span>
<div class="algo-label" id="sumAlgoLabel" data-i18n="algoLabel">알고리즘 (주석 없는 수식형)</div>
<pre class="algo" id="sumAlgo"></pre>
<ol class="steps" id="sumSteps"></ol>
<div class="storage-line" id="sumStore"></div>
</div>
<div class="panel why" id="panel-why"></div>
<div class="panel code-list" id="panel-code">
<p class="sub" data-i18n="codeIntro">LLM이 실제로 열람한 함수 소스(XAI). 클릭하면 아래 상세에 원본이 표시됩니다.</p>
<div id="codeButtons"></div>
<button class="code-btn" id="openDecryptor" data-i18n="openDec" style="background:#111827">코드화된 복호화기 열기 ↗</button>
<button class="code-btn" id="openSources" data-i18n="openSrc" style="background:#334155">전체 관련 소스 열기 ↗</button>
</div>
<section id="detail"></section>
</aside>
</div>
</div>
<div class="modal" id="decModal"><div class="code-window"><div class="code-head"><div><div class="eyebrow" data-i18n="modalCodify">CODIFY 출력</div><h2>__DECRYPTOR__</h2></div><button data-close data-i18n="close">닫기</button></div><pre id="decCode"></pre></div></div>
<div class="modal" id="srcModal"><div class="code-window"><div class="code-head"><div><div class="eyebrow" data-i18n="modalSrc">소스 근거</div><h2 data-i18n="modalAllFns">전체 관련 함수</h2></div><button data-close data-i18n="close">닫기</button></div><pre id="srcCode"></pre></div></div>
<script id="payload" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('payload').textContent);
if(new URLSearchParams(location.search).get('paper')==='1')document.body.classList.add('paper');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
// 한/영 토글: 고정 UI 라벨만 바꾼다(값·파라미터·키·알고리즘 = 내용은 그대로). 토글은 ?lang= 로 리로드.
const LANG=new URLSearchParams(location.search).get('lang')==='ko'?'ko':'en';
document.documentElement.lang=LANG;
const t=k=>{const e=(D.i18n||{})[k];return e?(e[LANG]||e.en):k;};
const roleLabel=r=>(LANG==='ko'?(D.roleKo||{}):(D.roleEn||{}))[r]||r;
const nodeTitle=n=>(LANG==='ko'&&n.title_ko)?n.title_ko:n.title;
document.querySelectorAll('[data-i18n]').forEach(el=>{el.textContent=t(el.dataset.i18n);});
document.getElementById('pageTitle').textContent=D.walletName+' '+t('flowSuffix');
{const b=document.getElementById('langBtn');if(b){b.textContent=LANG==='ko'?'EN':'한글';
  b.onclick=()=>{const p=new URLSearchParams(location.search);p.set('lang',LANG==='ko'?'en':'ko');location.search=p.toString();};}}
{const d=document.getElementById('detail');if(d)d.innerHTML=`<h3>${esc(t('selectPrompt'))}</h3><p class="sub">${esc(t('detailSub'))}</p>`;}
// 제외한 부분(D.exclude)의 탭·버튼·창을 없앤다. 내용은 payload 에 애초에 실리지 않는다.
const EX=new Set(D.exclude||[]);
const dropEl=id=>{const el=document.getElementById(id);if(el)el.remove();};
[['sum','algorithm'],['why','reasoning'],['code','code']].forEach(([tab,part])=>{if(EX.has(part)){
  const b=document.querySelector(`.tabs button[data-tab="${tab}"]`);if(b)b.remove();dropEl('panel-'+tab);}});
if(EX.has('code'))['openSources','srcModal'].forEach(dropEl);
if(EX.has('code')||EX.has('decryptor'))['openDecryptor','decModal'].forEach(dropEl);
{const first=document.querySelector('.tabs button');if(!first){const tb=document.querySelector('.tabs');if(tb)tb.remove();}
  else if(!document.querySelector('.tabs button.active'))activate(first.dataset.tab);}
const setHTML=(id,v)=>{const el=document.getElementById(id);if(el)el.innerHTML=v;};
const setText=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
const onClick=(id,f)=>{const el=document.getElementById(id);if(el)el.onclick=f;};
const svg=document.getElementById('graph'),NS='http://www.w3.org/2000/svg';
const PAPER=document.body.classList.contains('paper');
const SC=Math.max(1,D.graph.stageCount),nodeW=PAPER?288:190,GAP=PAPER?32:20;
const PADX=PAPER?22:16,FY=PAPER?36:24,T0=PAPER?30:21,TLH=PAPER?29:19,MIDGAP=PAPER?12:6,SLH=PAPER?25:17,BOTPAD=PAPER?13:9;
const TMAX=PAPER?21:19,SMAX=PAPER?27:26,TLN=3,SLN=PAPER?5:3;
// 노드 높이를 내용(제목·세부 줄 수)에 맞춰 가변으로 계산한다(빈 카드 방지).
const NL={};D.graph.nodes.forEach(n=>{
  // 저장소 노드는 '어디서'(백엔드: IndexedDB·확장 저장소 등)를 항상 앞세워 '어디 키에서 어떤 값'을
  // 또렷이 보인다. 백엔드는 storage_access(지갑 무관)가 추출한 값, 키·필드는 노드 세부 그대로.
  let sub=n.subtitle;
  if(n.kind==='storage'&&D.storage){
    // 위치 접두(extension storage:/record fields:/storage key …;)를 떼고 읽은 값만 남긴 뒤,
    // 구체 위치(D.storage.store: 'localStorage → keyringState' 등)를 앞세운다.
    const body=String(sub||'').replace(/^(extension storage:|IndexedDB vault input\b[:,]?|record fields:|storage key\b[^;]*;)\s*/i,'').trim();
    const where=D.storage.store||D.storage.backend||'';
    // 위치를 모르면 세부만, 세부에 이미 위치가 들어 있으면 중복해 붙이지 않는다.
    if(where&&!body.toLowerCase().includes(where.toLowerCase()))sub=body?`${where} · ${body}`:where;
    else sub=body||where;}
  const t=wrapLines(nodeTitle(n),TMAX,TLN),s=wrapLines(cleanSub(sub),SMAX,SLN,true),rt=n.anchorType==='runtime';
  NL[n.id]={t,s,rt,h:(rt?FY:FY+T0)+t.length*TLH+MIDGAP+s.length*SLH+BOTPAD};});
const byStage={};D.graph.nodes.forEach(n=>(byStage[n.stage]??=[]).push(n));
const stackH=a=>a.reduce((v,n)=>v+NL[n.id].h,0)+(a.length-1)*GAP;
const bandH=Math.max(...Object.values(byStage).map(stackH));
const W=Math.max(1000,SC*(PAPER?320:242));
const labelY=PAPER?40:42,nodesTop=PAPER?70:72,H=nodesTop+bandH+(PAPER?46:44);
svg.setAttribute('viewBox',`0 0 ${W} ${H}`);svg.setAttribute('preserveAspectRatio',PAPER?'xMidYMin meet':'xMidYMid meet');
svg.innerHTML='<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#aeb7c7"/></marker><marker id="arrowSel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#4f46e5"/></marker></defs>';
const pos={},MX=nodeW/2+28;
Object.entries(byStage).forEach(([s,a])=>{const x=MX+(+s)*(W-2*MX)/Math.max(1,SC-1);let cur=nodesTop+(bandH-stackH(a))/2;
  a.forEach(n=>{pos[n.id]={x:x-nodeW/2,y:cur,h:NL[n.id].h};cur+=NL[n.id].h+GAP;});
  const t=document.createElementNS(NS,'text');t.setAttribute('x',x);t.setAttribute('y',labelY);t.setAttribute('text-anchor','middle');t.setAttribute('class','stage-label');t.setAttribute('fill',D.colors[a[0].subrole]||'#475569');
  t.textContent=`${String(+s+1).padStart(2,'0')} · ${a[0].kindLabel||roleLabel(a[0].labelRole||a[0].subrole)}`;svg.appendChild(t)});
const eg=document.createElementNS(NS,'g');svg.appendChild(eg);
D.graph.edges.forEach(e=>{const a=pos[e.source],b=pos[e.target],p=document.createElementNS(NS,'path');
  const x1=a.x+nodeW,y1=a.y+a.h/2,x2=b.x,y2=b.y+b.h/2,m=(x1+x2)/2;
  p.setAttribute('d',`M${x1},${y1}C${m},${y1} ${m},${y2} ${x2},${y2}`);p.setAttribute('class','edge');
  p.dataset.source=e.source;p.dataset.target=e.target;eg.appendChild(p)});
const ng=document.createElementNS(NS,'g');svg.appendChild(ng);
function txt(g,x,y,s,c,m=24){const t=document.createElementNS(NS,'text');t.setAttribute('x',x);t.setAttribute('y',y);t.setAttribute('class',c);t.textContent=s&&s.length>m?s.slice(0,m-1)+'…':(s||'');g.appendChild(t)}
// 공백 없는 긴 토큰(.phantom-labs.encryption.encryptionKey 같은 키/경로)은 카드 밖으로 넘치므로
// 구분자(. / → · _ -) 뒤에서 maxc 이하 조각으로 쪼갠다(그래도 길면 하드 슬라이스). 공백 삽입 없음.
// 표시 폭: 한글·한자·전각 글자는 라틴 글자보다 넓어(약 1.6배) 글자 수로만 자르면 카드 밖으로 넘친다.
function visW(s,wide){if(!wide)return s.length;let w=0;for(const ch of s)w+=/[ᄀ-ᇿ　-鿿가-힯＀-￯]/.test(ch)?1.6:1;return w;}
function breakToken(x,maxc,wide){if(visW(x,wide)<=maxc)return [x];const parts=x.split(/(?<=[.\/→·_-])/),out=[];let cur='';
  for(const p of parts){const t=cur+p;if(visW(t,wide)>maxc&&cur){out.push(cur);cur=p}else cur=t}if(cur)out.push(cur);
  return out.flatMap(seg=>seg.length>maxc?(seg.match(new RegExp('.{1,'+maxc+'}','g'))||[seg]):[seg]);}
function wrapLines(s,maxc,maxl,wide){s=(s||'').trim();if(!s)return [];const w=s.split(/\s+/).flatMap(x=>breakToken(x,maxc,wide)),out=[];let cur='';for(const x of w){const t=cur?cur+' '+x:x;if(visW(t,wide)>maxc&&cur){out.push(cur);cur=x}else cur=t}if(cur)out.push(cur);if(out.length>maxl){const k=out.slice(0,maxl);k[maxl-1]=(k[maxl-1]+' '+out.slice(maxl).join(' ')).slice(0,maxc-1)+'…';return k}return out}
// 노드 세부에서 '평가용 증거'(정답지 대조·지문 일치 등 복호화 원리와 무관한 꼬리)만
// 걷어낸다. 저장소 위치·추출 필드·KDF/cipher 파라미터 같은 '어디서 어떤 값'은 보존한다.
// 지갑 무관 범용 규칙(파이프라인이 추출한 값을 지우지 않고 보여줌).
function cleanSub(s){s=String(s||'');
  s=s.replace(/;?\s*pipeline\/answer-key[^;]*/ig,'').replace(/;?\s*answer-key fingerprint equal/ig,'');
  s=s.replace(/;?\s*hashe?s? (?:equal|matched)[^;]*/ig,'').replace(/;?\s*fingerprints? equal/ig,'');
  s=s.replace(/;\s*\d+\s*mnemonics?\b[^;]*/ig,'');
  s=s.replace(/\s{2,}/g,' ').replace(/^[;,\s]+|[;,\s]+$/g,'').trim();
  return s;}
// 서브그래프와 같은 역할 모양(다이아몬드/원/삼각형/육각형/사각형)을 카드에 작게 박는다.
function shapeMark(g,kind,cx,cy,s,col){
  const sh=(D.shapes||{})[kind]||'square';let el;
  if(sh==='circle'){el=document.createElementNS(NS,'circle');el.setAttribute('cx',cx);el.setAttribute('cy',cy);el.setAttribute('r',s-1);}
  else if(sh==='diamond'){el=document.createElementNS(NS,'path');el.setAttribute('d',`M${cx},${cy-s} L${cx+s*0.9},${cy} L${cx},${cy+s} L${cx-s*0.9},${cy} Z`);}
  else if(sh==='triangle'){el=document.createElementNS(NS,'path');el.setAttribute('d',`M${cx},${cy-s} L${cx+s},${cy+s-1} L${cx-s},${cy+s-1} Z`);}
  else if(sh==='hexagon'){let pts=[];for(let i=0;i<6;i++){const a=Math.PI/6+i*Math.PI/3;pts.push(`${(cx+Math.cos(a)*s).toFixed(1)},${(cy+Math.sin(a)*s).toFixed(1)}`)}el=document.createElementNS(NS,'polygon');el.setAttribute('points',pts.join(' '));}
  else{el=document.createElementNS(NS,'rect');el.setAttribute('x',cx-s+1);el.setAttribute('y',cy-s+1);el.setAttribute('width',(s-1)*2);el.setAttribute('height',(s-1)*2);el.setAttribute('rx',3);}
  el.setAttribute('fill',col);el.setAttribute('stroke','#ffffff');el.setAttribute('stroke-width',1.3);g.appendChild(el);
}
D.graph.nodes.forEach(n=>{const p=pos[n.id],g=document.createElementNS(NS,'g');g.setAttribute('class','node');g.setAttribute('transform',`translate(${p.x},${p.y})`);g.dataset.id=n.id;
  const col=D.colors[n.subrole]||'#64748b',L=NL[n.id];
  const r=document.createElementNS(NS,'rect');r.setAttribute('width',nodeW);r.setAttribute('height',p.h);r.setAttribute('rx',14);r.setAttribute('class','card');r.setAttribute('stroke',col);g.appendChild(r);
  // 종류 = 카드 테두리색 + func id 앞 역할 모양 불릿(서브그래프 범례와 동일: 다이아/원/삼각/육각/사각).
  shapeMark(g,n.subrole,PADX+6,FY-5,PAPER?7:6,col);
  let cy;
  if(L.rt){cy=FY;L.t.forEach((ln,i)=>{txt(g,i===0?PADX+(PAPER?22:18):PADX,cy,ln,'ntitle',999);cy+=TLH});}
  else{txt(g,PADX+(PAPER?21:18),FY,n.label,'fid');cy=FY+T0;L.t.forEach(ln=>{txt(g,PADX,cy,ln,'ntitle',999);cy+=TLH});}
  cy+=MIDGAP;
  L.s.forEach(ln=>{txt(g,PADX,cy,ln,'nsub',999);cy+=SLH});
  g.onclick=()=>select(n.id);ng.appendChild(g)});
let currentFunc=D.flow.selected_function;
function select(id){document.querySelectorAll('.node').forEach(x=>x.classList.toggle('selected',x.dataset.id===id));
  document.querySelectorAll('.edge').forEach(x=>x.classList.toggle('selected',x.dataset.source===id||x.dataset.target===id));
  const n=D.graph.nodes.find(x=>x.id===id);if(!n)return;if(n.anchorType==='function')currentFunc=n.anchor;
  document.getElementById('detail').innerHTML=`<div class="eyebrow">${esc(roleLabel(n.subrole)||n.kind)} · ${esc(n.anchorType)}</div><h3>${esc(n.label)}</h3><p class="sub">${esc(nodeTitle(n))} — ${esc(n.subtitle)}</p>`
    +`<div class="kv"><b>${esc(t('kvEvidence'))}</b><span>${esc(n.evidence)}</span><b>${esc(t('kvFile'))}</b><span>${esc(n.file||t('outsidePkg'))}</span><b>${esc(t('kvRole'))}</b><span>${esc(n.role)}</span></div>`
    +`${(n.facts||[]).length?`<div class="kv"><b>${esc(t('kvAuto'))}</b><span>${esc((n.facts||[]).slice(0,6).join(' · '))}</span></div>`:''}`
    +(EX.has('code')?'':`<h4 style="font-size:12px;margin:10px 0 4px">${esc(t('origSource'))}</h4><pre>${esc(n.code)}</pre>`)}
// 알고리즘 요약 탭 + 논문 배너
// 세부(저장소줄·산문 단계)는 옆 패널 탭에만(논문 배너는 헤더+알고리즘만).
setText('sumStore',[D.storage.store&&`${t('storageLabel')}: ${D.storage.store}`,D.storage.fields&&`${t('readValues')}: ${D.storage.fields}`].filter(Boolean).join(' · '));
setHTML('sumSteps',D.steps.map(s=>`<li>${esc(s.role?`${roleLabel(s.role)}: ${s.detail}`:s.detail)}</li>`).join(''));
// 주석 없는 수식형 알고리즘 (codify 와 동일 생성기 산출). 비면 블록 숨김.
const algoText=(D.algorithm||[]).join('\n');
function hlAlgo(t){return t.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))
  .replace(/\b(GetValuesFromVault)\b/g,'<span class="vault">$1</span>')
  .replace(/(^|[\s=(,])((?!GetValuesFromVault)[A-Za-z][\w-]*)(?=\()/gm,'$1<span class="kw">$2</span>')
  .replace(/<span class="kw">(KDF|Decrypt|MAC)<\/span>(\([^()]*\))/g,'<span class="miss">$1</span>$2 <span class="miss">(미탐)</span>')
  .replace(/\b(argmax_\S+)/g,'<span class="kw">$1</span>')
  .replace(/(==|\|\||→)/g,'<span class="op">$1</span>')}
['pbAlgo','sumAlgo'].forEach(id=>{const el=document.getElementById(id);if(el){if(algoText)el.innerHTML=hlAlgo(algoText);else el.style.display='none'}});
if(!algoText){const l=document.getElementById('sumAlgoLabel');if(l)l.style.display='none'}
// LLM 추론 탭
const A=D.analysis||{};
function block(title,val){if(val==null||val==='')return '';
  if(Array.isArray(val)){const items=val.map(x=>typeof x==='object'?`<li><b>${esc(x.function||x.name||'')}</b> ${esc(x.reason||x.detail||'')}</li>`:`<li>${esc(x)}</li>`).join('');return `<h4>${title}</h4><ul>${items}</ul>`}
  return `<h4>${title}</h4><p>${esc(val)}</p>`}
setHTML('panel-why',
  block(t('whySummary'),A.summary)+block(t('whyReason'),A.why_selected)+block(t('whyRecon'),A.reconstruction)
  +block(t('whyRejected'),A.rejected_candidates)+block(t('whyUncertain'),A.uncertainty)
  +(A.selection_response?`<h4>${esc(t('whyRaw'))}</h4><pre>${esc(A.selection_response)}</pre>`:''));
// 코드 탭
const seen=(D.flow.evidence_functions||[]);
setHTML('codeButtons',seen.map(f=>`<button data-fn="${esc(f)}">func ${esc(f)} ${esc(t('viewSrc'))}${String(f)===String(D.flow.selected_function)?esc(t('selectedMark')):''}</button>`).join(''));
document.querySelectorAll('#codeButtons button').forEach(btn=>btn.onclick=()=>{const n=D.graph.nodes.find(x=>x.anchor===btn.dataset.fn);if(n){activate('code');select(n.id)}else{document.getElementById('detail').innerHTML=`<h3>func ${esc(btn.dataset.fn)}</h3><p class="sub">${esc(t('noNode'))}</p>`}});
// 탭 전환
function activate(tab){document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  document.querySelectorAll('.panel').forEach(p=>p.classList.toggle('active',p.id==='panel-'+tab))}
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>activate(b.dataset.tab));
// 툴바
document.getElementById('all').onclick=()=>document.querySelectorAll('.selected').forEach(x=>x.classList.remove('selected'));
document.getElementById('selected').onclick=()=>{const n=D.graph.nodes.find(x=>x.anchor===D.flow.selected_function);if(n)select(n.id)};
// 모달
const decModal=document.getElementById('decModal'),srcModal=document.getElementById('srcModal');
setText('decCode',D.decryptorCode);
setText('srcCode',D.relatedSources);
onClick('openDecryptor',()=>decModal.classList.add('open'));
onClick('openSources',()=>srcModal.classList.add('open'));
document.querySelectorAll('.modal [data-close]').forEach(b=>b.onclick=()=>b.closest('.modal').classList.remove('open'));
document.querySelectorAll('.modal').forEach(m=>m.onclick=e=>{if(e.target===m)m.classList.remove('open')});
document.addEventListener('keydown',e=>{if(e.key==='Escape')document.querySelectorAll('.modal.open').forEach(m=>m.classList.remove('open'))});
</script></body></html>'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("wallets", nargs="*")
    ap.add_argument("--input", default=str(BASE / "research" / "verified_decrypt_flows.json"))
    ap.add_argument("--out-dir", default=str(BASE / "out" / "llm_output" / "decrypt_flow"))
    ap.add_argument("--no-png", action="store_true", help="논문용 PNG 자동 생성 생략")
    ap.add_argument("--langs", default="en,ko", help="PNG 언어(쉼표구분, 예: en,ko 또는 en)")
    ap.add_argument("--exclude", default="",
                    help="결과물에서 뺄 부분(쉼표구분). 기본은 모두 생성. 가능: " + ", ".join(EXCLUDABLE))
    a = ap.parse_args()
    try:
        exclude = parse_exclude(a.exclude)
    except ValueError as e:
        raise SystemExit(str(e))
    payload = json.loads(Path(a.input).read_text(encoding="utf-8"))
    flows = payload.get("flows") or {payload.get("wallet_key", "result"): payload}
    langs = [x.strip() for x in a.langs.split(",") if x.strip()
             and "png" not in exclude and f"png_{x.strip()}" not in exclude]
    for w in a.wallets or list(flows):
        if w not in flows:
            raise SystemExit(f"unknown wallet: {w}")
        html_path = Path(a.out_dir) / f"{w}_verified_function_graph.html"
        render(w, flows[w], html_path, exclude)
        print(html_path)
        if not a.no_png:
            for lang in langs:
                png, err = render_png(html_path, lang)
                print(png if png else f"[warn] PNG({lang}) not generated: {err}")


if __name__ == "__main__":
    main()
