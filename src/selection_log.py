"""
selection_log.py — 함수 선택 단계의 입력(선택 지시문)과 LLM 응답 원문을 남기는 원장.

선택은 호스트 LLM 이 하므로 도구는 응답을 직접 보지 못한다. 그래서
  - extract_subgraph / CLI 가 지시문을 낼 때 그 전문을 out/log/selection_prompts/<sha12>.txt 로,
  - codify 가 선택을 받을 때 LLM 응답 원문(이유·분석·select=·kdf=·cipher=)을
out/log/selection_responses.jsonl 에 한 줄씩 덧붙인다. 응답은 가공하지 않고 그대로 저장하고,
읽어 낸 값(select·kdf·cipher, 분석 단계와 단계별 함수)은 parsed 에 따로 둔다.
export_verified_flow 는 같은 (llm_json, 선택 함수)의 가장 최근 기록을 결과물에 싣는다.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from selection_protocol import EN  # (src) 언어 스위치(이슈 메시지만 언어 전환)

BASE = Path(__file__).resolve().parent.parent
LOG_DIR = BASE / "out" / "log"
PROMPT_DIR = LOG_DIR / "selection_prompts"
LEDGER = LOG_DIR / "selection_responses.jsonl"

_FIELD = re.compile(r"^\s*(select|kdf|cipher)\s*=\s*(.*?)\s*$", re.M | re.I)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _abs(path: str) -> str:
    return str(Path(path).resolve())


def append_jsonl(path: Path, rec: dict) -> None:
    """JSONL 원장에 한 줄 덧붙인다(이 모듈과 jelly_mcp 의 원장이 함께 쓴다)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    """JSONL 원장 전체(깨진 줄은 건너뜀)."""
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _latest(rtype: str, llm_json: str, func_id: Optional[str] = None,
            version: Optional[str] = None) -> Optional[dict]:
    key = _abs(llm_json)
    hit = None
    for r in read_jsonl(LEDGER):
        if r.get("type") == rtype and r.get("llm_json") == key and (
                func_id is None or r.get("func_id") == str(func_id)) and (
                version is None or r.get("version") == version):
            hit = r
    return hit


def parse(response: str) -> dict[str, Optional[str]]:
    """응답의 select=/kdf=/cipher= 줄(마지막 값). 없으면 None."""
    found: dict[str, Optional[str]] = {"select": None, "kdf": None, "cipher": None}
    for key, val in _FIELD.findall(response or ""):
        val = val.strip().strip("`<>")
        if key.lower() == "select":   # 'select=func 16019' 처럼 접두어를 붙인 답도 같은 id 로 읽는다
            val = re.sub(r"^func\s*", "", val, flags=re.I).strip()
        found[key.lower()] = val or None
    return found


# 분석 줄: 네 단계 ①~④(라운드 표기 ②-2·③-2) 머리, 줄 끝 {func a, b}.
_STAGE = re.compile(r"^\s*([①②③④⑤⑥⑦⑧])(?:\s*-\s*(\d+))?\s*[^\n]*$", re.M)
_FUNCS = re.compile(r"\{\s*func\s*([^}]*)\}", re.I)
# ①~④: 1단계(외부 vault) 흐름. ⑤~⑧: 2단계(포인터가 가리킨 내부 레코드) 흐름 — 같은 역할 순서.
SLOT_KIND = {"①": "storage", "②": "kdf", "③": "decrypt", "④": "verify",
             "⑤": "storage", "⑥": "kdf", "⑦": "decrypt", "⑧": "verify"}


def parse_stages(response: str, known_ids: Optional[set] = None) -> dict[str, Any]:
    """분석 줄을 단계 목록으로 읽는다. 형식 오류는 거부하지 않고 issues 로 보고한다.

    known_ids 를 주면 패키지에 없는 함수 id 를 issues 에 적는다.
    """
    stages, issues = [], []
    for m in _STAGE.finditer(response or ""):
        line = m.group(0).strip()
        slot, rnd = m.group(1), int(m.group(2) or 1)
        fm = _FUNCS.search(line)
        funcs = [x for x in re.split(r"[,\s]+", fm.group(1)) if x.strip()] if fm else []
        funcs = [x.strip().lstrip("func").strip() for x in funcs]
        funcs = [x for x in funcs if x]
        text = _FUNCS.sub("", line).strip()
        body = re.sub(r"^[①②③④⑤⑥⑦⑧](?:\s*-\s*\d+)?\s*", "", text)
        # status 는 한/영 응답을 모두 받아 'unconfirmed'/'none'/'ok' 로 정규화한다(언어 공통 토큰).
        # 한국어 '미확인'·'없음' 과 영어 'unconfirmed'·'none' 을 둘 다 인식한다.
        after = body.split(":", 1)[-1]
        head = after.strip()
        if "미확인" in after[:12] or "unconfirmed" in after[:16].lower():
            status = "unconfirmed"
        elif head.startswith("없음") or head.lower().startswith("none"):
            status = "none"
        else:
            status = "ok"
        stages.append({"slot": slot, "round": rnd, "kind": SLOT_KIND[slot], "text": body,
                       "functions": funcs, "status": status})
    for st in stages:
        for f in st["functions"]:
            if known_ids is not None and f not in known_ids:
                issues.append((f"function id not in package: {f}") if EN
                              else f"패키지에 없는 함수 id: {f}")
    if not stages:
        issues.append("analysis stage lines (①–④) not found" if EN else "분석 단계 줄(①~④)을 찾지 못함")
    sel = parse(response)["select"]
    if sel and stages and not any(sel in st["functions"] for st in stages):
        issues.append((f"select={sel} is not in any stage's {{func}}") if EN
                      else f"select={sel} 가 어느 단계의 {{func}}에도 없음")
    return {"stages": stages, "issues": issues}


def record_prompt(llm_json: str, prompt: str, version: str, source: str) -> dict[str, Any]:
    """낸 선택 지시문 전문을 저장하고 원장에 'prompt' 기록을 남긴다."""
    sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    PROMPT_DIR.mkdir(parents=True, exist_ok=True)
    path = PROMPT_DIR / f"{sha[:12]}.txt"
    if not path.exists():
        path.write_text(prompt, encoding="utf-8")
    rec = {"type": "prompt", "at_utc": now(), "llm_json": _abs(llm_json), "version": version,
           "prompt_sha256": sha, "prompt_path": str(path), "source": source}
    append_jsonl(LEDGER, rec)
    return rec


def record_response(llm_json: str, func_id: str, response: str, *, source: str,
                    model: str = "", pkg: Optional[dict] = None,
                    version: Optional[str] = None) -> dict[str, Any]:
    """LLM 선택 응답 원문을 원장에 남긴다. 응답의 select= 가 func_id 와 다르면 ValueError.
    pkg 는 호출측이 이미 읽은 증거 패키지(없으면 llm_json 에서 읽는다).
    version 을 주면 그 지시문 버전(예: 1단계 v12-en / 2단계 v12-stage2-en)의 가장 최근
    'prompt' 기록에만 응답을 연결한다. 없으면 (옛 동작) 버전과 무관하게 가장 최근 prompt 를
    붙였는데, 원장에 다른 단계의 지시문이 더 최근이면 엉뚱한 버전/해시가 붙는 버그가 있었다."""
    text = response if isinstance(response, str) else str(response)
    if not text.strip():
        raise ValueError("selection_response 가 비었습니다")
    parsed = parse(text)
    if parsed["select"] is not None and str(parsed["select"]) != str(func_id):
        raise ValueError(f"응답의 select={parsed['select']} 가 func_id={func_id} 와 다릅니다")
    known = None
    try:
        pkg = pkg if pkg is not None else json.loads(Path(llm_json).read_text(encoding="utf-8"))
        known = {str(n.get("id")) for n in pkg.get("main_nodes", [])} | {
            str(c.get("decrypt_function_id")) for c in pkg.get("decrypt_candidates", [])}
    except Exception:
        pass
    ps = parse_stages(text, known)
    parsed["stages"] = ps["stages"]
    parsed["stage_issues"] = ps["issues"]
    prompt = _latest("prompt", llm_json, version=version)
    rec = {"type": "response", "id": uuid.uuid4().hex[:12], "at_utc": now(),
           "llm_json": _abs(llm_json), "func_id": str(func_id), "source": source,
           "model": model or None, "parsed": parsed, "response": text,
           "prompt_sha256": prompt.get("prompt_sha256") if prompt else None,
           "prompt_path": prompt.get("prompt_path") if prompt else None,
           "prompt_version": prompt.get("version") if prompt else None}
    append_jsonl(LEDGER, rec)
    return rec


def latest_response(llm_json: str, func_id: str) -> Optional[dict]:
    """같은 (llm_json, func_id)의 가장 최근 응답 기록."""
    return _latest("response", llm_json, func_id)
