"""선택 지시문(out/log/selection_prompts/<sha12>.txt)과 LLM 응답 원문(selection_responses.jsonl)의 원장.

응답은 가공하지 않고 저장하고, 읽어 낸 값은 parsed 에 따로 둔다.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from selection_protocol import EN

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
    """jelly_mcp 의 원장도 이 함수를 쓴다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    """깨진 줄은 건너뛴다."""
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        with contextlib.suppress(json.JSONDecodeError):
            out.append(json.loads(line))
    return out


def _latest(rtype: str, llm_json: str, func_id: str | None = None,
            version: str | None = None) -> dict | None:
    key = _abs(llm_json)
    hit = None
    for r in read_jsonl(LEDGER):
        if r.get("type") == rtype and r.get("llm_json") == key and (
                func_id is None or r.get("func_id") == str(func_id)) and (
                version is None or r.get("version") == version):
            hit = r
    return hit


def parse(response: str) -> dict[str, str | None]:
    """응답의 select=/kdf=/cipher= 줄(마지막 값). 없으면 None."""
    found: dict[str, str | None] = {"select": None, "kdf": None, "cipher": None}
    for key, val in _FIELD.findall(response or ""):
        val = val.strip().strip("`<>")
        if key.lower() == "select":  # 'select=func 16019' 도 받는다
            val = re.sub(r"^func\s*", "", val, flags=re.I).strip()
        found[key.lower()] = val or None
    return found


# 분석 줄: 단계 기호(라운드 표기 ②-2 포함)로 시작하고 줄 끝에 {func a, b}.
_STAGE = re.compile(r"^\s*([①②③④⑤⑥⑦⑧])(?:\s*-\s*(\d+))?\s*[^\n]*$", re.M)
_FUNCS = re.compile(r"\{\s*func\s*([^}]*)\}", re.I)
# ①~④ 는 1단계(외부 vault), ⑤~⑧ 은 2단계(내부 레코드). 역할 순서는 같다.
SLOT_KIND = {"①": "storage", "②": "kdf", "③": "decrypt", "④": "verify",
             "⑤": "storage", "⑥": "kdf", "⑦": "decrypt", "⑧": "verify"}


def parse_stages(response: str, known_ids: set | None = None) -> dict[str, Any]:
    """분석 줄을 단계 목록으로 읽는다. 형식 오류와 known_ids 밖의 함수 id 는 issues 로 보고한다."""
    stages, issues = [], []
    for m in _STAGE.finditer(response or ""):
        line = m.group(0).strip()
        slot, rnd = m.group(1), int(m.group(2) or 1)
        fm = _FUNCS.search(line)
        raw = re.split(r"[,\s]+", fm.group(1)) if fm else []
        funcs = [f for x in raw if x.strip() and (f := x.strip().lstrip("func").strip())]
        text = _FUNCS.sub("", line).strip()
        body = re.sub(r"^[①②③④⑤⑥⑦⑧](?:\s*-\s*\d+)?\s*", "", text)
        # 응답 언어와 무관하게 status 는 영어 토큰으로 정규화한다.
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
    if known_ids is not None:
        issues += [f"function id not in package: {f}" if EN else f"패키지에 없는 함수 id: {f}"
                   for st in stages for f in st["functions"] if f not in known_ids]
    if not stages:
        issues.append("analysis stage lines (①–④) not found" if EN else "분석 단계 줄(①~④)을 찾지 못함")
    sel = parse(response)["select"]
    if sel and stages and not any(sel in st["functions"] for st in stages):
        issues.append(f"select={sel} is not in any stage's {{func}}" if EN
                      else f"select={sel} 가 어느 단계의 {{func}}에도 없음")
    return {"stages": stages, "issues": issues}


def record_prompt(llm_json: str, prompt: str, version: str, source: str) -> dict[str, Any]:
    """지시문 전문을 sha 이름으로 저장하고 원장에 'prompt' 기록을 남긴다."""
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
                    model: str = "", pkg: dict | None = None,
                    version: str | None = None) -> dict[str, Any]:
    """응답 원문을 원장에 남긴다. select= 가 func_id 와 다르면 ValueError.

    version 을 주면 그 버전의 가장 최근 prompt 기록에 연결한다(1·2단계 지시문이 섞이지 않게).
    """
    text = response if isinstance(response, str) else str(response)
    if not text.strip():
        raise ValueError("selection_response 가 비었습니다")
    parsed = parse(text)
    if parsed["select"] is not None and str(parsed["select"]) != str(func_id):
        raise ValueError(f"응답의 select={parsed['select']} 가 func_id={func_id} 와 다릅니다")
    known = None
    with contextlib.suppress(Exception):
        pkg = pkg if pkg is not None else json.loads(Path(llm_json).read_text(encoding="utf-8"))
        known = {str(n.get("id")) for n in pkg.get("main_nodes", [])} | {
            str(c.get("decrypt_function_id")) for c in pkg.get("decrypt_candidates", [])}
    ps = parse_stages(text, known)
    parsed["stages"] = ps["stages"]
    parsed["stage_issues"] = ps["issues"]
    prompt = _latest("prompt", llm_json, version=version) or {}
    rec = {"type": "response", "id": uuid.uuid4().hex[:12], "at_utc": now(),
           "llm_json": _abs(llm_json), "func_id": str(func_id), "source": source,
           "model": model or None, "parsed": parsed, "response": text,
           "prompt_sha256": prompt.get("prompt_sha256"),
           "prompt_path": prompt.get("prompt_path"),
           "prompt_version": prompt.get("version")}
    append_jsonl(LEDGER, rec)
    return rec


def latest_response(llm_json: str, func_id: str) -> dict | None:
    return _latest("response", llm_json, func_id)


def latest_prompt(llm_json: str) -> dict | None:
    return _latest("prompt", llm_json)
