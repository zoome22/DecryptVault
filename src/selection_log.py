"""Ledger of selection prompts, saved as out/log/selection_prompts/<sha12>.txt, and raw LLM responses
in selection_responses.jsonl.

Responses are stored verbatim; values read from them go in parsed.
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
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    """Skips malformed lines."""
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
    """select=/kdf=/cipher= lines from the response; the last one wins, None if absent."""
    found: dict[str, str | None] = {"select": None, "kdf": None, "cipher": None}
    for key, val in _FIELD.findall(response or ""):
        val = val.strip().strip("`<>")
        if key.lower() == "select":  # also accept 'select=func 16019'
            val = re.sub(r"^func\s*", "", val, flags=re.I).strip()
        found[key.lower()] = val or None
    return found


# Analysis line: starts with a stage symbol and ends with {func a, b}. Rounds are written ②-2.
_STAGE = re.compile(r"^\s*([①②③④⑤⑥⑦⑧])(?:\s*-\s*(\d+))?\s*[^\n]*$", re.M)
_FUNCS = re.compile(r"\{\s*func\s*([^}]*)\}", re.I)
# ①~④ are stage 1, the outer vault; ⑤~⑧ are stage 2, the inner record. Same role order.
SLOT_KIND = {"①": "storage", "②": "kdf", "③": "decrypt", "④": "verify",
             "⑤": "storage", "⑥": "kdf", "⑦": "decrypt", "⑧": "verify"}


def parse_stages(response: str, known_ids: set | None = None) -> dict[str, Any]:
    """Parse analysis lines into stages. Format problems and ids outside known_ids go to issues."""
    stages, issues = [], []
    for m in _STAGE.finditer(response or ""):
        line = m.group(0).strip()
        slot, rnd = m.group(1), int(m.group(2) or 1)
        fm = _FUNCS.search(line)
        raw = re.split(r"[,\s]+", fm.group(1)) if fm else []
        funcs = [f for x in raw if x.strip() and (f := x.strip().lstrip("func").strip())]
        text = _FUNCS.sub("", line).strip()
        body = re.sub(r"^[①②③④⑤⑥⑦⑧](?:\s*-\s*\d+)?\s*", "", text)
        # status is an English token whatever the response language.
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
        issues.append("no analysis stage lines ① to ④ found" if EN else "분석 단계 줄(①~④)을 찾지 못함")
    sel = parse(response)["select"]
    if sel and stages and not any(sel in st["functions"] for st in stages):
        issues.append(f"select={sel} is not in any stage's {{func}}" if EN
                      else f"select={sel} 가 어느 단계의 {{func}}에도 없음")
    return {"stages": stages, "issues": issues}


def record_prompt(llm_json: str, prompt: str, version: str, source: str) -> dict[str, Any]:
    """Save the full prompt under its sha and append a 'prompt' entry to the ledger."""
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
    """Append the raw response to the ledger. ValueError if select= differs from func_id.

    With version, links to the latest prompt of that version so stage 1 and stage 2 prompts don't mix.
    """
    text = response if isinstance(response, str) else str(response)
    if not text.strip():
        raise ValueError("selection_response is empty" if EN else "selection_response 가 비었습니다")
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
