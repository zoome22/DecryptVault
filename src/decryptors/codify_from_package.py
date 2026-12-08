"""codify helpers: candidate lookup, generated decryptor validation and registration, candidate evidence.

There are no built-in decryptors. A wrong selection should make decryption fail."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from selection_protocol import EN

from .generated_runner import DECRYPTOR, register, registered_path

with contextlib.suppress(Exception):  # keep Unicode output from crashing a cp949 Windows console
    sys.stdout.reconfigure(encoding="utf-8")


def pkg_label(path) -> str:
    """Package (wallet) label from an llm.json path. Used in generated decryptor file names."""
    base = os.path.basename(str(path))
    for suf in (".llm.json", "_llm.json", ".json"):
        if base.endswith(suf):
            return base[: -len(suf)] or "pkg"
    return base or "pkg"


def find_candidate(pkg: dict[str, Any], func_id) -> tuple[dict | None, dict[str, Any]]:
    """Returns (candidate, error dict). On a miss the error dict has status and available_funcs."""
    cands = pkg.get("decrypt_candidates") or []
    available = [str(c.get("decrypt_function_id")) for c in cands]
    if not cands:
        return None, {"status": "no_candidates", "reason": "The package has no decryption candidates." if EN else "복호화 후보가 0개다."}
    if not str(func_id or "").strip():
        return None, {"status": "func_id_required", "available_funcs": available,
                      "reason": ("Pass the func_id you chose; the tool does not pick one." if EN else
                                 "LLM 이 고른 func_id 가 필요하다(도구는 후보를 대신 고르지 않는다).")}
    c = next((x for x in cands if str(x.get("decrypt_function_id")) == str(func_id)), None)
    if c is None:
        return None, {"status": "func_not_in_candidates", "requested_func": str(func_id),
                      "available_funcs": available, "reason": "func_id is not a candidate." if EN else "요청한 func_id 가 후보에 없다."}
    return c, {}


def candidate_evidence(pkg: dict[str, Any], func_id) -> dict[str, Any]:
    """Evidence for the selected candidate: crypto_parameters plus kdf, cipher and mac values by name."""
    c, _ = find_candidate(pkg, func_id)
    if c is None:
        return {}
    params = c.get("crypto_parameters", [])
    g: dict[str, set] = defaultdict(set)
    for cp in params:
        for key in {cp.get("provenance"), cp.get("name")}:
            if key in ("kdf", "cipher", "mac"):
                g[key].add(str(cp.get("value")).lower())
    # KDF tags from two or more functions mean the password goes through a KDF twice (preprocessing).
    kdf_funcs = {str(cp.get("from_func")) for cp in params
                 if cp.get("provenance") == "kdf" and cp.get("from_func")}
    return {"selected_func": str(func_id), "crypto_parameters": params,
            "kdf": sorted(g["kdf"]), "cipher": sorted(g["cipher"]), "mac": sorted(g["mac"]),
            "password_preprocess_detected": len(kdf_funcs) >= 2}


def _name(path, func_id) -> str:
    return f"{pkg_label(path)}__func{func_id}"


def _rev_name(path, func_id, n: int) -> str:
    base = _name(path, func_id)
    return base if n <= 1 else f"{base}_{n}"


def run_index(path, func_id) -> int:
    """Number of distinct decryptors registered for this package and function, at least 1.

    Used as the _n suffix on output files."""
    return max(1, len(_revisions(path, func_id)))


def generated_path_for(path, func_id) -> str:
    return registered_path(_rev_name(path, func_id, run_index(path, func_id)), DECRYPTOR)


# Decryptor fix limit, counted as distinct code hashes (SHA-256) per (package, function).
# 0 means only the first submission counts. Contract or safety failures (generated_invalid) are not
# written to the ledger, so they don't count as fixes.
MAX_FIXES = 0
_REVISION_LEDGER = str(Path(__file__).resolve().parents[2] / "out" / "log" / "codify_revisions.jsonl")


def _revisions(path, func_id) -> list[str]:
    key = _name(path, func_id)
    seen: list[str] = []
    if os.path.exists(_REVISION_LEDGER):
        with open(_REVISION_LEDGER, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("name") == key and r.get("sha256") not in seen:
                    seen.append(r.get("sha256"))
    return seen


def revision_info(path, func_id) -> dict[str, Any]:
    """{revision: distinct registered code count, max_fixes, fixes_left}."""
    n = len(_revisions(path, func_id))
    return {"revision": n, "max_fixes": MAX_FIXES, "fixes_left": max(0, MAX_FIXES - max(0, n - 1))}


def _fix_limit_reason() -> str:
    if EN:
        limit = ("only the first submission counts" if MAX_FIXES == 0 else
                 f"it may be fixed at most {MAX_FIXES} times after the first registration")
        return f"For this function's decryptor {limit}. Do not resubmit; give the user the last failure report."
    limit = "첫 제출만 인정한다" if MAX_FIXES == 0 else f"처음 등록 뒤 {MAX_FIXES}회까지만 고칠 수 있다"
    return f"이 함수의 복호화기는 {limit}. 다시 내지 말고 마지막 실패 보고(failures)를 사용자에게 알린다."


def register_code(path, func_id, decryptor_code: str) -> dict[str, Any]:
    """Validate a generated decryptor (contract and safety) and register it.

    status is ok|generated_invalid|fix_limit_reached. path is the package path; the caller checks
    the candidate."""
    code = decryptor_code or ""
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    prior = _revisions(path, func_id)
    if digest not in prior and len(prior) > MAX_FIXES:
        return {"status": "fix_limit_reached", "selected_func": str(func_id), **revision_info(path, func_id),
                "reason": _fix_limit_reason()}
    k = prior.index(digest) + 1 if digest in prior else len(prior) + 1
    reg = register(code, _rev_name(path, func_id, k), DECRYPTOR)
    if not reg["ok"]:
        return {"status": "generated_invalid", "selected_func": str(func_id),
                "generated_issues": reg["issues"], "allowed_imports": reg["allowed_imports"],
                "reason": ("decryptor_code failed the contract (def decrypt(record, password)) or safety checks. "
                           "Fix the listed issues and send it again." if EN else
                           "decryptor_code 가 계약(def decrypt(record, password))·안전 검증을 통과하지 "
                           "못했다. issues 를 보고 고쳐 다시 넘긴다.")}
    if digest not in prior:
        os.makedirs(os.path.dirname(_REVISION_LEDGER), exist_ok=True)
        with open(_REVISION_LEDGER, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"name": _name(path, func_id), "sha256": digest,
                                 "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}) + "\n")
    return {"status": "ok", "selected_func": str(func_id), "generated_path": reg["path"],
            **revision_info(path, func_id)}
