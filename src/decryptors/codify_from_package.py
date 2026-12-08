"""codify 의 도구 쪽 일: 선택 후보 확인, 생성 복호화기의 계약·안전 검증·등록, 후보 증거 읽기.

내장 복호화기·스킴 템플릿은 일부러 두지 않는다. 선택이 틀리면 복호화도 실패해야 하기 때문이다.
"""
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

with contextlib.suppress(Exception):  # Windows cp949 콘솔에서 유니코드 출력이 죽지 않게
    sys.stdout.reconfigure(encoding="utf-8")


def pkg_label(path) -> str:
    """llm.json 경로 → 패키지(지갑) 라벨. 생성 복호화기 파일 이름에 쓴다."""
    base = os.path.basename(str(path))
    for suf in (".llm.json", "_llm.json", ".json"):
        if base.endswith(suf):
            return base[: -len(suf)] or "pkg"
    return base or "pkg"


def find_candidate(pkg: dict[str, Any], func_id) -> tuple[dict | None, dict[str, Any]]:
    """(후보, 오류 dict). 후보를 못 찾으면 오류 dict 에 status·available_funcs 를 담는다."""
    cands = pkg.get("decrypt_candidates") or []
    available = [str(c.get("decrypt_function_id")) for c in cands]
    if not cands:
        return None, {"status": "no_candidates", "reason": "복호화 후보가 0개다."}
    if not str(func_id or "").strip():
        return None, {"status": "func_id_required", "available_funcs": available,
                      "reason": "LLM 이 고른 func_id 가 필요하다(도구는 후보를 대신 고르지 않는다)."}
    c = next((x for x in cands if str(x.get("decrypt_function_id")) == str(func_id)), None)
    if c is None:
        return None, {"status": "func_not_in_candidates", "requested_func": str(func_id),
                      "available_funcs": available, "reason": "요청한 func_id 가 후보에 없다."}
    return c, {}


def candidate_evidence(pkg: dict[str, Any], func_id) -> dict[str, Any]:
    """수식형 알고리즘용 선택 후보 증거: crypto_parameters 와 kdf·cipher·mac 이름별 값."""
    c, _ = find_candidate(pkg, func_id)
    if c is None:
        return {}
    params = c.get("crypto_parameters", [])
    g: dict[str, set] = defaultdict(set)
    for cp in params:
        for key in {cp.get("provenance"), cp.get("name")}:
            if key in ("kdf", "cipher", "mac"):
                g[key].add(str(cp.get("value")).lower())
    # KDF 출처 태그가 서로 다른 함수 둘 이상에서 왔으면 비밀번호가 KDF 를 두 번 거친다(전처리).
    kdf_funcs = {str(cp.get("from_func")) for cp in params
                 if cp.get("provenance") == "kdf" and cp.get("from_func")}
    return {"selected_func": str(func_id), "crypto_parameters": params,
            "kdf": sorted(g["kdf"]), "cipher": sorted(g["cipher"]), "mac": sorted(g["mac"]),
            "password_preprocess_detected": len(kdf_funcs) >= 2}


def _name(path, func_id) -> str:
    return f"{pkg_label(path)}__func{func_id}"


def _rev_name(path, func_id, n: int) -> str:
    """n 차 실행의 파일 이름. n>=2 면 _n 을 붙여 이전 실행 산출물을 덮지 않는다."""
    base = _name(path, func_id)
    return base if n <= 1 else f"{base}_{n}"


def run_index(path, func_id) -> int:
    """현재 실행 차수 n(이 패키지·함수로 등록된 서로 다른 복호화기 수, 최소 1).

    codify·export_verified_flow·run_decrypt 가 같은 값을 읽어 산출물에 같은 _n 접미사를 붙인다."""
    return max(1, len(_revisions(path, func_id)))


def generated_path_for(path, func_id) -> str:
    """현재 실행 차수의 생성 복호화기 경로."""
    return registered_path(_rev_name(path, func_id, run_index(path, func_id)), DECRYPTOR)


# 복호화기 수정 한도. (패키지, 함수) 쌍마다 등록된 서로 다른 코드(SHA-256) 수로 센다.
# 0 이면 함수당 첫 제출만 인정한다. 계약·안전 검증 실패(generated_invalid)는 원장에 남기지 않으므로
# 수정 횟수에 들지 않는다.
MAX_FIXES = 0
_REVISION_LEDGER = str(Path(__file__).resolve().parents[2] / "out" / "log" / "codify_revisions.jsonl")


def _revisions(path, func_id) -> list[str]:
    """이 패키지·함수로 등록된 코드 해시(등록 순, 중복 제거)."""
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
    """{revision: 등록된 서로 다른 코드 수, max_fixes, fixes_left}."""
    n = len(_revisions(path, func_id))
    return {"revision": n, "max_fixes": MAX_FIXES, "fixes_left": max(0, MAX_FIXES - max(0, n - 1))}


def _fix_limit_reason() -> str:
    if EN:
        limit = ("only the first submission counts" if MAX_FIXES == 0 else
                 f"it may be fixed at most {MAX_FIXES} times after the first registration")
        return f"For this function's decryptor {limit}. Do not resubmit; report the last failure to the user."
    limit = "첫 제출만 인정한다" if MAX_FIXES == 0 else f"처음 등록 뒤 {MAX_FIXES}회까지만 고칠 수 있다"
    return f"이 함수의 복호화기는 {limit}. 다시 내지 말고 마지막 실패 보고(failures)를 사용자에게 알린다."


def register_code(path, func_id, decryptor_code: str) -> dict[str, Any]:
    """생성 복호화기를 계약·안전 검증하고 등록한다. status 는 ok|generated_invalid|fix_limit_reached.

    path 는 패키지 경로이고, 후보 확인은 호출측이 한다."""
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
                "reason": ("decryptor_code did not pass the contract (def decrypt(record, password)) and safety "
                           "checks. See issues, fix it, and pass it again." if EN else
                           "decryptor_code 가 계약(def decrypt(record, password))·안전 검증을 통과하지 "
                           "못했다. issues 를 보고 고쳐 다시 넘긴다.")}
    if digest not in prior:
        os.makedirs(os.path.dirname(_REVISION_LEDGER), exist_ok=True)
        with open(_REVISION_LEDGER, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"name": _name(path, func_id), "sha256": digest,
                                 "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}) + "\n")
    return {"status": "ok", "selected_func": str(func_id), "generated_path": reg["path"],
            **revision_info(path, func_id)}
