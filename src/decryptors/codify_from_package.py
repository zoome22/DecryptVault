#!/usr/bin/env python3
"""
codify_from_package.py — codify 의 도구 쪽 일: 선택 후보 확인, 생성 복호화기 검증·등록
=====================================================================================
codify 는 LLM 이 고른 함수의 흐름(selection_protocol.flow_functions)을 바탕으로 복호화 코드를
짜는 단계다. 코드는 LLM 이 짜고(지시문은 code_protocol), 도구는 다음만 한다.
  1) 선택 함수가 증거 패키지의 후보인지 확인한다(도구는 후보를 대신 고르지 않는다).
  2) LLM 이 짠 `def decrypt(record, password)` 를 계약·안전 검증하고 등록한다
     (out/llm_output/decrypt_code/<패키지>__func<id>.py).
  3) 수식형 알고리즘(algorithm.py)에 넘길 선택 후보의 증거(암호 파라미터)를 읽어 준다.
스킴 분류·내장 복호화기·스킴 템플릿은 두지 않는다. 복호화기는 언제나 선택된 흐름에서 짠
코드이므로, 선택이 틀리면 복호화가 실패한다(검증이 선택에 묶임).
"""
from __future__ import annotations

import os
import sys
from collections import defaultdict
from typing import Any, Optional

try:   # Windows cp949 콘솔에서 유니코드 출력 크래시 방지.
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))   # .../src/decryptors
for _p in (_HERE, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from generated_runner import DECRYPTOR, register, registered_path  # noqa: E402


def pkg_label(path) -> str:
    """llm.json 경로 → 패키지(지갑) 라벨. 생성 복호화기 파일을 지갑별로 가른다.
    예: coinbase-3.151.0_extension.llm.json → coinbase-3.151.0_extension"""
    base = os.path.basename(str(path))
    for suf in (".llm.json", "_llm.json", ".json"):
        if base.endswith(suf):
            return base[: -len(suf)] or "pkg"
    return base or "pkg"


def find_candidate(pkg: dict[str, Any], func_id) -> tuple[Optional[dict], dict[str, Any]]:
    """(후보, 오류 dict). pkg 는 읽어 둔 증거 패키지. 후보가 없으면 오류 dict 에 status·available_funcs."""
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
    """수식형 알고리즘용 선택 후보 증거(pkg 는 읽어 둔 패키지): crypto_parameters 와 이름별 값 집합."""
    c, _ = find_candidate(pkg, func_id)
    if c is None:
        return {}
    g: dict[str, set] = defaultdict(set)
    for cp in c.get("crypto_parameters", []):
        for key in {cp.get("provenance"), cp.get("name")}:
            if key in ("kdf", "cipher", "mac"):
                g[key].add(str(cp.get("value")).lower())
    # KDF 출처 태그가 서로 다른 함수 둘 이상에서 왔으면 비밀번호가 KDF 를 두 번 거친다(전처리).
    kdf_funcs = {str(cp.get("from_func")) for cp in c.get("crypto_parameters", [])
                 if cp.get("provenance") == "kdf" and cp.get("from_func")}
    return {"selected_func": str(func_id), "crypto_parameters": c.get("crypto_parameters", []),
            "kdf": sorted(g["kdf"]), "cipher": sorted(g["cipher"]), "mac": sorted(g["mac"]),
            "password_preprocess_detected": len(kdf_funcs) >= 2}


def _name(path, func_id) -> str:
    return f"{pkg_label(path)}__func{func_id}"


def generated_path_for(path, func_id) -> str:
    """이 패키지·선택 함수로 등록되는 생성 복호화기 경로(등록과 같은 규칙)."""
    return registered_path(_name(path, func_id), DECRYPTOR)


def register_code(path, func_id, decryptor_code: str) -> dict[str, Any]:
    """생성 복호화기를 계약·안전 검증(한 번)하고 등록한다. path 는 패키지 경로(후보 확인은 호출측).
    반환: {status: ok|generated_invalid, generated_path, generated_issues}"""
    reg = register(decryptor_code or "", _name(path, func_id), DECRYPTOR)
    if not reg["ok"]:
        return {"status": "generated_invalid", "selected_func": str(func_id),
                "generated_issues": reg["issues"], "allowed_imports": reg["allowed_imports"],
                "reason": "decryptor_code 가 계약(def decrypt(record, password))·안전 검증을 통과하지 "
                          "못했다. issues 를 보고 고쳐 다시 넘긴다."}
    return {"status": "ok", "selected_func": str(func_id), "generated_path": reg["path"]}
