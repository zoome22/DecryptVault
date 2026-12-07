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

import hashlib
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone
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

try:  # DV_LANG=en language switch — LLM-facing return strings go English.
    from selection_protocol import EN  # type: ignore  # (src)
except Exception:
    EN = False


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


def _rev_name(path, func_id, n: int) -> str:
    """n 차 실행(복호화기 리비전)의 파일 이름. n<=1 이면 접미사 없음, n>=2 면 _n 을 붙인다.
    같은 (패키지·함수)를 서로 다른 코드로 다시 코드화하면 이전 실행 산출물을 덮지 않고
    _2·_3… 로 나뉜다(원장 집계 키는 언제나 base 이름이라 차수 계산은 그대로)."""
    base = _name(path, func_id)
    return base if n <= 1 else f"{base}_{n}"


def run_index(path, func_id) -> int:
    """이 (패키지·함수)로 성공 등록된 서로 다른 복호화기 수(= 현재 실행 차수 n, 최소 1).
    codify·export_verified_flow·run_decrypt 가 같은 값을 읽어 모든 산출물에 같은 _n 접미사를
    붙인다 — n 차 실행이 (n-1)차 산출물을 덮어쓰지 않게 한다."""
    return max(1, len(_revisions(path, func_id)))


def generated_path_for(path, func_id) -> str:
    """현재(가장 최근) 실행 차수의 생성 복호화기 경로. n 차면 <이름>_n.py."""
    return registered_path(_rev_name(path, func_id, run_index(path, func_id)), DECRYPTOR)


# 복호화기 수정 한도: 처음 등록 뒤 실행 실패 보고를 보고 고쳐 다시 등록할 수 있는 횟수.
# 같은 패키지·함수로 등록된 서로 다른 코드(SHA-256)의 수로 센다(같은 코드 재등록은 세지 않음).
# 원장: out/log/codify_revisions.jsonl — 사람이 이 파일에서 해당 줄을 지우면 초기화된다.
#
# 원샷(one-shot) 정책: 0 으로 고정한다. 논문 방법에는 '실패 코드를 고치는' 절차가 없으므로,
# 복호화가 실패한 뒤 같은 함수에 다른 코드를 다시 내는 것을 0회로 막는다(= 함수당 첫 제출만 인정).
# 한도는 (패키지, 함수) 쌍마다 따로 세므로 2단계 함수(예: 110409)는 1단계 함수(예: 113920)의
# '수정'으로 치지 않고 제 함수의 첫 제출로 등록된다 — 두 단계가 각자 1회씩 돌아간다.
# 계약·안전 검증 실패(generated_invalid)는 원장에 남기지 않으므로(아래 참고) 복호화 실패와 구분되며,
# 올바른 계약이 될 때까지의 재제출은 '수정'에 포함되지 않는다.
MAX_FIXES = 0
_REVISION_LEDGER = os.path.join(os.path.dirname(os.path.dirname(_HERE)), "out", "log", "codify_revisions.jsonl")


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
    """{revision: 등록된 서로 다른 코드 수, fixes_left: 남은 수정 횟수}."""
    n = len(_revisions(path, func_id))
    return {"revision": n, "max_fixes": MAX_FIXES, "fixes_left": max(0, MAX_FIXES - max(0, n - 1))}


def register_code(path, func_id, decryptor_code: str) -> dict[str, Any]:
    """생성 복호화기를 계약·안전 검증(한 번)하고 등록한다. path 는 패키지 경로(후보 확인은 호출측).
    반환: {status: ok|generated_invalid|fix_limit_reached, generated_path, generated_issues, revision…}"""
    code = decryptor_code or ""
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
    prior = _revisions(path, func_id)
    if digest not in prior and len(prior) > MAX_FIXES:
        return {"status": "fix_limit_reached", "selected_func": str(func_id), **revision_info(path, func_id),
                "reason": ((f"This function's decryptor may be fixed at most {MAX_FIXES} times after the first "
                            "registration. Do not fix it further; report the last failure (failures) to the user.")
                           if EN else
                           (f"이 함수의 복호화기는 처음 등록 뒤 {MAX_FIXES}회까지만 고칠 수 있다. 더 고치지 말고 "
                            "마지막 실패 보고(failures)를 사용자에게 알린다."))}
    # n 차 실행마다 제 파일(_n)에 등록해 이전 실행 복호화기를 덮어쓰지 않는다.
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
