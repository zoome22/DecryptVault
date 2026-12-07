# -*- coding: utf-8 -*-
"""함수 선택 프로토콜(v12) — 도구가 LLM 에 주는 선택·분석 지시문.

증거 패키지(*.llm.json)에서 다음만 그려 템플릿에 끼워 넣는다.
  - 후보: 라이브러리 표시(JSON_wallet·lowlevel_library)가 없는 후보만. 표시 후보는 id 와 표시
    이름 한 줄로만 알린다(기준상 모두 제외되므로 소스를 싣지 않는다).
  - 후보 카드: 암호 파라미터 값(값@찾은 함수 id)과 패키지의 소스(공백 압축, 800자).
  - 흐름: 후보마다 그 후보를 지나는 호출 경로(조상·자손), 같은 부모가 부르는 형제와 그 자손,
    복호화 출력 체인의 함수만 남긴 흐름 함수 목록·호출 관계·소스.
분석은 이 한 번의 호출에서 끝난다. 코드 작성 단계(code_protocol)는 선택된 흐름의 소스만 받는다.
지갑명·정답·설치 vault 에 의존하지 않는다.
"""
from __future__ import annotations

import collections
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

# 언어 스위치: DV_LANG=en 이면 영어 지시문·고정 문구를 쓴다. 기본(미설정)은 한국어로,
# 과거(한국어) 실행을 그대로 재현한다. 구조·규칙·후보 선정·수치는 바꾸지 않는다(번역만).
EN = os.environ.get("DV_LANG", "").lower() == "en"

VERSION = "v12-en" if EN else "v12"

# 라이브러리 표시(논문 3장): JSON 지갑 가져오기(JSON_wallet)·저수준 암호 라이브러리(lowlevel_library).
LIB_FLAGS = ("JSON_wallet", "lowlevel_library")

# 후보·흐름 함수 소스 조각 길이(코드 작성 지시문도 같은 값). 이보다 긴 후보는 모듈 전체를 감싼 함수다.
SNIPPET_CHARS = 800

_TEMPLATE_KO = """증거 패키지만 근거로 판단한다.

[과제] 저장된 vault 레코드와 비밀번호로 영속 seed vault를 복호화하는 함수 하나를 후보에서 고르고, 그 복호화 흐름을 분석한다.

[기준] 흐름완결성은 vault 복호화 흐름이 네 단계(vault 로드, KDF, 복호화, 평문 해석)를 얼마나 충족하는지이다. 후보마다 흐름 함수의 소스와 호출 관계로 네 단계의 충족 정도와 값의 출처(저장 레코드에서 오는지)를 비교해 가장 높은 것을 고른다.

[출력]
이유: 한 문장
분석: 네 단계를 한 줄씩, 코드로 옮길 수 있게 구체적으로 쓰고 줄 끝에 그 일을 하는 함수를 {func <id>, …}로 적는다. 증거에 없으면 '미확인'.
①vault 로드: 저장 위치·형식, 필드와 인코딩
②KDF: 비밀번호 처리, KDF 이름, 파라미터 값과 출처
③복호화: 암호·모드, nonce·IV, MAC·태그 검증
④평문 해석: 평문 형식과 꺼내는 값
역할은 흐름이 요구하면 반복된다. 반복되는 역할은 라운드 번호를 붙여 잇고(예: ②-2), 한 라운드의 산출값이 다음 라운드의 어느 입력으로 들어가는지 적는다.
select=<func id>
kdf=<KDF 또는 미확인>
cipher=<암호·모드 또는 미확인>

---- 증거 패키지 ----
{CANDIDATES}

{FLOW}
----
"""

# 영어판(DV_LANG=en). final_run_en/prompts/stage1_v12-en.txt 와 글자까지 같다.
_TEMPLATE_EN = """Base your judgment only on the evidence package.

[Task] From the candidates, choose the one function that decrypts the persistent seed vault using the stored vault record and the password, and analyze its decryption flow.

[Criterion] Flow completeness is how fully a vault-decryption flow satisfies the four stages (vault load, KDF, decryption, plaintext interpretation). For each candidate, use the sources of its flow functions and their call relations to compare how fully the four stages are satisfied and where the values come from (whether they come from the stored record), and choose the highest.

[Output]
Reason: one sentence
Analysis: one line per stage, specific enough to be translated into code; at the end of each line, write the functions that do that work as {func <id>, …}. If it is not in the evidence, write 'unconfirmed'.
①Vault load: storage location and format, fields and encoding
②KDF: password processing, KDF name, parameter values and their source
③Decryption: cipher and mode, nonce/IV, MAC/tag verification
④Plaintext interpretation: plaintext format and the value extracted
A role repeats if the flow requires it. Number a repeated role by round (e.g., ②-2), and state which input of the next round each round's output feeds into.
select=<func id>
kdf=<KDF or unconfirmed>
cipher=<cipher and mode, or unconfirmed>

---- Evidence package ----
{CANDIDATES}

{FLOW}
----
"""

TEMPLATE = _TEMPLATE_EN if EN else _TEMPLATE_KO

# 지시문에 박히는 고정 문구(한/영). final_run_en/prompts/labels_en.md 대응표 그대로.
HDR_CANDIDATES = "## Candidates" if EN else "## 후보"
LIB_EXCLUDE_NOTE = (
    "Excluded by library flag (JSON_wallet = external keystore import, "
    "lowlevel_library = generic cipher-mode library): " if EN else
    "라이브러리 표시로 제외(JSON_wallet=외부 keystore 가져오기, lowlevel_library=범용 "
    "암호 모드 라이브러리): ")
PARAMS_LABEL = "- Parameters (value@function): " if EN else "- 파라미터(값@함수): "
NO_SOURCE_EXTRACT = "(source extraction failed)" if EN else "(소스 추출 실패)"
HDR_FLOW_PER = "## Flow functions per candidate" if EN else "## 후보별 흐름 함수"
HDR_CALL_RELATIONS = "## Call relations" if EN else "## 호출 관계"
HDR_FLOW_SOURCES = "## Flow function sources" if EN else "## 흐름 함수 소스"
NONE_WORD = "none" if EN else "없음"
NO_SOURCE_PKG = "(no source in package)" if EN else "(패키지에 소스 없음)"


def _is_library(c: dict[str, Any]) -> bool:
    return any(c.get(k) for k in LIB_FLAGS)


# ── 패키지 읽기 공통(선택·코드 작성 지시문이 함께 쓴다) ─────────────────────────
def num_key(x: str):
    """함수 id 정렬 키(숫자 id 는 수 크기순, 그 밖은 뒤로)."""
    return (not x.isdigit(), int(x) if x.isdigit() else 0, x)


def nodes_by_id(pkg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(n.get("id")): n for n in pkg.get("main_nodes", [])}


def edges(pkg: dict[str, Any]) -> list[tuple[str, str]]:
    return [(str(e.get("caller")), str(e.get("callee"))) for e in pkg.get("main_edges", [])]


def callee_map(edge_list: list[tuple[str, str]], ids: set[str]) -> dict[str, list[str]]:
    """ids 안의 호출 관계를 호출자별 피호출자 목록으로(정렬, 중복 제거)."""
    out: dict[str, list[str]] = {}
    for a, b in sorted({(a, b) for a, b in edge_list if a in ids and b in ids},
                       key=lambda e: (num_key(e[0]), num_key(e[1]))):
        out.setdefault(a, []).append(b)
    return out


def code_of(byid: dict[str, dict[str, Any]], fid: str) -> str:
    """패키지에 실린 함수 소스(공백 압축본)를 지시문 조각 길이로."""
    return (byid.get(fid, {}).get("code") or "").strip()[:SNIPPET_CHARS]


def _snippets(func_ids: list[str], jelly: Optional[str], src_dir: Optional[str]) -> dict[str, Optional[str]]:
    """패키지에 소스가 없는 후보만 Jelly 위치로 소스를 뽑는다. 입력이 없거나 실패하면 None."""
    if not jelly or not func_ids:
        return {}
    from jelly_subgraph_v2 import get_source, load_inputs  # type: ignore  (같은 src/)

    jd, sources = load_inputs(jelly, src_dir)
    out: dict[str, Optional[str]] = {}
    for fid in func_ids:
        loc = jd.get("functions", {}).get(str(fid))
        try:
            out[fid] = get_source(loc, sources)[:SNIPPET_CHARS] if loc else None
        except Exception:
            out[fid] = None
    return out


def flow_functions(c: dict[str, Any], edges: list[tuple[str, str]]) -> set[str]:
    """후보 c 의 묶음(node_ids)에서 흐름에 드는 함수: 후보의 조상·자손, 같은 부모가 부르는
    형제와 그 자손, 복호화 출력 체인(decrypt_output)이 가리키는 함수. 후보 자신을 포함한다."""
    fid = str(c["decrypt_function_id"])
    group = {str(x) for x in (c.get("node_ids") or [])} | {fid}
    down: dict[str, set[str]] = collections.defaultdict(set)
    up: dict[str, set[str]] = collections.defaultdict(set)
    for a, b in edges:
        if a in group and b in group:
            down[a].add(b)
            up[b].add(a)

    def reach(start: set[str], adj: dict[str, set[str]]) -> set[str]:
        seen, stack = set(start), list(start)
        while stack:
            for y in adj[stack.pop()]:
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        return seen

    siblings = set().union(*(down[p] for p in up[fid])) if up[fid] else set()
    chain = set()
    for cp in c.get("crypto_parameters", []):
        if cp.get("provenance") == "decrypt_output":
            chain |= set(re.findall(r"\b(\d{2,})\b", str(cp.get("value")))) & group
    return reach({fid}, up) | reach({fid}, down) | reach(siblings, down) | chain


def render_candidates(pkg: dict[str, Any], jelly: Optional[str] = None,
                      src_dir: Optional[str] = None, include_libs: bool = False) -> str:
    """라이브러리 표시가 없는 후보를 '## 후보' 절로 그리고, 표시 후보는 한 줄로 알린다.
    include_libs=True(2단계 선택)면 라이브러리 표시 후보도 카드로 싣고 표시 이름만 괄호로 적는다."""
    cands = pkg.get("decrypt_candidates", [])
    byid = nodes_by_id(pkg)
    keep = [c for c in cands if include_libs or not _is_library(c)]
    libs = [] if include_libs else [c for c in cands if _is_library(c)]
    missing = [str(c["decrypt_function_id"]) for c in keep if not code_of(byid, str(c["decrypt_function_id"]))]
    snips = _snippets(missing, jelly, src_dir)
    lines = [HDR_CANDIDATES + "\n"]
    if libs:
        lines.append(LIB_EXCLUDE_NOTE
                     + ", ".join(f"func {c['decrypt_function_id']}({'·'.join(k for k in LIB_FLAGS if c.get(k))})"
                                 for c in libs) + "\n")
    for c in keep:
        fid = str(c["decrypt_function_id"])
        seen, cps = set(), []
        for x in c.get("crypto_parameters", []):
            item = f"{x['name']}={x['value']}@{x.get('from_func')}"
            if item not in seen:
                seen.add(item)
                cps.append(item)
        code = code_of(byid, fid) or (snips.get(fid) or "").strip()[:SNIPPET_CHARS]
        if include_libs:
            flag = "·".join(k for k in LIB_FLAGS if c.get(k))
            # 순위·상태는 싣지 않는다(LLM 에 넘기는 후보 목록에 rank·완전/부분/불충분 비노출).
            # 라이브러리 표시는 1단계 제외 줄처럼 이름만 괄호로 남긴다.
            lines.append(f"### func {fid} ({flag})" if flag else f"### func {fid}")
        else:
            lines.append(f"### func {fid}")
        if cps:
            lines.append(f"{PARAMS_LABEL}{'; '.join(cps)}")
        lines.append("```js\n" + (code or NO_SOURCE_EXTRACT) + "\n```\n")
    return "\n".join(lines).rstrip()


def candidate_flows(pkg: dict[str, Any], include_libs: bool = False) -> dict[str, set[str]]:
    """후보마다 흐름 함수 집합(후보 자신 포함). 지시문·집계가 함께 쓴다.
    include_libs=True(2단계 선택)면 라이브러리 표시 후보(내부 keystore 복호화기)도 포함한다."""
    el = edges(pkg)
    return {str(c["decrypt_function_id"]): flow_functions(c, el)
            for c in pkg.get("decrypt_candidates", []) if include_libs or not _is_library(c)}


def render_flow(pkg: dict[str, Any], include_libs: bool = False) -> str:
    """후보별 흐름 함수·호출 관계(합집합 한 번)·흐름 함수 소스(후보가 아닌 함수만 한 번씩)."""
    cand_ids = {str(c["decrypt_function_id"]) for c in pkg.get("decrypt_candidates", [])}
    byid = nodes_by_id(pkg)
    lines = [HDR_FLOW_PER]
    union: set[str] = set()
    shared: list[str] = []
    for fid, flow in candidate_flows(pkg, include_libs).items():
        union |= flow
        members = sorted(flow - {fid}, key=num_key)
        lines.append(f"- func {fid}: {', '.join(members) if members else NONE_WORD}")
        shared += [i for i in sorted(flow, key=num_key) if i not in cand_ids and i not in shared]
    callees = callee_map(edges(pkg), union)
    lines.append("\n" + HDR_CALL_RELATIONS)
    lines += [f"- {a} → {', '.join(bs)}" for a, bs in callees.items()] or ["- " + NONE_WORD]
    lines.append("\n" + HDR_FLOW_SOURCES)
    if not shared:
        lines.append(NONE_WORD)
    for nid in shared:
        code = code_of(byid, nid)
        lines.append(f"### func {nid}\n```js\n" + (code or NO_SOURCE_PKG) + "\n```")
    return "\n".join(lines)


def shown_functions(pkg: dict[str, Any]) -> dict[str, set[str]]:
    """지시문에 소스가 실리는 함수(후보·흐름 함수) — 'LLM 전달 함수' 집계용."""
    flows = candidate_flows(pkg)
    cand = set(flows)
    return {"candidates": cand, "flow": set().union(*flows.values()) - cand if flows else set()}


def build_prompt(pkg: dict[str, Any], jelly: Optional[str] = None,
                 src_dir: Optional[str] = None) -> str:
    """v12 선택·분석 지시문 전문(증거 패키지 포함)."""
    return (TEMPLATE.replace("{CANDIDATES}", render_candidates(pkg, jelly, src_dir))
            .replace("{FLOW}", render_flow(pkg)))


def build_prompt_for(pkg: dict[str, Any]) -> str:
    """패키지 → 지시문. 소스가 빠진 후보는 패키지에 기록된 입력(inputs.jelly·src_dir)으로 채운다."""
    inputs = pkg.get("inputs") or {}
    return build_prompt(pkg, inputs.get("jelly"), inputs.get("src_dir"))


def build_prompt_from_file(llm_json: str) -> str:
    return build_prompt_for(json.loads(Path(llm_json).read_text(encoding="utf-8")))


# ── 2단계 선택(vault indirection) ────────────────────────────────────────────
# 1단계 복호화 평문이 종결 시드가 아니라 저장소의 다른 암호화 레코드를 가리키는 포인터일 때,
# 그 '내부 레코드'를 복호화하는 함수를 후보에서 '새로' 고르고 분석하는 지시문이다. 1단계 선택과
# 달리 (1) 과제가 포인터가 가리킨 내부 레코드로 좁혀지고, (2) 기준이 흐름완결성이 아니라 '내부
# 레코드 암호 스킴 일치'이며, (3) 1단계에서 라이브러리로 제외된 후보(외부 keystore 가져오기 =
# 내부 keystore 복호화기)도 후보에 포함된다. 분석은 ⑤~⑧(1단계 ①~④에 이어지는 역할 순서)로 쓴다.
VERSION_STAGE2 = "v12-stage2-en" if EN else "v12-stage2"

_STAGE2_TEMPLATE_KO = """증거 패키지만 근거로 판단한다.

[맥락] 1단계 복호화 평문이 최종 니모닉이 아니라 저장소의 다른 암호화 레코드를 가리키는 '포인터'였다(vault indirection). 1단계 함수는 이미 정해졌고, 이제 그 포인터가 가리킨 '내부 레코드'를 복호화하는 함수를 후보에서 새로 고르고 분석한다.

[과제] 포인터가 가리킨 내부 레코드(아래 [내부 레코드 구조])를 복호화하는 함수 하나를 후보에서 고르고, 그 복호화 흐름(⑤~⑧)을 분석한다. 내부 레코드는 Web3 keystore v3 / wallet-core StoredKey 형식이 흔하다: crypto{cipher, cipherparams.iv, ciphertext, kdf, kdfparams, mac}.

[기준] 1단계는 외부 vault 복호화 흐름의 완결성(네 단계 충족)으로 골랐다. 2단계는 '내부 레코드 암호 스킴 일치'로 고른다: 내부 레코드의 crypto.cipher·crypto.kdf(아래 구조)와 같은 암호·KDF를 수행하는 후보가 2단계 복호화 함수다. 1단계에서 라이브러리 표시(JSON_wallet=외부 keystore 가져오기)로 제외했던 후보도 2단계에서는 '내부 keystore 레코드 복호화기'가 될 수 있으므로 후보에 포함했다. 후보마다 파라미터(cipher·kdf)와 소스로 내부 레코드 스킴과의 일치를 비교해 가장 잘 맞는 하나를 고른다.

[내부 레코드 구조]
{INNER_RECORD}

[출력]
이유: 한 문장(왜 이 후보가 내부 레코드를 복호화하는지)
분석: 아래 네 단계를 한 줄씩, 코드로 옮길 수 있게 구체적으로 쓰고 줄 끝에 그 일을 하는 함수를 {func <id>}로 적는다. 증거에 없으면 '미확인'.
⑤내부 레코드 로드: 포인터가 가리킨 레코드의 필드·인코딩(hex/base64)
⑥KDF: KDF 이름, 파라미터 값과 출처(레코드 kdfparams), 유도 키의 분할(cipher 키/MAC 키)
⑦복호화: 암호·모드, IV, MAC 검증(예: keccak256(MAC키‖ciphertext)==mac)
⑧평문 해석: 내부 평문 형식과 꺼내는 최종 값(BIP39 니모닉)
select=<func id>
kdf=<KDF 또는 미확인>
cipher=<암호·모드 또는 미확인>

---- 증거 패키지(2단계: 전체 후보) ----
{CANDIDATES}

{FLOW}
----
"""

# 영어판(DV_LANG=en). final_run_en/prompts/stage2_v12-stage2-en.txt 와 글자까지 같다.
_STAGE2_TEMPLATE_EN = """Base your judgment only on the evidence package.

[Context] The stage-1 decrypted plaintext was not the final mnemonic but a 'pointer' to another encrypted record in storage (vault indirection). The stage-1 function has already been determined; now choose anew, from the candidates, the function that decrypts the 'inner record' the pointer refers to, and analyze it.

[Task] From the candidates, choose the one function that decrypts the inner record referenced by the pointer ([Inner record structure] below), and analyze its decryption flow (⑤–⑧). Inner records are commonly in the Web3 keystore v3 / wallet-core StoredKey format: crypto{cipher, cipherparams.iv, ciphertext, kdf, kdfparams, mac}.

[Criterion] Stage 1 was chosen by the completeness of the outer-vault decryption flow (how fully it satisfies the four stages). Stage 2 is chosen by 'inner-record crypto-scheme match': the candidate that performs the same cipher and KDF as the inner record's crypto.cipher and crypto.kdf (structure below) is the stage-2 decryption function. Candidates excluded in stage 1 by a library flag (JSON_wallet = external keystore import) are included here, because in stage 2 they can be the 'inner keystore record decryptor'. For each candidate, compare its parameters (cipher, kdf) and source against the inner-record scheme, and choose the one that matches best.

[Inner record structure]
{INNER_RECORD}

[Output]
Reason: one sentence (why this candidate decrypts the inner record)
Analysis: one line per stage below, specific enough to be translated into code; at the end of each line, write the functions that do that work as {func <id>}. If it is not in the evidence, write 'unconfirmed'.
⑤Inner record load: fields and encoding (hex/base64) of the record the pointer refers to
⑥KDF: KDF name, parameter values and their source (record kdfparams), split of the derived key (cipher key / MAC key)
⑦Decryption: cipher and mode, IV, MAC verification (e.g., keccak256(MAC key‖ciphertext)==mac)
⑧Plaintext interpretation: inner plaintext format and the final value extracted (BIP39 mnemonic)
select=<func id>
kdf=<KDF or unconfirmed>
cipher=<cipher and mode, or unconfirmed>

---- Evidence package (stage 2: all candidates) ----
{CANDIDATES}

{FLOW}
----
"""

STAGE2_TEMPLATE = _STAGE2_TEMPLATE_EN if EN else _STAGE2_TEMPLATE_KO


def _render_inner_record(referenced_records: Optional[list]) -> str:
    """포인터가 가리킨 내부 레코드의 키·형태(값 제외)를 그린다. run_decrypt 의
    vault_indirection.referenced_records([{key, shape}])를 그대로 넣는다. 없으면 일반형 설명."""
    if not referenced_records:
        if EN:
            return ("(See vault_indirection.referenced_records in the stage-1 run_decrypt result. "
                    "General form: crypto{cipher: str, cipherparams{iv: str}, ciphertext: str, kdf: str, "
                    "kdfparams{dklen, n, p, r, salt}, mac: str} — values are hex/base64, all read from the record.)")
        return ("(1단계 run_decrypt 결과의 vault_indirection.referenced_records 를 참고. 일반형: "
                "crypto{cipher: str, cipherparams{iv: str}, ciphertext: str, kdf: str, "
                "kdfparams{dklen, n, p, r, salt}, mac: str} — 값은 hex/base64, 모두 레코드에서 읽음.)")
    out: list[str] = []
    for r in referenced_records:
        out.append(f"key: {r.get('key')}")
        out.append("shape:")
        out.append(json.dumps(r.get("shape"), ensure_ascii=False, indent=2))
    return "\n".join(out)


def build_stage2_prompt(pkg: dict[str, Any], referenced_records: Optional[list] = None,
                        jelly: Optional[str] = None, src_dir: Optional[str] = None) -> str:
    """2단계(vault indirection) 선택·분석 지시문 전문. 라이브러리 표시 후보도 카드로 싣는다."""
    return (STAGE2_TEMPLATE
            .replace("{INNER_RECORD}", _render_inner_record(referenced_records))
            .replace("{CANDIDATES}", render_candidates(pkg, jelly, src_dir, include_libs=True))
            .replace("{FLOW}", render_flow(pkg, include_libs=True)))


def build_stage2_prompt_for(pkg: dict[str, Any], referenced_records: Optional[list] = None) -> str:
    inputs = pkg.get("inputs") or {}
    return build_stage2_prompt(pkg, referenced_records, inputs.get("jelly"), inputs.get("src_dir"))
