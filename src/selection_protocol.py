"""Function selection prompt v12: candidate cards and per-candidate flows from the evidence package."""
from __future__ import annotations

import collections
import json
import os
import re
from typing import Any

# English unless DV_LANG=ko. The Korean prompts are translations. Other modules read this too.
EN = os.environ.get("DV_LANG", "en").lower() != "ko"


def L(ko: str, en: str) -> str:
    """Pick user- and LLM-facing text by language."""
    return en if EN else ko


VERSION = "v12-en" if EN else "v12"

# Candidates with these library flags are excluded in stage 1.
LIB_FLAGS = ("JSON_wallet", "lowlevel_library")

# Candidates longer than this are usually module wrappers.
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


def num_key(x: str):
    """Numeric ids sort by value, others go last."""
    return (not x.isdigit(), int(x) if x.isdigit() else 0, x)


def nodes_by_id(pkg: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {str(n.get("id")): n for n in pkg.get("main_nodes", [])}


def edges(pkg: dict[str, Any]) -> list[tuple[str, str]]:
    return [(str(e.get("caller")), str(e.get("callee"))) for e in pkg.get("main_edges", [])]


def callee_map(edge_list: list[tuple[str, str]], ids: set[str]) -> dict[str, list[str]]:
    """Edges within ids as caller → sorted, deduplicated callees."""
    out: dict[str, list[str]] = {}
    for a, b in sorted({(a, b) for a, b in edge_list if a in ids and b in ids},
                       key=lambda e: (num_key(e[0]), num_key(e[1]))):
        out.setdefault(a, []).append(b)
    return out


def code_of(byid: dict[str, dict[str, Any]], fid: str) -> str:
    return (byid.get(fid, {}).get("code") or "").strip()[:SNIPPET_CHARS]


def _snippets(func_ids: list[str], jelly: str | None, src_dir: str | None) -> dict[str, str | None]:
    """Pull source for candidates missing it in the package, via Jelly locations. None on failure."""
    if not jelly or not func_ids:
        return {}
    from subgraph import get_source, load_inputs  # type: ignore

    jd, sources = load_inputs(jelly, src_dir)
    out: dict[str, str | None] = {}
    for fid in func_ids:
        loc = jd.get("functions", {}).get(str(fid))
        try:
            out[fid] = get_source(loc, sources)[:SNIPPET_CHARS] if loc else None
        except Exception:
            out[fid] = None
    return out


def flow_functions(c: dict[str, Any], edges: list[tuple[str, str]]) -> set[str]:
    """Within candidate c's group: ancestors, descendants, siblings called by the same parent and their
    descendants, and decrypt_output chain functions. Includes c itself."""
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


def render_candidates(pkg: dict[str, Any], jelly: str | None = None,
                      src_dir: str | None = None, include_libs: bool = False) -> str:
    """Candidate cards. Library-flagged candidates get one line, or full cards with include_libs=True in stage 2."""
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
        cps = list(dict.fromkeys(f"{x['name']}={x['value']}@{x.get('from_func')}"
                                 for x in c.get("crypto_parameters", [])))
        code = code_of(byid, fid) or (snips.get(fid) or "").strip()[:SNIPPET_CHARS]
        # Rank and completeness are left out; they would bias the choice.
        flag = "·".join(k for k in LIB_FLAGS if c.get(k)) if include_libs else ""
        lines.append(f"### func {fid} ({flag})" if flag else f"### func {fid}")
        if cps:
            lines.append(f"{PARAMS_LABEL}{'; '.join(cps)}")
        lines.append("```js\n" + (code or NO_SOURCE_EXTRACT) + "\n```\n")
    return "\n".join(lines).rstrip()


def candidate_flows(pkg: dict[str, Any], include_libs: bool = False) -> dict[str, set[str]]:
    """Candidate id → flow function ids. In stage 2, include_libs=True keeps library-flagged candidates."""
    el = edges(pkg)
    return {str(c["decrypt_function_id"]): flow_functions(c, el)
            for c in pkg.get("decrypt_candidates", []) if include_libs or not _is_library(c)}


def render_flow(pkg: dict[str, Any], include_libs: bool = False) -> str:
    """Flow functions per candidate, call edges over their union, and source of non-candidate flow functions."""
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


def build_prompt(pkg: dict[str, Any], jelly: str | None = None,
                 src_dir: str | None = None) -> str:
    return (TEMPLATE.replace("{CANDIDATES}", render_candidates(pkg, jelly, src_dir))
            .replace("{FLOW}", render_flow(pkg)))


def build_prompt_for(pkg: dict[str, Any]) -> str:
    """Candidates missing source are filled from the package's inputs.jelly and src_dir."""
    inputs = pkg.get("inputs") or {}
    return build_prompt(pkg, inputs.get("jelly"), inputs.get("src_dir"))


# Stage 2, vault indirection: the stage-1 plaintext points to another encrypted record; pick that
# record's decrypt function. Library-flagged candidates stay in since they may be the inner keystore decryptor.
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


def _render_inner_record(referenced_records: list | None) -> str:
    """Render run_decrypt's vault_indirection.referenced_records, a [{key, shape}] list, or a generic form if empty."""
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


def build_stage2_prompt(pkg: dict[str, Any], referenced_records: list | None = None,
                        jelly: str | None = None, src_dir: str | None = None) -> str:
    return (STAGE2_TEMPLATE
            .replace("{INNER_RECORD}", _render_inner_record(referenced_records))
            .replace("{CANDIDATES}", render_candidates(pkg, jelly, src_dir, include_libs=True))
            .replace("{FLOW}", render_flow(pkg, include_libs=True)))


def build_stage2_prompt_for(pkg: dict[str, Any], referenced_records: list | None = None) -> str:
    inputs = pkg.get("inputs") or {}
    return build_stage2_prompt(pkg, referenced_records, inputs.get("jelly"), inputs.get("src_dir"))
