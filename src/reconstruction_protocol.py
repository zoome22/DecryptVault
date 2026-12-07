# -*- coding: utf-8 -*-
"""흐름 재구성 지시문(r4) — 분석을 결과물(export_verified_flow)의 형식으로 옮긴다.

분석은 선택·분석 지시문(selection_protocol.py)의 응답에서 끝난다. 이 지시문은 새 증거(함수 묶음·
소스)를 주지 않는다. codify(복호화기 등록)가 이 지시문을 돌려준다. 지시문에는 원장의 선택·분석 응답
원문과, 응답의 분석 줄(①~④와 {func id})로 만든 stages 초안(kind·functions·slot)이 든 뼈대가 들어간다.
LLM 은 머리 정보·stages 서술·llm_analysis 만 채운다. wallet_key·입력 경로·복호화기 경로는
export_verified_flow 가 채우므로 뼈대에 두지 않는다. 결과물에는 복호화 실행 결과를 담지 않는다.
지갑명·정답·설치 vault 에 의존하지 않는다.
"""
from __future__ import annotations

import json
from typing import Any

from selection_protocol import EN  # (src) 언어 스위치 한 곳에서만 읽는다

VERSION = "r4-en" if EN else "r4"

_TEMPLATE_KO = """흐름 재구성 지시문({VERSION})

[과제] 선택한 함수 func {FUNC}의 분석(아래 [선택·분석 응답])을 export_verified_flow 의 result_json 으로 옮긴다. 분석은 끝났으므로 새로 분석하지 않는다. 근거는 그 응답뿐이다.

[단계 = 역할] 각 stage 는 네 역할(vault 로드·KDF·복호화·평문 해석) 가운데 하나다. 역할은 흐름이 요구하면 반복되고, 반복되는 단계는 slot 에 라운드 번호가 붙어 있다. 복호화(decrypt) 단계는 '저장된 암호문을 암호로 푸는' 단계만이며 암호문 계층 하나당 하나다 — 비밀번호 전처리(선해시)나 라운드 사이에 값을 넘기는 단계는 복호화가 아니다.

[그대로 둘 값] selected_function, inputs.llm_json, stages 초안의 kind·functions·slot·순서는 고치지 않는다. 입력 경로·복호화기 경로는 export 가 채우므로 적지 않는다. get_function_source 로 새로 확인한 함수는 evidence_functions 에만 더한다.
  예외: 초안의 decrypt 단계가 위 [단계 = 역할]의 복호화가 아니면(선해시·값 전달이면), 바로 앞의 KDF 단계에 합친다 — 그 함수 id 를 앞 단계 functions 로 옮기고 그 decrypt 단계는 뺀다.

[머리 정보] 그림 머리에 그대로 보인다.
- title: "<지갑 제품 이름> decrypt flow". 제품 이름은 사람이 부르는 이름이다.
- context: 분석한 확장·스크립트를 짧게.
- scheme: 단계 순서대로 프리미티브의 표준 이름을 " → "로 이은 한 줄. 갈래가 있으면 "A | B", 확인되지 않은 칸은 KDF·Decrypt 기호로 적는다.

[stages] 초안의 각 단계(slot 이 가리키는 분석 줄)에 다음을 채운다.
- title·title_ko: 같은 뜻의 짧은 명사구(영어, 한국어 12자 안쪽).
- subtitle: 60자 안쪽의 한 줄 코드 표기. 프리미티브 호출(인자 포함)·레코드 필드·확인된 파라미터 값만 적는다. 프리미티브는 표준 이름으로 적는다(PBKDF2·scrypt·Argon2id, SHA-256, AES-GCM·AES-128-CTR·AES-CBC·XSalsa20-Poly1305·ChaCha20-Poly1305, keccak256·HMAC). 수식형 알고리즘이 이 이름을 가장 먼저 읽는다. 확인되지 않은 프리미티브는 KDF·Decrypt 기호로 둔다. 복호화(decrypt) 단계의 subtitle 에는 그 단계가 푸는 암호(cipher) 이름을 반드시 적는다 — 수식형 알고리즘은 암호 이름이 있는 복호화 단계만 암호문 한 겹으로 센다.
- evidence: 그 분석 줄의 설명. 설명 문장·기본값·갈래 조건은 subtitle 이 아니라 여기에 둔다. 반복 역할(라운드 번호가 붙은 단계)이면, 한 라운드의 산출값이 다음 라운드의 어느 입력(키·비밀번호 등)으로 들어가는지 여기에 적는다.
- store(storage 단계만): 저장 위치·형식을 분석이 확인했으면 짧은 구절로, 아니면 쓰지 않는다.
- functions 가 빈 단계는 분석 줄이 가리킨 소스 심볼 하나를 symbols 에 둔다.

[llm_analysis]
- why_selected ← 선택 답의 이유
- reconstruction ← 분석 ①~④
- uncertainty ← '미확인' 항목과 확인하지 못한 가정
- summary ← 한두 문장 요약
- rejected_candidates(선택) ← 제외한 후보와 이유

export_verified_flow 의 반환값에 algorithm(수식형 알고리즘)과 algorithm_gaps 가 있다. gaps 가 분석과 다르면 stages 의 subtitle 을 고쳐 다시 export 한다.

[result_skeleton]
```json
{SKELETON}
```

[선택·분석 응답]
```
{RESPONSE}
```
"""

# 영어판(DV_LANG=en). final_run_en/prompts/recon_r4-en.txt 와 글자까지 같다.
_TEMPLATE_EN = """Flow reconstruction instruction ({VERSION})

[Task] Transfer the analysis of the selected function func {FUNC} (the [Selection and analysis response] below) into the result_json of export_verified_flow. The analysis is finished; do not analyze anew. The only grounds are that response.

[Stage = role] Each stage is one of the four roles (vault load, KDF, decryption, plaintext interpretation). A role repeats if the flow requires it, and a repeated stage carries a round number in its slot. A decryption (decrypt) stage is only a stage that 'decrypts a stored ciphertext with a cipher', and there is exactly one per ciphertext layer; password preprocessing (pre-hashing) and passing a value between rounds are not decryption.

[Values to keep] Do not change selected_function, inputs.llm_json, or the kind, functions, slot and order of the stage drafts. Do not write input paths or the decryptor path; export fills them in. Add functions newly checked with get_function_source only to evidence_functions.
  Exception: if a draft decrypt stage is not decryption as defined in [Stage = role] above (i.e., it is pre-hashing or value passing), merge it into the KDF stage immediately before it: move its function ids into that stage's functions and remove the decrypt stage.

[Header] Shown as-is at the top of the figure.
- title: "<wallet product name> decrypt flow". The product name is the name people use for it.
- context: the analyzed extension/script, briefly.
- scheme: one line joining the standard names of the primitives, in stage order, with " → ". Write branches as "A | B", and write unconfirmed slots with the symbols KDF and Decrypt.

[stages] For each draft stage (the analysis line its slot points to), fill in:
- title: a short English noun phrase. title_ko: the same text as title.
- subtitle: a one-line code notation of at most 60 characters. Write only primitive calls (with arguments), record fields, and confirmed parameter values. Write primitives by their standard names (PBKDF2, scrypt, Argon2id, SHA-256, AES-GCM, AES-128-CTR, AES-CBC, XSalsa20-Poly1305, ChaCha20-Poly1305, keccak256, HMAC); the expression-form algorithm reads these names first. Leave an unconfirmed primitive as the symbol KDF or Decrypt. The subtitle of a decryption (decrypt) stage must name the cipher that stage decrypts; the expression-form algorithm counts only decryption stages with a cipher name as a ciphertext layer.
- evidence: the explanation from that analysis line. Explanatory sentences, default values and branch conditions go here, not in subtitle. For a repeated role (a stage with a round number), state here which input (key, password, etc.) of the next round each round's output feeds into.
- store (storage stage only): the storage location and format as a short phrase if the analysis confirmed them; otherwise omit it.
- For a stage whose functions list is empty, put the one source symbol its analysis line points to in symbols.

[llm_analysis]
- why_selected ← the reason in the selection answer
- reconstruction ← analysis ①–④
- uncertainty ← 'unconfirmed' items and assumptions that could not be verified
- summary ← a one- or two-sentence summary
- rejected_candidates (optional) ← excluded candidates and why

The return value of export_verified_flow contains algorithm (the expression-form algorithm) and algorithm_gaps. If the gaps disagree with the analysis, fix the stage subtitles and export again.

[result_skeleton]
```json
{SKELETON}
```

[Selection and analysis response]
```
{RESPONSE}
```
"""

TEMPLATE = _TEMPLATE_EN if EN else _TEMPLATE_KO


def skeleton(*, func_id: str, llm_json: str, stages: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """LLM 이 채울 result_json 뼈대(도구가 채우는 값은 두지 않는다)."""
    return {
        "title": ("<wallet product name> decrypt flow" if EN else "<지갑 제품 이름> decrypt flow"),
        "context": ("<analyzed extension/script>" if EN else "<분석한 확장·스크립트>"),
        "selected_function": str(func_id),
        "scheme": ("<one line joining the standard primitive names in stage order with →>"
                   if EN else "<단계 순서대로 표준 프리미티브 이름을 → 로 이은 한 줄>"),
        "inputs": {"llm_json": llm_json},
        "stages": stages or [],
        "llm_analysis": {"summary": "", "why_selected": "", "reconstruction": "", "uncertainty": ""},
    }


def stages_draft(parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """선택·분석 응답의 분석 줄(selection_log.parse_stages) → stages 초안(kind·functions·slot).
    서술(제목·subtitle·evidence)은 응답 원문을 보고 LLM 이 채운다. '없음'(none) 단계는 뺀다.
    status 는 selection_log.parse_stages 가 'none'/'unconfirmed'/'ok' 로 정규화한 값이다(언어 공통)."""
    out = []
    for st in parsed or []:
        if st.get("status") == "none":
            continue
        out.append({"slot": f"{st.get('slot')}" + (f"-{st.get('round')}" if st.get("round", 1) > 1 else ""),
                    "kind": st.get("kind"), "functions": list(st.get("functions") or []),
                    "title": "", "title_ko": "", "subtitle": "", "evidence": ""})
    return out


def build_prompt(*, func_id: str, skel: dict[str, Any], response: str = "") -> str:
    """재구성 지시문: 뼈대 + 선택·분석 응답 원문."""
    return (TEMPLATE.replace("{VERSION}", VERSION)
            .replace("{FUNC}", str(func_id))
            .replace("{SKELETON}", json.dumps(skel, ensure_ascii=False, indent=2))
            .replace("{RESPONSE}", (response or "").strip()))


def algorithm_gaps(lines: list[str]) -> list[str]:
    """수식형 알고리즘에서 이름이 확인되지 않아 기호로 남은 칸."""
    import re
    text = "\n".join(lines or [])
    gaps = []
    if "KDF(" in text:
        gaps.append("KDF name unconfirmed (KDF)" if EN else "키 유도 함수 이름 미확인(KDF)")
    if " Decrypt(" in text or "= Decrypt(" in text:
        gaps.append("cipher name unconfirmed (Decrypt)" if EN else "암호 이름 미확인(Decrypt)")
    if re.search(r"(?<![A-Za-z])MAC\(", text):  # generic MAC (keccak256·HMAC 아닌 미확인)
        gaps.append("MAC hash name unconfirmed (MAC)" if EN else "MAC 해시 이름 미확인(MAC)")
    if "argmax" in text:
        gaps.append("key-derivation argument not found in the record or source was fixed by the "
                    "verification value (argmax)" if EN else
                    "레코드·소스에서 찾지 못한 키 유도 인자를 검증값으로 확정(argmax)")
    return gaps
