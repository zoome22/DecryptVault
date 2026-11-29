# -*- coding: utf-8 -*-
"""코드 작성 지시문(c3) — codify 단계에서 선택된 흐름을 복호화기 코드로 옮긴다.

분석은 선택·분석 지시문(v12)의 응답에서 끝난다. 이 지시문은 선택된 흐름에 대한 것만 준다.
  [1] 선택·분석 응답 원문(원장 기록 그대로)
  [2] 선택된 흐름의 소스: 선택 지시문과 같은 흐름 규칙(selection_protocol.flow_functions)으로
      고른 선택 후보의 흐름 함수와, 분석이 가리킨 함수
  [3] 토대(cryptolib) 연산의 호출 형태 — 실행 환경의 계약. 스킴 템플릿·기본값·표준 참고값은
      주지 않는다(특정 지갑에 맞춘 값이 되기 때문).
  [4] record 구조(설치 저장소의 키와 형식, 값 제외) 가운데 분석이 이름을 든 필드를 가진 객체
지갑명·정답에 의존하지 않는다.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from selection_protocol import callee_map, code_of, edges, flow_functions, nodes_by_id, num_key  # (src)

VERSION = "c3"

# 토대 연산(src/decryptors/cryptolib.py)의 호출 형태. 실행 환경에 전역으로 주어진다.
PRIMITIVES = """- 인코딩: as_bytes(x), from_b64(s), from_b58(s), from_hex(s), to_utf8(b)
- KDF: pbkdf2(password, salt, iterations, dklen, hash), scrypt(password, salt, n, r, p, dklen), argon2id(password, salt, time_cost, memory_cost, parallelism, dklen)
- 복호화: aes_gcm_decrypt(key, iv, data, aad=None), aes_ctr_decrypt(key, iv, data), aes_cbc_decrypt(key, iv, data, unpad=True), chacha20poly1305_decrypt(key, nonce, data), secretbox_open(key, nonce, ciphertext)
- 해시·MAC: keccak256(b), sha256(b), sha512(b), hmac_sha256(key, data), ct_equal(a, b)
- 기타: bip39_from_entropy(b), find_records(record, fields) → [(경로, 객체)]"""

TEMPLATE = """코드 작성 지시문({VERSION})

[과제] 앞 단계에서 func {FUNC}를 고르고 분석했다([1]). 그 분석을 선택된 흐름의 소스([2])로 확인하며 `def decrypt(record, password)`를 작성한다. 선택·분석은 다시 하지 않는다.

[규칙]
- 근거는 [1]·[2]·[4]뿐이다. 분석의 단계를 순서대로, 라운드 수만큼 옮기고 없는 단계를 더하지 않는다.
- 값(필드 이름·인코딩·KDF 파라미터·암호)은 [2]의 소스와 [4]의 레코드 구조에서 정한다. 셋으로 정해지지 않는 값은 지어내지 말고 `assert False, "미확인: <무엇>"`으로 둔다.
- record 는 확장 저장소 전체 {저장 키: 값}(JSON 문자열 값은 풀려 있음), password 는 문자열이다. 성공하면 평문을 반환하고 실패하면 예외를 낸다.
- 전역으로 주어지는 것은 [3]의 연산뿐이다. json·base64·binascii·struct·hashlib 은 쓰려면 함수 안에서 import 해야 하고, 그 밖의 import 는 안 된다. 예외는 `except:`·`assert` 로만 쓴다(예외 클래스 이름 없음).

[출력] ```python 코드 블록 하나만.

# [1] 선택·분석 응답

```
{RESPONSE}
```

# [2] 선택된 흐름의 소스 (func {FUNC})

{FLOW}

# [3] 연산

{PRIMITIVES}

# [4] record 구조(값 제외{SHAPE_NOTE})

```json
{SHAPE}
```
"""


# 번들 밖(WASM) 구현이라 소스로는 의미가 드러나지 않는 API 의 공개 구현 기준 의미.
# [2]에 실린 소스에 그 호출이 보일 때만 [2] 끝에 붙인다(지갑 이름·함수 id 가 아니라 API 이름으로 판정).
# 출처: trustwallet/wallet-core 공개 소스.
BOUNDARY_API_NOTES: tuple[tuple[re.Pattern[str], str], ...] = (
    # src/interface/TWPBKDF2.cpp — `Data key(dkLen)` 후 trezor-crypto pbkdf2_hmac_sha{256,512}(…, key, dkLen)
    # (keylen 은 바이트). tests/interface/TWPBKDF2Tests.cpp — dkLen=128 → 128바이트. 헤더 주석의
    # "bit-length" 는 구현과 다르다.
    (re.compile(r"\.PBKDF2\.hmacSha(512|256)\s*\("),
     "`PBKDF2.hmacSha{1}(password, salt, iterations, dkLen)` (wallet-core WASM): PBKDF2-HMAC-SHA{1} 키 유도다"
     "(MAC 계산·검증이 아니다). password·salt 는 바이트이고 출력은 **dkLen 바이트**다(비트가 아니다. 헤더 주석은 "
     "bit-length 라고 쓰지만 구현은 `Data key(dkLen)`). [3]의 pbkdf2(password, salt, iterations, dkLen, \"sha{1}\") 와 같다."),
    # wasm/src/HexCoding.cpp — encode = TW::hexEncoded = hex(data, prefixed=true) → rust tw_encoding
    # hex::encode(소문자) + "0x". wasm/tests/HexCoding.test.ts — [0x52,0x08] → "0x5208".
    (re.compile(r"\.HexCoding\.encode\s*\("),
     "`HexCoding.encode(bytes)` (wallet-core WASM): **\"0x\" 접두가 붙은 소문자 hex 문자열**을 반환한다"
     "(예: [0x52,0x08] → \"0x5208\"). 이 문자열을 그대로 다음 단계의 입력으로 쓰면 \"0x\" 도 함께 들어간다."),
    # wasm/src/HexCoding.cpp — decode = parse_hex(s, padLeft=true): 앞의 "0x" 한 번 제거, 홀수 길이는 앞에 0.
    (re.compile(r"\.HexCoding\.decode\s*\("),
     "`HexCoding.decode(hex)` (wallet-core WASM): hex 문자열 → 바이트. 앞의 \"0x\" 는 있어도 되고, 홀수 길이면 "
     "앞에 0 을 채운다. [3]의 from_hex 와 같다(from_hex 는 홀수 길이를 채우지 않는다)."),
)


# record 구조의 str(길이,형식) 표기(wallet_parser.value_format)가 있을 때 [4] 제목에 붙이는 설명.
FORMAT_TAG = re.compile(r'"str\(\d+,[a-z0-9|-]+\)"')
FORMAT_NOTE = ("; 문자열은 str(길이,형식) — 형식은 값의 문자 집합·길이로 본 문법상 후보이고 여럿이면 "
               "'|'로 모두 적었다. base64 는 패딩까지 맞을 때만 적고, 패딩 없는 base64 는 다른 형식으로 "
               "읽히지 않을 때만 base64-nopad 로 적는다. 16자 미만은 판정하지 않는다")


def boundary_api_notes(codes: dict[str, str]) -> list[str]:
    """func id → 소스 가운데 BOUNDARY_API_NOTES 의 호출이 보이는 것의 의미 메모(보이는 func id 를 붙여)."""
    notes: dict[str, list[str]] = {}
    for fid, code in codes.items():
        for pat, text in BOUNDARY_API_NOTES:
            for m in pat.finditer(code):
                note = text.replace("{1}", m.group(1)) if pat.groups else text
                if fid not in notes.setdefault(note, []):
                    notes[note].append(fid)
    return [f"- {n} {{func {', '.join(sorted(f, key=num_key))}}}" for n, f in notes.items()]


def flow_sources(pkg: dict[str, Any], cand: Optional[dict[str, Any]], func_id: str,
                 cited: set[str]) -> tuple[str, list[str]]:
    """선택 후보 cand 의 흐름 함수(선택 지시문과 같은 규칙)와 분석이 가리킨 함수 중 패키지에 소스가 있는 것.
    소스에 번들 밖 API(BOUNDARY_API_NOTES) 호출이 보이면 그 의미 메모를 끝에 붙인다."""
    fid = str(func_id)
    byid = nodes_by_id(pkg)
    el = edges(pkg)
    ids = (flow_functions(cand, el) if cand else {fid}) | {str(x) for x in cited}
    ids = sorted((i for i in ids if code_of(byid, i)), key=num_key)
    callees = callee_map(el, set(ids))
    out = ["호출 관계: " + ("; ".join(f"{a} → {', '.join(bs)}" for a, bs in callees.items()) or "없음")]
    for i in ids:
        out.append(f"### func {i}" + ("  (선택)" if i == fid else "") + f"\n```js\n{code_of(byid, i)}\n```")
    notes = boundary_api_notes({i: code_of(byid, i) for i in ids})
    if notes:
        out.append("### 번들 밖(WASM) API 의 의미 — 공개 구현 기준, 위 소스에 호출이 보이는 것만")
        out += notes
    return "\n".join(out), ids


_TOKEN = re.compile(r"[A-Za-z_$][\w$]*")


def trim_shape(shape: Any, text: str) -> Optional[Any]:
    """record 구조에서 분석이 이름을 든 필드를 가진 객체만 경로째 남긴다.

    객체를 남기는 조건: 키 가운데 둘 이상이 분석에 나오거나, 하나가 나오고 그 객체의 경로에
    분석의 낱말(4자 이상)이 들어 있다. 남긴 객체 안의 하위 객체는 분석이 이름을 든 키가 있을
    때만 펼치고, 아니면 {…}로 접는다. 아무것도 남지 않으면 None(호출측이 전체 구조를 쓴다).
    """
    words = {w.lower() for w in _TOKEN.findall(text or "")}
    long_words = {w for w in words if len(w) >= 4}

    def hit(k: str) -> bool:
        return k.split("#")[0].lower() in words

    def path_hit(path: str) -> bool:
        p = path.lower()
        return any(w in p for w in long_words)

    def flat(d: dict) -> dict:
        return {k: ((flat(v) if any(hit(str(x)) for x in v) else "{…}") if isinstance(v, dict) else v)
                for k, v in d.items()}

    def walk(node: Any, path: str) -> Optional[Any]:
        if not isinstance(node, dict):
            return None
        n_hit = sum(1 for k in node if hit(str(k)))
        if n_hit >= 2 or (n_hit == 1 and path_hit(path)):
            return flat(node)
        kept = {}
        for k, v in node.items():
            sub = walk(v, f"{path}/{k}")
            if sub is not None:
                kept[k] = sub
        return kept or None

    return walk(shape, "")


def build_prompt(*, func_id: str, response: str, shape: Optional[Any] = None,
                 pkg: Optional[dict[str, Any]] = None, cand: Optional[dict[str, Any]] = None,
                 cited: Optional[set[str]] = None) -> str:
    """c3 지시문 전문. pkg 가 없으면 [2]에, shape 가 없으면 [4]에 그 사실을 적는다."""
    flow_txt = flow_sources(pkg, cand, func_id, cited or set())[0] if pkg else "(증거 패키지를 읽지 못함)"
    note = ""
    if shape is None:
        shape_txt = '"(설치 저장소 구조 없음 — codify 에 wallet(지갑 이름 또는 확장 ID)을 주면 실린다)"'
    else:
        trimmed = trim_shape(shape, response)
        if trimmed is not None:
            shape, note = trimmed, ", 분석이 이름을 든 필드를 가진 객체만"
        shape_txt = json.dumps(shape, ensure_ascii=False, indent=1)
        if FORMAT_TAG.search(shape_txt):
            note += FORMAT_NOTE
    return (TEMPLATE.replace("{VERSION}", VERSION)
            .replace("{FUNC}", str(func_id))
            .replace("{RESPONSE}", (response or "").strip())
            .replace("{FLOW}", flow_txt)
            .replace("{PRIMITIVES}", PRIMITIVES)
            .replace("{SHAPE_NOTE}", note)
            .replace("{SHAPE}", shape_txt))
