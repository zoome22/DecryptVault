"""
vault_indirection — 복호화 평문이 '종결 시드'가 아니라 다른 저장소 레코드를 가리키는
'인덱스/포인터'일 때 이를 알아내 다음 복호화 단계를 알린다(포인터 추적).

배경: 일부 지갑(예: 다중 지갑 구조)은 vault 레코드를 한 번 복호화하면 니모닉이 아니라
`{vaultId, walletIdsKey, ...}` 같은 '어느 레코드가 실제 시드를 담았는지' 가리키는 인덱스가
나온다. 실제 시드는 그 포인터가 가리키는 두 번째 암호화 레코드(예: V3 keystore)를 한 번 더
복호화해야 나온다. 이 연결은 런타임 데이터(복호화된 평문 안의 문자열)로만 드러나므로 정적
호출 그래프에는 간선이 없다. 그래서 복호화 '실행 결과'를 보고 판정한다.

일반성(과적합 금지): 지갑 이름·함수 id·특정 저장 키 패턴을 코드에 넣지 않는다. 판정은 오직
(1) 평문이 종결 시드 표지를 갖지 않고, (2) 평문 안의 문자열 값이 '저장소에 실제로 존재하는
키'를 가리키며, (3) 그 가리킨(또는 한 홉 더 따라간) 레코드가 암호화 레코드일 때로 한정한다.
값은 내보내지 않는다.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

# BIP39 니모닉 낱말 수 / 엔트로피 바이트 길이.
_BIP39_LENGTHS = (12, 15, 18, 21, 24)
_ENTROPY_LENGTHS = (16, 20, 24, 28, 32)
_MIN_REF_LEN = 4   # 너무 짧은 문자열은 우연 일치가 많아 제외

# ── BIP39 니모닉 탐지(종결 시드 판정) ─────────────────────────────────────────
# 복호화 평문이 '종결 시드'인지(= 더 따라갈 필요 없는 니모닉인지)를 BIP39 워드리스트로 실제 대조해
# 판정한다. 니모닉은 (가) 낱말 문자열 그대로, (나) UTF-8 바이트 배열/Buffer, (다) 엔트로피 바이트,
# (라) 워드 인덱스 배열의 네 형태로 저장될 수 있다. 문자열은 구분자(공백·쉼표·슬래시·세로줄·세미콜론·
# 줄바꿈)와 번호 매김("1." "2)")을 가리지 않고 낱말로 나누며, 숫자만으로 된 문자열("101 203 …")은 정수
# 배열과 같게(바이트 → 인덱스 순) 본다. 판정은 값 자체를 워드리스트로 대조할 뿐, 지갑 이름·필드 이름·
# 저장 위치에 의존하지 않는다. 값·니모닉은 반환하지 않고 '찾았는지'와 '낱말 수'만 돌려준다.
_MNEMONIC_CACHE: dict = {}


def _mnemonic_tool():
    if "m" not in _MNEMONIC_CACHE:
        from mnemonic import Mnemonic   # requirements: mnemonic
        m = Mnemonic("english")
        _MNEMONIC_CACHE["m"] = m
        _MNEMONIC_CACHE["wl"] = set(m.wordlist)
    return _MNEMONIC_CACHE["m"], _MNEMONIC_CACHE["wl"]


_SEP = re.compile(r"[\s,/|;]+")          # 낱말 구분자: 공백·쉼표·슬래시·세로줄·세미콜론·줄바꿈
_NUMBERING = re.compile(r"\d+[.)]")      # 번호 매김 토큰 "1." "12)"


def _split_tokens(s: str) -> list[str]:
    return [t for t in _SEP.split(s.strip()) if t]


def _tokens_are_mnemonic(tokens) -> bool:
    try:
        _m, wl = _mnemonic_tool()
    except Exception:
        return False
    return len(tokens) in _BIP39_LENGTHS and all(t in wl for t in tokens)


def _words_of(s: str) -> Optional[list[str]]:
    """문자열이 BIP39 낱말 목록이면(구분자·번호 매김·대소문자 무관) 정규화한 낱말 목록, 아니면 None."""
    words = [t.lower() for t in _split_tokens(s) if not _NUMBERING.fullmatch(t)]
    return words if _tokens_are_mnemonic(words) else None


def _digit_list(s: str) -> Optional[list[int]]:
    """숫자만으로 된 문자열("101 203 …", "101,203,…")이면 정수 목록, 아니면 None."""
    toks = _split_tokens(s)
    if toks and all(t.isdigit() for t in toks):
        return [int(t) for t in toks]
    return None


def _as_byte_seq(a) -> Optional[bytes]:
    """int 배열 또는 {0:..,1:..} Buffer 형태를 바이트열로(0..255 범위일 때만)."""
    if isinstance(a, dict):
        try:
            items = sorted(((int(k), v) for k, v in a.items()), key=lambda kv: kv[0])
        except Exception:
            return None
        a = [v for _, v in items]
    if isinstance(a, list) and a and all(isinstance(x, int) and 0 <= x <= 255 for x in a):
        try:
            return bytes(a)
        except Exception:
            return None
    return None


def _mnemonic_from_bytes(b: bytes) -> Optional[int]:
    """바이트열이 (가) UTF-8 니모닉 문자열이거나 (나) 유효 길이 엔트로피면 낱말 수, 아니면 None."""
    try:
        words = _words_of(b.decode("utf-8"))
        if words:
            return len(words)
    except Exception:
        pass
    if len(b) in _ENTROPY_LENGTHS:
        try:
            m, _wl = _mnemonic_tool()
            return len(m.to_mnemonic(b).split())
        except Exception:
            pass
    return None


def as_object(pt: Any) -> Any:
    """복호화기 반환값을 하나의 구조로 맞춘다. 복호화기는 bytes·str(JSON 문자열 포함)·dict·list 를
    자유롭게 돌려줄 수 있으므로(계약은 반환형을 묶지 않음), 판정·렌더 전에 모두 이 함수를 거친다.
    bytes → UTF-8 이면 문자열, 아니면 정수 배열 / str → JSON 이면 파싱 구조, 아니면 그대로."""
    if isinstance(pt, (bytes, bytearray)):
        try:
            pt = bytes(pt).decode("utf-8", "strict")
        except Exception:
            return list(pt)        # raw bytes → entropy/utf8 판정용 정수 배열
    if isinstance(pt, str):
        try:
            return json.loads(pt.strip())
        except Exception:
            return pt
    if isinstance(pt, tuple):
        return list(pt)
    return pt


def _iter_mnemonics(obj: Any):
    """obj 안의 BIP39 니모닉을 (how, 낱말 문자열) 로 차례로 낸다. how ∈ direct/bytes/indices."""
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, str):
            words = _words_of(o)
            if words:
                yield "direct", " ".join(words)
                continue
            ints = _digit_list(o)
            if ints is not None:
                stack.append(ints)             # 숫자 문자열 → 정수 배열과 같은 판정(바이트 → 인덱스)
        elif isinstance(o, (list, dict)):
            b = _as_byte_seq(o)
            if b is not None and _mnemonic_from_bytes(b):
                try:
                    words = _words_of(b.decode("utf-8"))
                except Exception:
                    words = None
                if words:
                    yield "bytes", " ".join(words)
                else:
                    m, _wl = _mnemonic_tool()
                    yield "bytes", m.to_mnemonic(b)
                continue
            if isinstance(o, list):
                if len(o) in _BIP39_LENGTHS and all(isinstance(x, int) and 0 <= x <= 2047 for x in o):
                    m, _wl = _mnemonic_tool()
                    phrase = " ".join(m.wordlist[x] for x in o)
                    if m.check(phrase):         # 체크섬이 맞을 때만(우연한 정수 배열 오탐 방지)
                        yield "indices", phrase
                        continue
                stack.extend(reversed(o))      # 문서 순서대로 훑는다
            else:
                stack.extend(reversed(list(o.values())))


def find_mnemonic(obj: Any) -> Optional[dict]:
    """obj(복호화 평문의 구조) 안에 BIP39 니모닉이 있으면 {how, words}, 없으면 None. 값 비노출."""
    for how, phrase in _iter_mnemonics(as_object(obj)):
        return {"how": how, "words": len(phrase.split())}
    return None


def mnemonic_phrases(obj: Any) -> list[str]:
    """obj 안의 니모닉을 낱말 문자열로 모두(중복 제거, 순서 보존). 로컬 평문 파일 렌더 전용 —
    반환값·로그·MCP 채널에 담지 않는다."""
    out: list[str] = []
    try:
        for _how, phrase in _iter_mnemonics(as_object(obj)):
            if phrase not in out:
                out.append(phrase)
    except Exception:
        pass
    return out


def has_mnemonic(plaintext: Any) -> Optional[dict]:
    """복호화 평문(bytes·str·dict·list 무엇이든)에 BIP39 니모닉이 있으면 {how, words}, 없으면 None."""
    return find_mnemonic(plaintext)


def _collect_strings(o: Any, out: list[str]) -> None:
    if isinstance(o, str):
        out.append(o)
    elif isinstance(o, dict):
        for k, v in o.items():
            if isinstance(k, str):
                out.append(k)
            _collect_strings(v, out)
    elif isinstance(o, list):
        for v in o:
            _collect_strings(v, out)


def _is_encrypted_record(rec: Any) -> bool:
    """레코드가 암호화 vault 형태인지(범용 표지만): {data,iv,salt} 또는 {crypto:{ciphertext..}}."""
    if not isinstance(rec, dict):
        return False
    if {"data", "iv", "salt"} <= set(rec):
        return True
    crypto = rec.get("crypto")
    if isinstance(crypto, dict) and "ciphertext" in crypto:
        return True
    return False


def _refs_into_storage(values: list[str], keys: list[str]) -> list[str]:
    """평문 문자열 값 중 '저장소에 실제 존재하는 키'를 가리키는 것 → 그 키 목록.
    정확 일치, 또는 키가 `<prefix><구분자><값>` 형태로 그 값으로 끝나는 경우(id 참조)만 인정."""
    out: list[str] = []
    keyset = set(keys)
    for s in values:
        if not isinstance(s, str) or len(s) < _MIN_REF_LEN:
            continue
        if s in keyset:                      # 값이 저장 키 그 자체
            out.append(s)
            continue
        for k in keys:                       # 값이 어떤 키의 뒤쪽 id 구성요소
            if len(s) < len(k) and k.endswith(s) and k[len(k) - len(s) - 1] in ":/#.-_":
                out.append(k)
    # 중복 제거(순서 보존)
    seen: set[str] = set()
    uniq = []
    for k in out:
        if k not in seen:
            seen.add(k); uniq.append(k)
    return uniq


def detect(plaintext_bytes: bytes, storage: dict) -> Optional[dict]:
    """복호화 평문이 저장소 내 다른 암호화 레코드를 가리키는 인덱스면 그 참조를 돌려준다.
    아니면(종결 시드이거나 참조 없음) None. 값·평문은 담지 않는다."""
    if not isinstance(storage, dict) or not storage:
        return None
    obj = as_object(plaintext_bytes)
    if not isinstance(obj, (dict, list)):
        return None
    # 이미 니모닉(종결 시드)이면 포인터가 아니다 — 더 따라가지 않는다.
    if find_mnemonic(obj):
        return None
    values: list[str] = []
    _collect_strings(obj, values)
    keys = list(storage.keys())
    refs = _refs_into_storage(values, keys)
    # 한 홉 더: 참조 레코드가 (암호화가 아니라) id 목록/인덱스면 그 안의 값으로 다시 저장 키를 찾는다.
    followed: list[str] = []
    for r in refs:
        rec = storage.get(r)
        if _is_encrypted_record(rec):
            continue
        inner: list[str] = []
        _collect_strings(rec, inner)
        followed.extend(_refs_into_storage(inner, keys))

    encrypted = []
    seen: set[str] = set()
    for k in refs + followed:
        if k in seen:
            continue
        seen.add(k)
        if _is_encrypted_record(storage.get(k)):
            encrypted.append(k)
    if not encrypted:
        return None
    return {"kind": "vault_indirection", "referenced_records": encrypted}
