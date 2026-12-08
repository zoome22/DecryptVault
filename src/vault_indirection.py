"""복호화 평문이 종결 시드가 아니라 다른 저장소 레코드를 가리키는 인덱스일 때 그 참조를 찾는다.

이 연결은 정적 호출 그래프에 간선이 없어 실행 결과(평문 안의 문자열)로만 판정한다.
지갑 이름·함수 id·저장 키 패턴에 기대지 않으며, 값은 내보내지 않는다.
"""
from __future__ import annotations

import contextlib
import functools
import json
import re
from typing import Any

_BIP39_LENGTHS = (12, 15, 18, 21, 24)
_ENTROPY_LENGTHS = (16, 20, 24, 28, 32)
_MIN_REF_LEN = 4   # 너무 짧은 문자열은 우연 일치가 많다

_SEP = re.compile(r"[\s,/|;]+")
_NUMBERING = re.compile(r"\d+[.)]")      # "1." "12)" 같은 번호 매김 토큰


@functools.lru_cache(maxsize=None)
def _mnemonic_tool():
    from mnemonic import Mnemonic
    m = Mnemonic("english")
    return m, set(m.wordlist)


def _split_tokens(s: str) -> list[str]:
    return [t for t in _SEP.split(s.strip()) if t]


def _tokens_are_mnemonic(tokens) -> bool:
    try:
        _m, wl = _mnemonic_tool()
    except Exception:
        return False
    return len(tokens) in _BIP39_LENGTHS and all(t in wl for t in tokens)


def _words_of(s: str) -> list[str] | None:
    """BIP39 낱말 목록이면(구분자·번호 매김·대소문자 무관) 정규화한 낱말 목록."""
    words = [t.lower() for t in _split_tokens(s) if not _NUMBERING.fullmatch(t)]
    return words if _tokens_are_mnemonic(words) else None


def _digit_list(s: str) -> list[int] | None:
    toks = _split_tokens(s)
    if toks and all(t.isdigit() for t in toks):
        return [int(t) for t in toks]
    return None


def _as_byte_seq(a) -> bytes | None:
    """int 배열 또는 {0:..,1:..} Buffer 형태를 바이트열로(0..255 범위일 때만)."""
    if isinstance(a, dict):
        try:
            items = sorted(((int(k), v) for k, v in a.items()), key=lambda kv: kv[0])
        except Exception:
            return None
        a = [v for _, v in items]
    if isinstance(a, list) and a and all(isinstance(x, int) and 0 <= x <= 255 for x in a):
        return bytes(a)
    return None


def _mnemonic_from_bytes(b: bytes) -> int | None:
    """UTF-8 니모닉 문자열이거나 유효 길이 엔트로피면 낱말 수."""
    with contextlib.suppress(Exception):
        words = _words_of(b.decode("utf-8"))
        if words:
            return len(words)
    if len(b) in _ENTROPY_LENGTHS:
        with contextlib.suppress(Exception):
            m, _wl = _mnemonic_tool()
            return len(m.to_mnemonic(b).split())
    return None


def as_object(pt: Any) -> Any:
    """복호화기 반환값을 하나의 구조로 맞춘다: bytes → 문자열(아니면 정수 배열), JSON 문자열 → 파싱."""
    if isinstance(pt, (bytes, bytearray)):
        try:
            pt = bytes(pt).decode("utf-8", "strict")
        except Exception:
            return list(pt)        # 엔트로피 판정용
    if isinstance(pt, str):
        try:
            return json.loads(pt.strip())
        except Exception:
            return pt
    if isinstance(pt, tuple):
        return list(pt)
    return pt


def _iter_mnemonics(obj: Any):
    """obj 안의 BIP39 니모닉을 (how, 낱말 문자열) 로 낸다. how ∈ direct/bytes/indices."""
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
                stack.append(ints)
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
                    # 체크섬까지 맞아야 한다(우연한 정수 배열 오탐 방지).
                    if m.check(phrase):
                        yield "indices", phrase
                        continue
                stack.extend(reversed(o))      # 문서 순서대로 훑는다
            else:
                stack.extend(reversed(list(o.values())))


def find_mnemonic(obj: Any) -> dict | None:
    """BIP39 니모닉이 있으면 {how, words}(값 없음), 없으면 None."""
    for how, phrase in _iter_mnemonics(as_object(obj)):
        return {"how": how, "words": len(phrase.split())}
    return None


def mnemonic_phrases(obj: Any) -> list[str]:
    """obj 안의 니모닉 낱말 문자열(중복 제거). 로컬 평문 파일 렌더 전용."""
    out: list[str] = []
    with contextlib.suppress(Exception):
        for _how, phrase in _iter_mnemonics(as_object(obj)):
            if phrase not in out:
                out.append(phrase)
    return out


def has_mnemonic(plaintext: Any) -> dict | None:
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
    """범용 표지만 본다: {data,iv,salt} 또는 {crypto:{ciphertext..}}."""
    if not isinstance(rec, dict):
        return False
    if {"data", "iv", "salt"} <= set(rec):
        return True
    crypto = rec.get("crypto")
    return isinstance(crypto, dict) and "ciphertext" in crypto


def _refs_into_storage(values: list[str], keys: list[str]) -> list[str]:
    """값 중 저장소 키를 가리키는 것의 키 목록.

    정확 일치, 또는 키가 `<prefix><구분자><값>` 로 끝나는 id 참조만 인정한다.
    """
    out: list[str] = []
    keyset = set(keys)
    for s in values:
        if not isinstance(s, str) or len(s) < _MIN_REF_LEN:
            continue
        if s in keyset:
            out.append(s)
            continue
        out.extend(k for k in keys
                   if len(s) < len(k) and k.endswith(s) and k[len(k) - len(s) - 1] in ":/#.-_")
    return list(dict.fromkeys(out))


def detect(plaintext_bytes: bytes, storage: dict) -> dict | None:
    """평문이 저장소 안의 다른 암호화 레코드를 가리키면 그 참조 키들, 아니면 None."""
    if not isinstance(storage, dict) or not storage:
        return None
    obj = as_object(plaintext_bytes)
    if not isinstance(obj, (dict, list)) or find_mnemonic(obj):
        return None
    values: list[str] = []
    _collect_strings(obj, values)
    keys = list(storage.keys())
    refs = _refs_into_storage(values, keys)
    # 참조 레코드가 암호화가 아니라 id 목록이면 한 홉 더 따라간다.
    followed: list[str] = []
    for r in refs:
        rec = storage.get(r)
        if _is_encrypted_record(rec):
            continue
        inner: list[str] = []
        _collect_strings(rec, inner)
        followed.extend(_refs_into_storage(inner, keys))

    encrypted = [k for k in dict.fromkeys(refs + followed) if _is_encrypted_record(storage.get(k))]
    if not encrypted:
        return None
    return {"kind": "vault_indirection", "referenced_records": encrypted}
