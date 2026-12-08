"""Detect decrypted plaintext that points to another storage record instead of holding the seed.

The call graph does not show this link, so the check goes by plaintext content alone."""
from __future__ import annotations

import contextlib
import functools
import json
import re
from typing import Any

_BIP39_LENGTHS = (12, 15, 18, 21, 24)
_ENTROPY_LENGTHS = (16, 20, 24, 28, 32)
_MIN_REF_LEN = 4   # shorter strings match by accident too often

_SEP = re.compile(r"[\s,/|;]+")
_NUMBERING = re.compile(r"\d+[.)]")      # numbering tokens like "1." "12)"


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
    """Normalized word list if s is a BIP39 phrase in any separator, numbering or case, else None."""
    words = [t.lower() for t in _split_tokens(s) if not _NUMBERING.fullmatch(t)]
    return words if _tokens_are_mnemonic(words) else None


def _digit_list(s: str) -> list[int] | None:
    toks = _split_tokens(s)
    if toks and all(t.isdigit() for t in toks):
        return [int(t) for t in toks]
    return None


def _as_byte_seq(a) -> bytes | None:
    """int list or {0:..,1:..} Buffer form → bytes, only if every value is in 0..255."""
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
    """Word count if b is a UTF-8 mnemonic or entropy of a valid length, else None."""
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
    """Normalize decryptor output: bytes → str, or int list if not UTF-8; JSON string → parsed."""
    if isinstance(pt, (bytes, bytearray)):
        try:
            pt = bytes(pt).decode("utf-8", "strict")
        except Exception:
            return list(pt)        # kept for the entropy check
    if isinstance(pt, str):
        try:
            return json.loads(pt.strip())
        except Exception:
            return pt
    if isinstance(pt, tuple):
        return list(pt)
    return pt


def _iter_mnemonics(obj: Any):
    """Yield (how, phrase) for each BIP39 mnemonic in obj. how is direct, bytes or indices."""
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
                    # Require a valid checksum so random int arrays don't match.
                    if m.check(phrase):
                        yield "indices", phrase
                        continue
                stack.extend(reversed(o))      # keep document order
            else:
                stack.extend(reversed(list(o.values())))


def find_mnemonic(obj: Any) -> dict | None:
    """{how, words} if a BIP39 mnemonic is present, else None. The phrase itself is not returned."""
    for how, phrase in _iter_mnemonics(as_object(obj)):
        return {"how": how, "words": len(phrase.split())}
    return None


def mnemonic_phrases(obj: Any) -> list[str]:
    """Distinct mnemonic phrases in obj. Only for rendering the local plaintext file."""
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
    """Generic markers only: {data,iv,salt} or {crypto:{ciphertext..}}."""
    if not isinstance(rec, dict):
        return False
    if {"data", "iv", "salt"} <= set(rec):
        return True
    crypto = rec.get("crypto")
    return isinstance(crypto, dict) and "ciphertext" in crypto


def _refs_into_storage(values: list[str], keys: list[str]) -> list[str]:
    """Storage keys referenced by any of values.

    Counts exact matches, or id references where the key ends with `<prefix><sep><value>`.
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
    """Referenced keys if the plaintext points to other encrypted records in storage, else None."""
    if not isinstance(storage, dict) or not storage:
        return None
    obj = as_object(plaintext_bytes)
    if not isinstance(obj, (dict, list)) or find_mnemonic(obj):
        return None
    values: list[str] = []
    _collect_strings(obj, values)
    keys = list(storage.keys())
    refs = _refs_into_storage(values, keys)
    # A referenced record that is an id list rather than encrypted gets followed one more hop.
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
