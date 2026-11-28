#!/usr/bin/env python3
"""
cryptolib.py — 복호화기 "토대"(primitive 라이브러리)
=====================================================
범용 codify 의 설계 전제: **스킴마다 복호화기를 손으로 쓰지 않는다.** 연구자는 검증된
암호 프리미티브(KDF·cipher·encoder·MAC)만 한곳에 모아 두고(= 이 파일, '토대'),
해석 레이어(LLM)가 그 프리미티브를 조립해 `decrypt(record, password)` 한 함수로
복호화 코드를 **직접 짠다**. 이렇게 하면 gcm/keystore/secretbox 3종에 묶이지 않고,
LLM 이 증거에서 읽어 낸 어떤 스킴이든(AES-CBC, ChaCha20-Poly1305, argon2 KDF, 다단계
위임 등) 프리미티브 조합으로 표현된다.

설계 원칙:
  - 지갑·스킴 하드코딩 0. 전부 표준 암호 빌딩블록이다.
  - 얇은 래퍼. cryptography / pycryptodome / pynacl / base58 / hashlib 위에 올린다.
  - 입력 관용성: password·salt 는 str/bytes 둘 다, 인코딩 입력은 base64 문자열과
    정수 배열(IndexedDB 직렬화)·hex·base58 을 모두 받는다.

이 라이브러리는 LLM 이 작성한 복호화기가 import 할 수 있는 **유일한** 외부 모듈이다
(generated_runner 의 allowlist). 따라서 여기에 없는 연산은 LLM 코드에서 쓸 수 없고,
여기에 있는 것만으로 조립해야 한다 — 토대의 경계 = 도구가 보증하는 안전한 연산의 경계.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as _hmac
from typing import Union

Bytesish = Union[str, bytes, bytearray, list, tuple]


# ── 바이트 변환 ───────────────────────────────────────────────────────────────
def as_bytes(x: Bytesish) -> bytes:
    """str→utf-8, int 리스트→bytes, bytes→그대로. KDF/cipher 인자 정규화에 쓴다."""
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, (list, tuple)):
        return bytes(x)
    raise TypeError(f"바이트로 변환 불가: {type(x).__name__}")


# ── 인코더(저장 포맷 → 바이트) ─────────────────────────────────────────────────
def from_b64(x: Bytesish) -> bytes:
    """base64 문자열, 또는 이미 바이트/정수 배열을 바이트로."""
    if isinstance(x, (list, tuple)):
        return bytes(x)
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    return base64.b64decode(x)


def from_b58(x: Union[str, bytes]) -> bytes:
    """base58(비트코인 알파벳) → 바이트."""
    import base58
    return base58.b58decode(x)


def from_hex(s: Union[str, bytes]) -> bytes:
    """hex 문자열(앞 '0x' 허용) → 바이트."""
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    s = s[2:] if s.startswith("0x") else s
    return binascii.unhexlify(s)


def to_utf8(b: Bytesish) -> str:
    return as_bytes(b).decode("utf-8", errors="replace")


# ── KDF(비밀번호 → 키) ─────────────────────────────────────────────────────────
def pbkdf2(password: Bytesish, salt: Bytesish, iterations: int,
           dklen: int = 32, hash: str = "sha256") -> bytes:
    """PBKDF2-HMAC. hash 는 'sha256'|'sha512' 등 hashlib 이름."""
    return hashlib.pbkdf2_hmac(hash, as_bytes(password), as_bytes(salt),
                               int(iterations), int(dklen))


def scrypt(password: Bytesish, salt: Bytesish, n: int, r: int, p: int,
           dklen: int = 32, maxmem: int = 0) -> bytes:
    """scrypt. maxmem=0 이면 N·r 에 맞춰 넉넉히 자동 설정."""
    if not maxmem:
        maxmem = max(132 * 1024 * 1024, 128 * int(n) * int(r) * 2)
    return hashlib.scrypt(as_bytes(password), salt=as_bytes(salt),
                          n=int(n), r=int(r), p=int(p), dklen=int(dklen), maxmem=maxmem)


def argon2id(password: Bytesish, salt: Bytesish, time_cost: int, memory_cost: int,
             parallelism: int, dklen: int = 32) -> bytes:
    """argon2id (argon2-cffi 설치 시). 최신 지갑의 KDF 선택지."""
    from argon2.low_level import hash_secret_raw, Type
    return hash_secret_raw(as_bytes(password), as_bytes(salt), time_cost=int(time_cost),
                           memory_cost=int(memory_cost), parallelism=int(parallelism),
                           hash_len=int(dklen), type=Type.ID)


# ── cipher(복호화) ─────────────────────────────────────────────────────────────
def aes_gcm_decrypt(key: bytes, iv: bytes, data: bytes, aad: bytes | None = None) -> bytes:
    """AES-GCM(AEAD). 인증 태그는 data 끝 16B 에 내장(WebCrypto/browser-passworder 규약).
    태그 불일치면 예외 → 비밀번호/파라미터 오류 판별 오라클."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).decrypt(iv, data, aad)


def aes_ctr_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CTR(스트림). keystore v3 cipher. iv=초기 카운터 블록(16B)."""
    from Crypto.Cipher import AES
    return AES.new(key, AES.MODE_CTR, initial_value=iv, nonce=b"").decrypt(data)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes, unpad: bool = True) -> bytes:
    """AES-CBC. unpad=True 면 PKCS#7 패딩 제거."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = dec.update(data) + dec.finalize()
    if unpad and pt:
        n = pt[-1]
        if 1 <= n <= 16 and pt[-n:] == bytes([n]) * n:
            pt = pt[:-n]
    return pt


def chacha20poly1305_decrypt(key: bytes, nonce: bytes, data: bytes,
                             aad: bytes | None = None) -> bytes:
    """ChaCha20-Poly1305(AEAD). nonce 12B, 태그 내장. 일부 최신 지갑 cipher."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key).decrypt(nonce, data, aad)


def secretbox_open(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """NaCl/libsodium secretbox = XSalsa20-Poly1305(AEAD). nonce 24B."""
    import nacl.secret
    return nacl.secret.SecretBox(key).decrypt(ciphertext, nonce)


# ── MAC / hash ────────────────────────────────────────────────────────────────
def keccak256(data: Bytesish) -> bytes:
    """Keccak-256(이더리움 MAC). SHA3-256(NIST)와 패딩이 다르니 구분."""
    from Crypto.Hash import keccak
    h = keccak.new(digest_bits=256)
    h.update(as_bytes(data))
    return h.digest()


def sha256(data: Bytesish) -> bytes:
    return hashlib.sha256(as_bytes(data)).digest()


def sha512(data: Bytesish) -> bytes:
    return hashlib.sha512(as_bytes(data)).digest()


def hmac_sha256(key: Bytesish, data: Bytesish) -> bytes:
    return _hmac.new(as_bytes(key), as_bytes(data), hashlib.sha256).digest()


def ct_equal(a: Bytesish, b: Bytesish) -> bool:
    """상수시간 비교(MAC 검증용)."""
    return _hmac.compare_digest(as_bytes(a), as_bytes(b))


# ── BIP39(엔트로피 → 니모닉) ───────────────────────────────────────────────────
def bip39_from_entropy(entropy: Bytesish) -> str:
    """엔트로피 바이트 → BIP39 영어 니모닉(mnemonic 설치 시). seed vault 평문 복원 끝단."""
    from mnemonic import Mnemonic
    return Mnemonic("english").to_mnemonic(as_bytes(entropy))


# ── 저장소에서 레코드 찾기 ──────────────────────────────────────────────────────
def find_records(store, fields) -> list:
    """저장소 사전(또는 임의의 JSON 값)에서 fields 를 모두 가진 객체를 깊이 우선으로 모은다.
    복호화기의 record 는 확장 저장소 전체 {저장 키: 값} 이므로, 스킴 형식의 레코드를
    필드 이름으로 찾는다. 반환: [(경로, 객체)]."""
    need = set(fields)
    out = []

    def walk(o, path):
        if isinstance(o, dict):
            if need <= set(o):
                out.append((path, o))
            for k, v in o.items():
                walk(v, f"{path}/{k}")
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, f"{path}[{i}]")

    walk(store, "")
    return out


# 토대가 노출하는 공개 심볼(generated_runner 가 네임스페이스로 주입).
__all__ = [
    "as_bytes", "from_b64", "from_b58", "from_hex", "to_utf8",
    "pbkdf2", "scrypt", "argon2id",
    "aes_gcm_decrypt", "aes_ctr_decrypt", "aes_cbc_decrypt",
    "chacha20poly1305_decrypt", "secretbox_open",
    "keccak256", "sha256", "sha512", "hmac_sha256", "ct_equal",
    "bip39_from_entropy", "find_records",
]
