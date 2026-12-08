"""Thin wrappers over the crypto primitives (KDF, cipher, encoding, MAC) that generated decryptors use.

This is the only outside module generated_runner injects, so generated code can't use anything not here.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as _hmac
from typing import Union

Bytesish = Union[str, bytes, bytearray, list, tuple]


def as_bytes(x: Bytesish) -> bytes:
    """str is encoded as UTF-8, int lists become bytes."""
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, (list, tuple)):
        return bytes(x)
    raise TypeError(f"바이트로 변환 불가: {type(x).__name__}")


def from_b64(x: Bytesish) -> bytes:
    """Decode base64. Bytes and int lists are returned as bytes unchanged."""
    if isinstance(x, (list, tuple, bytes, bytearray)):
        return bytes(x)
    return base64.b64decode(x)


def from_b58(x: str | bytes) -> bytes:
    """base58, Bitcoin alphabet."""
    import base58
    return base58.b58decode(x)


def from_hex(s: str | bytes) -> bytes:
    """Hex string, optional '0x' prefix."""
    if isinstance(s, (bytes, bytearray)):
        return bytes(s)
    return binascii.unhexlify(s[2:] if s.startswith("0x") else s)


def to_utf8(b: Bytesish) -> str:
    return as_bytes(b).decode("utf-8", errors="replace")


def pbkdf2(password: Bytesish, salt: Bytesish, iterations: int,
           dklen: int = 32, hash: str = "sha256") -> bytes:
    """PBKDF2-HMAC. hash is a hashlib name ('sha256', 'sha512', ...)."""
    return hashlib.pbkdf2_hmac(hash, as_bytes(password), as_bytes(salt),
                               int(iterations), int(dklen))


def scrypt(password: Bytesish, salt: Bytesish, n: int, r: int, p: int,
           dklen: int = 32, maxmem: int = 0) -> bytes:
    """maxmem=0 picks a limit large enough for n and r."""
    if not maxmem:
        maxmem = max(132 * 1024 * 1024, 128 * int(n) * int(r) * 2)
    return hashlib.scrypt(as_bytes(password), salt=as_bytes(salt),
                          n=int(n), r=int(r), p=int(p), dklen=int(dklen), maxmem=maxmem)


def argon2id(password: Bytesish, salt: Bytesish, time_cost: int, memory_cost: int,
             parallelism: int, dklen: int = 32) -> bytes:
    """Needs argon2-cffi."""
    from argon2.low_level import hash_secret_raw, Type
    return hash_secret_raw(as_bytes(password), as_bytes(salt), time_cost=int(time_cost),
                           memory_cost=int(memory_cost), parallelism=int(parallelism),
                           hash_len=int(dklen), type=Type.ID)


def aes_gcm_decrypt(key: bytes, iv: bytes, data: bytes, aad: bytes | None = None) -> bytes:
    """Tag is the last 16 bytes of data, as in WebCrypto.

    Raises on a tag mismatch, so it doubles as a password check."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).decrypt(iv, data, aad)


def aes_ctr_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """iv is the initial 16-byte counter block."""
    from Crypto.Cipher import AES
    return AES.new(key, AES.MODE_CTR, initial_value=iv, nonce=b"").decrypt(data)


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes, unpad: bool = True) -> bytes:
    """unpad=True strips PKCS#7 padding, only if the padding is well formed."""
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
    """12-byte nonce. Tag is appended to data."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key).decrypt(nonce, data, aad)


def secretbox_open(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """NaCl secretbox (XSalsa20-Poly1305). 24-byte nonce."""
    import nacl.secret
    return nacl.secret.SecretBox(key).decrypt(ciphertext, nonce)


def keccak256(data: Bytesish) -> bytes:
    """Keccak-256 as used by Ethereum. Different padding, so not the same as SHA3-256."""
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
    return _hmac.compare_digest(as_bytes(a), as_bytes(b))


def bip39_from_entropy(entropy: Bytesish) -> str:
    """Entropy to an English BIP39 mnemonic. Needs the mnemonic package."""
    from mnemonic import Mnemonic
    return Mnemonic("english").to_mnemonic(as_bytes(entropy))


def find_records(store, fields) -> list:
    """Depth-first search of a JSON value for objects that have all of fields. Returns [(path, obj)]."""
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


# Symbols generated_runner injects into the exec namespace.
__all__ = [
    "as_bytes", "from_b64", "from_b58", "from_hex", "to_utf8",
    "pbkdf2", "scrypt", "argon2id",
    "aes_gcm_decrypt", "aes_ctr_decrypt", "aes_cbc_decrypt",
    "chacha20poly1305_decrypt", "secretbox_open",
    "keccak256", "sha256", "sha512", "hmac_sha256", "ct_equal",
    "bip39_from_entropy", "find_records",
]
