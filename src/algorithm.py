#!/usr/bin/env python3
"""Turn a decryption flow into algorithm expressions.

Evidence priority: stage text > generated decryptor code > candidate crypto_parameters."""
from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

# (display name, regex). secretbox is NaCl XSalsa20-Poly1305.
_KDF_VOCAB = [
    ("Argon2id", r"argon2[-_ ]?id"), ("Argon2i", r"argon2[-_ ]?i\b"),
    ("Argon2d", r"argon2[-_ ]?d\b"), ("Argon2", r"argon2"),
    ("PBKDF2", r"pbkdf2"), ("scrypt", r"scrypt"),
]
_CIPHER_VOCAB = [
    ("AES-{}GCM", r"aes[-_ ]?(?:(128|192|256)[-_ ]?)?gcm"),
    ("AES-{}CTR", r"aes[-_ ]?(?:(128|192|256)[-_ ]?)?ctr"),
    ("AES-{}CBC", r"aes[-_ ]?(?:(128|192|256)[-_ ]?)?cbc"),
    ("XChaCha20-Poly1305", r"xchacha20[-_ ]?poly1305"),
    ("ChaCha20-Poly1305", r"(?<!x)chacha20[-_ ]?poly1305"),
    ("XSalsa20-Poly1305", r"xsalsa20[-_ ]?poly1305|secretbox"),
]
_MAC_VOCAB = [("keccak256", r"keccak|sha3"), ("HMAC", r"hmac")]
_HASH_VOCAB = [("SHA256", r"sha[-_ ]?256"), ("SHA512", r"sha[-_ ]?512"), ("SHA1", r"sha[-_ ]?1\b")]
# HMAC used as the PBKDF2 PRF is not a MAC.
_PRF_HMAC = re.compile(r"pbkdf2[-_ ]?hmac|prf['\"]?\s*[:=]\s*['\"]?hmac", re.I)

# KDF cost args: (display symbol, aliases in evidence). RFC 8018, 7914, 9106.
_KDF_ARGS = {
    "PBKDF2": [("iterations", ("iterations", "c"))],
    # The engine records scrypt r, p as r_param, p_param.
    "scrypt": [("N", ("n",)), ("r", ("r", "r_param")), ("p", ("p", "p_param"))],
    "Argon2": [("t", ("t", "iterations")), ("m", ("m",)), ("p", ("p", "parallelism"))],
}
_DKLEN = ("dklen", "keylen", "length")


def _strip_bits(name: str) -> str:
    return re.sub(r"-(128|192|256)-", "-", name)


def _find(vocab, text: str) -> list[str]:
    low = (text or "").lower()
    out: list[str] = []
    for name, pat in vocab:
        for m in re.finditer(pat, low):
            shown = name.format(f"{m.group(1)}-" if m.groups() and m.group(1) else "") if "{}" in name else name
            if shown not in out:
                out.append(shown)

    # Drop a generic name like AES-GCM or Argon2 when a specific one like AES-256-GCM or Argon2id is present.
    has_argon_variant = any(x.startswith("Argon2") and x != "Argon2" for x in out)
    return [n for n in out
            if not (n == "Argon2" and has_argon_variant)
            and not (_strip_bits(n) == n and any(x != n and _strip_bits(x) == n for x in out))]


def _mac_text(text: str) -> str:
    return _PRF_HMAC.sub(" ", text or "")


def _slot(tiers: Iterable[str], vocab, *, mac: bool = False) -> list[str]:
    for text in tiers:
        names = _find(vocab, _mac_text(text) if mac else text)
        if names:
            return names
    return []


def _params(cls: dict[str, Any]) -> tuple[set[str], dict[str, str], list[int]]:
    """crypto_parameters → (names read from the record, literal values in source, key split)."""
    runtime: set[str] = set()
    literal: dict[str, str] = {}
    key_slice: list[int] = []
    for cp in cls.get("crypto_parameters") or []:
        name = str(cp.get("name") or "").lower()
        prov = cp.get("provenance")
        val = cp.get("value")
        if prov == "runtime":
            runtime.add(name)
        elif prov == "literal":
            if name == "key_slice":
                key_slice = [int(x) for x in re.findall(r"\d+", str(val))]
            else:
                literal.setdefault(name, str(val))
        elif prov == "scope-const" and re.fullmatch(r"\d+", str(val or "")):
            # A number resolved from a module constant is a literal too.
            literal.setdefault(name, str(val))
    return runtime, literal, key_slice


def evidence(cls: dict[str, Any] | None = None, *, verified_texts: Iterable[str] = (),
             runner_texts: Iterable[str] = (), prehash: bool | None = None,
             mac_present: bool | None = None) -> dict[str, Any]:
    cls = cls or {}
    runtime, literal, key_slice = _params(cls)
    hashes_lit = " ".join(v for k, v in literal.items() if k == "hash")
    v = " ".join(t for t in verified_texts if t)
    r = " ".join(t for t in runner_texts if t)
    kdf_t = (v, r, " ".join(map(str, cls.get("kdf") or [])))
    cipher_t = (v, r, " ".join(map(str, cls.get("cipher") or [])))
    mac_t = (v, r, " ".join(map(str, cls.get("mac") or [])))
    hash_t = (v, r, hashes_lit)
    if prehash is None:
        prehash = bool(cls.get("password_preprocess_detected"))
    macs = _slot(mac_t, _MAC_VOCAB, mac=True)
    if mac_present is None:
        mac_present = bool(macs)
    return {
        "kdf": _slot(kdf_t, _KDF_VOCAB),
        "cipher": _slot(cipher_t, _CIPHER_VOCAB),
        "mac": macs,
        "hash": _slot(hash_t, _HASH_VOCAB),
        "runtime": runtime, "literal": literal, "key_slice": key_slice,
        "prehash": prehash, "mac_present": bool(mac_present),
    }


def _arg(sym: str, aliases: Iterable[str], ev: dict) -> tuple[str, str]:
    """(shown, source). source is record | literal | missing."""
    for a in aliases:
        if a in ev["runtime"]:
            return a, "record"
    for a in aliases:
        if a in ev["literal"]:
            return ev["literal"][a], "literal"
    return sym, "missing"


def _kdf_family(kdf: str) -> str:
    return "Argon2" if kdf.startswith("Argon2") else kdf


def _kdf_call(kdf: str, secret: str, salt: str, ev: dict, override: dict | None = None) -> str:
    override = override or {}
    args = [secret, salt]
    for sym, aliases in _KDF_ARGS.get(_kdf_family(kdf), []):
        args.append(override.get(sym, _arg(sym, aliases, ev)[0]))
    dk, src = _arg("dklen", _DKLEN, ev)
    if src != "missing":
        args.append(dk)
    if kdf == "PBKDF2" and ev["hash"]:
        name = f"PBKDF2-HMAC-{ev['hash'][0]}"
    elif kdf:
        name = kdf
    else:
        name = "KDF"
    return f"{name}({', '.join(args)})"


def _nonce_name(cipher: str) -> str:
    return "nonce" if "Poly1305" in cipher else "iv"


def _suffix(name: str, i: int, n: int) -> str:
    return f"{name}{i}" if n > 1 else name


def compose(ev: dict[str, Any], stages: int = 1) -> list[str]:
    """Evidence → expression lines. With stages >= 2, each plaintext is the next stage's secret."""
    stages = max(1, int(stages or 1))
    kdfs, ciphers, macs = ev["kdf"], ev["cipher"], ev["mac"]
    cipher = ciphers[0] if len(ciphers) == 1 else ""
    mac = macs[0] if macs else ""
    # A verify step with no known MAC name gets the generic MAC symbol.
    mac_present = bool(ev.get("mac_present")) or bool(mac)
    nonce = _nonce_name(cipher)
    authenticated = mac_present or "GCM" in cipher or "Poly1305" in cipher
    # AEAD tags already authenticate; no separate MAC line or field.
    if "GCM" in cipher or "Poly1305" in cipher:
        mac, mac_present = "", False

    # With [a:b] split evidence, the front is the cipher key and the slice is the MAC key.
    ks = ev["key_slice"]
    split = len(ks) >= 2 and 0 < ks[0] < ks[1] and mac_present

    cost_record: list[str] = []
    for k in kdfs or [""]:
        for sym, aliases in _KDF_ARGS.get(_kdf_family(k), []):
            shown, src = _arg(sym, aliases, ev)
            if src == "record" and shown not in cost_record:
                cost_record.append(shown)
    dk, dk_src = _arg("dklen", _DKLEN, ev)
    if dk_src == "record":
        cost_record.append(dk)

    # Cost args found in neither record nor source become an argmax over the tag/MAC check, if there is one.
    def _missing(k: str) -> list[str]:
        return [sym for sym, aliases in _KDF_ARGS.get(_kdf_family(k), [])
                if _arg(sym, aliases, ev)[1] == "missing"]

    lines = ["password = user password"]
    secret = "password"
    if ev["prehash"]:
        lines.append("pw = Prehash(password)")
        secret = "pw"

    for i in range(1, stages + 1):
        S = lambda x: _suffix(x, i, stages)  # noqa: E731
        fields = [S("ciphertext"), S("salt"), S(nonce)]
        if len(kdfs) > 1:
            fields.append(S("kdf"))
        if len(ciphers) > 1:
            fields.append(S("cipher"))
        if i == 1:
            fields += cost_record
        if mac_present:
            fields.append(S("mac"))
        lines.append(f"{', '.join(fields)} = GetValuesFromVault({', '.join(f.upper() for f in fields)})")

        key = S("key")
        enc_key = f"{key}[0:{ks[0]}]" if split else key
        mac_key = f"{key}[{ks[0]}:{ks[1]}]" if split else key

        for k in (kdfs if len(kdfs) > 1 else [kdfs[0] if kdfs else ""]):
            cond = f"   if {S('kdf')} = {k.lower()}" if len(kdfs) > 1 else ""
            missing = _missing(k) if i == 1 and authenticated else []
            if missing:
                probe_vars = {m: ("i" if m == "iterations" else m) for m in missing}
                probe_key = _kdf_call(k, secret, S("salt"), ev, probe_vars)
                if mac_present:
                    probe = f"{mac or 'MAC'}-Verify({S('mac')}, {probe_key}, {S('ciphertext')})"
                else:
                    probe = f"{cipher}-Verify({S('ciphertext')}, {probe_key}, {S(nonce)})"
                idx = ",".join(probe_vars.values())
                idx = idx if len(missing) == 1 else "{" + idx + "}"
                lines.append(f"{', '.join(missing)} = argmax_{idx} {probe}{cond}")
            lines.append(f"{key} = {_kdf_call(k, secret, S('salt'), ev)}{cond}")

        if mac == "keccak256":
            lines.append(f"keccak256({mac_key} || {S('ciphertext')}) == {S('mac')}")
        elif mac:
            h = f"-{ev['hash'][0]}" if ev["hash"] else ""
            lines.append(f"HMAC{h}({mac_key}, {S('ciphertext')}) == {S('mac')}")
        elif mac_present:
            lines.append(f"MAC({mac_key} || {S('ciphertext')}) == {S('mac')}")

        pt = S("plaintext")
        if len(ciphers) > 1:
            for c in ciphers:
                lines.append(f"{pt} = {c}-Decrypt({S('ciphertext')}, {enc_key}, {S(nonce)})   if {S('cipher')} = {c.lower()}")
        else:
            dec = f"{cipher}-Decrypt" if cipher else "Decrypt"
            lines.append(f"{pt} = {dec}({S('ciphertext')}, {enc_key}, {S(nonce)})")
        secret = pt
    return _align(lines)


def _align(lines: list[str]) -> list[str]:
    """Pad the left side of single assignments to one width. == checks and multi-assignments are left alone."""
    def single(ln):
        return " = " in ln and " == " not in ln and "," not in ln.split(" = ", 1)[0]
    width = max((len(ln.split(" = ", 1)[0]) for ln in lines if single(ln)), default=0)
    out = []
    for ln in lines:
        if single(ln):
            lhs, rhs = ln.split(" = ", 1)
            out.append(f"{lhs.ljust(width)} = {rhs}")
        else:
            out.append(ln)
    return out


def _runner_texts(cls: dict[str, Any]) -> list[str]:
    try:
        return [Path(cls["generated_path"]).read_text(encoding="utf-8")] if cls.get("generated_path") else []
    except OSError:
        return []


def from_classification(cls: dict[str, Any]) -> list[str]:
    """cls is a candidate_evidence result; its generated_path, if any, is read as decryptor code."""
    return compose(evidence(cls, runner_texts=_runner_texts(cls)))


def for_flow(flow: dict[str, Any], base, pkg: dict[str, Any] | None = None) -> list[str]:
    """Verified flow dict → expression lines. Without pkg, the package is loaded from inputs.llm_json."""
    base = Path(base)
    stages = flow.get("stages") or []
    # Count only decrypt stages that name a cipher. Prehash or handoff steps labeled decrypt
    # would add ciphertext layers that do not exist.
    n_decrypt = sum(1 for s in stages if s.get("kind") == "decrypt"
                    and _find(_CIPHER_VOCAB, " ".join(str(s.get(k, "")) for k in ("title", "subtitle", "evidence"))))
    verified = [f"{s.get('title', '')} {s.get('subtitle', '')}" for s in stages
                if s.get("kind") != "codify"]
    verified.append(str(flow.get("scheme") or ""))
    # A verify stage before the last one is a separate MAC check.
    last_i = len(stages) - 1
    mac_present = any(s.get("kind") == "verify" and i != last_i for i, s in enumerate(stages))

    cls: dict[str, Any] = {}
    llm_json = (flow.get("inputs") or {}).get("llm_json")
    func_id = str(flow.get("selected_function") or "")
    if func_id and (pkg is not None or llm_json):
        try:
            from decryptors.codify_from_package import candidate_evidence
            if pkg is None:
                path = Path(llm_json) if Path(llm_json).is_absolute() else base / llm_json
                pkg = json.loads(path.read_text(encoding="utf-8"))
            cls = candidate_evidence(pkg, func_id) or {}
        except Exception:
            cls = {}

    flow_txt = " ".join(verified + [str(s.get("evidence") or "") for s in stages]).lower()
    prehash = bool(cls.get("password_preprocess_detected")) or any(
        k in flow_txt for k in ("prehash", "pre-hash", "preprocess", "전처리", "선해시"))
    runner: list[str] = []
    dp = str(flow.get("decryptor_path") or "")
    if dp:
        with contextlib.suppress(OSError):
            runner = [(Path(dp) if Path(dp).is_absolute() else base / dp).read_text(encoding="utf-8")]
    ev = evidence(cls, verified_texts=verified, runner_texts=runner, prehash=prehash,
                  mac_present=(mac_present or None))
    return compose(ev, stages=n_decrypt or 1)


if __name__ == "__main__":
    demos = {
        "PBKDF2 + AES-GCM, iterations in the record": dict(
            kdf=["pbkdf2"], cipher=["aes-gcm"],
            crypto_parameters=[{"name": "hash", "provenance": "literal", "value": "SHA-256"},
                               {"name": "dklen", "provenance": "literal", "value": "256"},
                               {"name": "iterations", "provenance": "runtime", "value": "x.iterations"}]),
        "PBKDF2 + AES-GCM, no iterations": dict(
            kdf=["pbkdf2"], cipher=["aes-gcm"],
            crypto_parameters=[{"name": "hash", "provenance": "literal", "value": "SHA-256"}]),
        "Argon2id + AES-CBC": dict(kdf=["argon2id"], cipher=["aes-cbc"]),
    }
    for name, cls in demos.items():
        print(f"# {name}")
        for ln in from_classification(cls):
            print("    " + ln)
        print()
