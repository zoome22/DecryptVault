#!/usr/bin/env python3
"""복호화 흐름의 증거(단계 서술 > 생성 복호화기 코드 > 후보 crypto_parameters)를 조합해
주석 없는 수식형 알고리즘 식 목록을 만든다. 지갑·포맷 이름으로 분기하지 않는다.
"""
from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

# (표시명, 탐지 정규식). 지갑·포맷 이름은 두지 않는다(secretbox 는 NaCl 의 XSalsa20-Poly1305).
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
# PBKDF2 의 PRF 로 쓰인 HMAC 은 MAC 이 아니다.
_PRF_HMAC = re.compile(r"pbkdf2[-_ ]?hmac|prf['\"]?\s*[:=]\s*['\"]?hmac", re.I)

# KDF 비용 인자: (표시 기호, 증거 이름 별칭). RFC 8018·7914·9106.
_KDF_ARGS = {
    "PBKDF2": [("iterations", ("iterations", "c"))],
    # 엔진은 scrypt 의 r·p 를 r_param·p_param 으로 기록한다.
    "scrypt": [("N", ("n",)), ("r", ("r", "r_param")), ("p", ("p", "p_param"))],
    "Argon2": [("t", ("t", "iterations")), ("m", ("m",)), ("p", ("p", "parallelism"))],
}
_DKLEN = ("dklen", "keylen", "length")


def _strip_bits(name: str) -> str:
    return re.sub(r"-(128|192|256)-", "-", name)


def _find(vocab, text: str) -> list[str]:
    """text 에 나타나는 어휘 표시명(순서 유지, 중복 없음)."""
    low = (text or "").lower()
    out: list[str] = []
    for name, pat in vocab:
        for m in re.finditer(pat, low):
            shown = name.format(f"{m.group(1)}-" if m.groups() and m.group(1) else "") if "{}" in name else name
            if shown not in out:
                out.append(shown)

    # 더 구체적인 이름이 있으면 일반 이름은 뺀다(AES-GCM vs AES-256-GCM, Argon2 vs Argon2id).
    has_argon_variant = any(x.startswith("Argon2") and x != "Argon2" for x in out)
    return [n for n in out
            if not (n == "Argon2" and has_argon_variant)
            and not (_strip_bits(n) == n and any(x != n and _strip_bits(x) == n for x in out))]


def _mac_text(text: str) -> str:
    return _PRF_HMAC.sub(" ", text or "")


def _slot(tiers: Iterable[str], vocab, *, mac: bool = False) -> list[str]:
    """우선순위가 높은 출처부터 훑어 처음 이름이 나온 출처의 이름들."""
    for text in tiers:
        names = _find(vocab, _mac_text(text) if mac else text)
        if names:
            return names
    return []


def _params(cls: dict[str, Any]) -> tuple[set[str], dict[str, str], list[int]]:
    """crypto_parameters → (레코드에서 읽는 이름, 소스 고정값, 키 분할)."""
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
            # 모듈 상수로 해결된 숫자도 소스 고정값이다.
            literal.setdefault(name, str(val))
    return runtime, literal, key_slice


def evidence(cls: dict[str, Any] | None = None, *, verified_texts: Iterable[str] = (),
             runner_texts: Iterable[str] = (), prehash: bool | None = None,
             mac_present: bool | None = None) -> dict[str, Any]:
    """흐름 서술, 복호화기 코드, 후보 증거에서 식의 재료를 모은다."""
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
    """(표시, 출처). 출처는 record | literal | missing."""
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
    """증거 → 알고리즘 식 목록. stages 가 2 이상이면 앞 평문을 다음 단계의 비밀 입력으로 잇는다."""
    stages = max(1, int(stages or 1))
    kdfs, ciphers, macs = ev["kdf"], ev["cipher"], ev["mac"]
    cipher = ciphers[0] if len(ciphers) == 1 else ""
    mac = macs[0] if macs else ""
    # 검증 단계는 있는데 MAC 이름을 모르면 generic MAC 기호로 둔다.
    mac_present = bool(ev.get("mac_present")) or bool(mac)
    nonce = _nonce_name(cipher)
    authenticated = mac_present or "GCM" in cipher or "Poly1305" in cipher
    # AEAD 는 태그가 인증을 겸하므로 별도 MAC 줄·필드를 두지 않는다.
    if "GCM" in cipher or "Poly1305" in cipher:
        mac, mac_present = "", False

    # [a:b] 분할 증거가 있으면 앞쪽은 암호 키, 분할 구간은 MAC 키.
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

    # 레코드에도 소스에도 없는 비용 인자는 태그/MAC 이 있으면 argmax 선택 식으로 드러낸다.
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
    """단일 대상 대입문의 좌변 폭을 맞춘다. 술어식(==)·다중 대상은 그대로 둔다."""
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
    """candidate_evidence 결과(generated_path 포함) → 알고리즘 식 목록."""
    return compose(evidence(cls, runner_texts=_runner_texts(cls)))


def for_flow(flow: dict[str, Any], base, pkg: dict[str, Any] | None = None) -> list[str]:
    """검증 흐름 dict → 알고리즘 식 목록. pkg 가 없으면 inputs.llm_json 에서 읽는다."""
    base = Path(base)
    stages = flow.get("stages") or []
    # 암호 프리미티브를 가리키는 decrypt 단계만 센다. prehash·handoff 를 decrypt 로 적은 단계까지
    # 세면 없는 암호문 계층이 생긴다.
    n_decrypt = sum(1 for s in stages if s.get("kind") == "decrypt"
                    and _find(_CIPHER_VOCAB, " ".join(str(s.get(k, "")) for k in ("title", "subtitle", "evidence"))))
    verified = [f"{s.get('title', '')} {s.get('subtitle', '')}" for s in stages
                if s.get("kind") != "codify"]
    verified.append(str(flow.get("scheme") or ""))
    # 마지막이 아닌 verify 단계는 별도 MAC 검증이다.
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
        "PBKDF2 + AES-GCM, 반복수 레코드 저장": dict(
            kdf=["pbkdf2"], cipher=["aes-gcm"],
            crypto_parameters=[{"name": "hash", "provenance": "literal", "value": "SHA-256"},
                               {"name": "dklen", "provenance": "literal", "value": "256"},
                               {"name": "iterations", "provenance": "runtime", "value": "x.iterations"}]),
        "PBKDF2 + AES-GCM, 반복수 없음": dict(
            kdf=["pbkdf2"], cipher=["aes-gcm"],
            crypto_parameters=[{"name": "hash", "provenance": "literal", "value": "SHA-256"}]),
        "Argon2id + AES-CBC": dict(kdf=["argon2id"], cipher=["aes-cbc"]),
    }
    for name, cls in demos.items():
        print(f"# {name}")
        for ln in from_classification(cls):
            print("    " + ln)
        print()
