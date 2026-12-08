#!/usr/bin/env python3
"""Run a registered decryptor against a vault installed on this PC.

Plaintext never goes into return values or logs; only a 12-char SHA-256 prefix is reported.
Passwords are not stored, and decryptor stdout is swallowed.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys
from collections import Counter

import vault_indirection as _vi
from selection_protocol import L as _L
from wallet_access import wallet_parser as _wp

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


def _find(*candidates: str) -> str:
    for c in candidates:
        if c and os.path.exists(c):
            return os.path.abspath(c)
    return os.path.abspath(candidates[-1])

WALLETS = tuple(_wp.EXT_IDS)


def _h(x) -> str | None:
    """First 12 hex chars of SHA-256."""
    if x is None:
        return None
    if isinstance(x, str):
        x = x.encode()
    elif isinstance(x, (list, tuple)):
        x = json.dumps(sorted(map(list, x))).encode()
    elif not isinstance(x, (bytes, bytearray)):
        x = str(x).encode()
    return hashlib.sha256(x).hexdigest()[:12]


def _quiet(fn, *a, **k):
    """Run with stdout swallowed. On failure returns (None, exception class name); the message is
    dropped because it may contain values."""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            return fn(*a, **k), None
    except Exception as e:
        from decryptors.generated_runner import _public_type_name
        return None, _public_type_name(e)


def _render_plaintext(pt) -> str:
    """Format plaintext for reading, mnemonics first."""
    try:
        obj = _vi.as_object(pt)
        phrases = _vi.mnemonic_phrases(obj)
    except Exception:
        obj, phrases = pt, []
    if isinstance(obj, (dict, list)):
        text = json.dumps(obj, ensure_ascii=False, indent=2)
    elif isinstance(obj, (bytes, bytearray)):
        text = obj.decode("utf-8", errors="replace")
    else:
        text = str(obj)
    if not phrases:
        return text
    head = [_L("# 니모닉 (복호화된 복구 구문)", "# Mnemonic (decrypted recovery phrase)")]
    head += [f"[{i}] {ph}" for i, ph in enumerate(phrases, 1)]
    head.append(_L("\n# ── 원본 평문 ──", "\n# ── Original plaintext ──"))
    return "\n".join(head) + "\n" + text


def _per_wallet_path(reveal_file: str, wallet: str, run_suffix: str = "") -> str:
    """output.txt → output.<wallet><run_suffix>.txt"""
    safe = re.sub(r"[^0-9A-Za-z._-]+", "_", (wallet or "wallet").strip()) or "wallet"
    root, ext = os.path.splitext(reveal_file)
    return f"{root}.{safe}{run_suffix}{ext}" if ext else f"{reveal_file}.{safe}{run_suffix}"


def _emit_plaintext(wallet: str, pt, reveal_file: str, print_plain: bool, run_suffix: str = "") -> str | None:
    """Write plaintext to file and/or terminal only; return the file path. print_plain is for direct CLI use."""
    text = _render_plaintext(pt)
    revealed_to = None
    if reveal_file:
        rp = os.path.abspath(_per_wallet_path(reveal_file, wallet, run_suffix))
        d = os.path.dirname(rp)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(rp, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        revealed_to = rp
    if print_plain:
        real = sys.__stdout__  # bypass _quiet's redirect
        real.write(f"\n===== 복호화 평문 — {wallet} (이 PC 사용자 전용) =====\n")
        real.write(text + "\n")
        real.write("=" * 52 + "\n")
        real.flush()
    return revealed_to


def check_installed() -> dict:
    avail = set(_wp.available())
    return {"installed": {w: (w in avail) for w in WALLETS},
            "note": _L("설치=해당 확장의 Local Extension Settings/IndexedDB 에서 LevelDB 가 읽힘.",
                       "installed = LevelDB was read from the extension's Local Extension Settings/IndexedDB.")}


def storage_shape(target: str) -> dict:
    """Storage keys and value formats, no values. target is a wallet name or extension ID."""
    st, err = _quiet(_wp.storage_record, target)
    return _wp.shape(st) if st is not None else {"error": err}


def _make_attempt(target: str, decryptor_path: str, extractor_path: str = ""):
    """Read the vault and load the decryptor once; return (attempt(pw), error).

    record is the extractor output if extractor_path is set, else the whole storage.
    """
    if not decryptor_path:
        return None, {"stage": "load", "error_type": None,
                      "note": _L("복호화기가 없다. codify 로 선택된 흐름의 복호화기(decryptor_code)를 먼저 등록하라.",
                                 "No decryptor. Register the selected flow's decryptor (decryptor_code) via codify first.")}
    from decryptors.generated_runner import DECRYPTOR, ContractError, failure_report, load, validate
    with open(decryptor_path, encoding="utf-8") as fh:
        code = fh.read()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn = load(code, DECRYPTOR)
    except ContractError:
        return None, {"stage": "load", "error_type": "ContractError",
                      "issues": validate(code, DECRYPTOR)["issues"]}
    except Exception as e:
        return None, {"stage": "load", **failure_report(e, code, DECRYPTOR)}
    if extractor_path:
        v, e = _quiet(_wp.extract_generic, target, extractor_path)
    else:
        v, e = _quiet(_wp.storage_record, target)
    if v is None:
        return None, {"stage": "extract" if extractor_path else "storage_read", "error_type": e}

    def attempt(pw):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                pt = fn(v, pw)
        except Exception as ex:
            return None, {"stage": "decrypt", **failure_report(ex, code, DECRYPTOR)}
        if pt is None:
            return None, {"stage": "decrypt", "error_type": None,
                          "note": _L("decrypt() 가 None 을 반환", "decrypt() returned None")}
        return pt, None
    return attempt, None


_SUCCESS_NOTE = _L("LLM 생성 복호화기 (선택된 흐름 → 토대 조립, 검증·축소 네임스페이스 실행)",
                   "LLM-generated decryptor (selected flow → primitive assembly, run in a verified reduced namespace)")
_MAX_FAILURE_KINDS = 5


def _failure_groups(failures: list) -> list:
    counts = Counter(json.dumps(f, ensure_ascii=False, sort_keys=True) for f in failures)
    return [{**json.loads(k), "count": n} for k, n in counts.most_common(_MAX_FAILURE_KINDS)]


# 'N. password' / 'N) password' / 'N: password'
_LABEL_RE = re.compile(r"^\s*(\d+)\s*[.)\]:]\s+(.*\S)\s*$")


def _candidates(password, passwords, password_file) -> list:
    """(password, label) pairs; on duplicates the first wins.

    Passwords are never returned, so the label (N from a numbered line, or the line number) is how
    the user finds the one that matched.
    """
    out: list = []
    seen: set[str] = set()

    def _add(p, label):
        if p is None:
            return
        p = p.rstrip("\r\n")
        if p and p not in seen:
            seen.add(p)
            out.append((p, label))

    if password:
        _add(password, _L("직접 제공", "direct"))
    if passwords:
        for i, p in enumerate(passwords):
            _add(p, _L(f"목록 {i + 1}번", f"list #{i + 1}"))
    if password_file:
        fp = _find(password_file, os.path.join(_ROOT, password_file))
        if os.path.exists(fp):
            with open(fp, encoding="utf-8", errors="replace") as fh:
                for lineno, line in enumerate(fh, 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    m = _LABEL_RE.match(s)
                    if m:
                        _add(m.group(2), _L(f"{m.group(1)}번", f"#{m.group(1)}"))
                    else:
                        _add(s, _L(f"{lineno}번째 줄", f"line {lineno}"))
    return out


def _precheck(wallet: str, ext_id: str) -> dict | None:
    """Check the wallet is supported and installed. Result dict if blocked, None if OK."""
    if not ext_id and wallet not in WALLETS:
        return {"wallet": wallet, "error": _L(
            f"지원 지갑 아님. {list(WALLETS)} 중 하나. (임의 확장은 ext_id 로 준다)",
            f"Unsupported wallet. One of {list(WALLETS)}. (For an arbitrary extension, pass ext_id.)")}
    if not _wp.storage_dirs(ext_id or wallet):
        return {
            "wallet": wallet,
            "installed": False,
            "success": False,
            "note": _L("이 PC 의 Chrome 프로필에서 해당 확장 vault 를 찾지 못함 (미설치이거나 다른 프로필/브라우저).",
                       "The extension's vault was not found in this PC's Chrome profile "
                       "(not installed, or a different profile/browser)."),
        }
    return None


def _classify_plaintext(pt, target: str):
    """(mnemonic, indirection, need_review). Only a mnemonic ends the run.
    Otherwise follow the pointer; if there is none, ask the user."""
    mnem = indirection = None
    need_review = False
    try:
        mnem = _vi.has_mnemonic(pt)
        if mnem is None:
            _storage = _wp.storage_record(target)
            ind = _vi.detect(pt, _storage)
            if ind:
                indirection = {
                    "referenced_records": [
                        {"key": k, "shape": _wp.shape(_storage[k])} for k in ind["referenced_records"]
                    ],
                    "note": _L(
                        "이 복호화 평문에서 BIP39 니모닉을 찾지 못했고, 평문이 다른 저장소 "
                        "레코드를 가리키는 인덱스로 보인다. 아래 레코드를 복호화하는 단계를 "
                        "복호화기에 이어서 작성하라(record 에 저장소 전체가 들어오므로 포인터를 "
                        "따라가 한 번 더 복호화). 그 결과에서 다시 니모닉을 확인한다.",
                        "No BIP39 mnemonic was found in this decrypted plaintext, and the plaintext "
                        "looks like an index pointing to another storage record. Continue the decryptor "
                        "with a step that decrypts the record below (the whole storage is in record, so "
                        "follow the pointer and decrypt once more). Then check for a mnemonic again in that result."),
                }
            else:
                need_review = True
    except Exception:
        mnem = indirection = None
        need_review = False
    return mnem, indirection, need_review


def _success_note(mnem, indirection) -> str:
    if mnem is not None:
        n = _L(f"BIP39 니모닉 {mnem['words']}단어 확인({mnem['how']}).",
               f"BIP39 mnemonic confirmed: {mnem['words']} words ({mnem['how']}).")
        return f"{_SUCCESS_NOTE} — {n}"
    if indirection is not None:
        return _L("인덱스/포인터가 복호화됨(니모닉 아님) — 가리키는 레코드를 한 단계 더 복호화해야 한다.",
                  "An index/pointer was decrypted (not a mnemonic) — the referenced record must be "
                  "decrypted one more step.")
    return _L("복호화는 됐으나 BIP39 니모닉을 찾지 못함 — 이 값을 열어 확인해도 될지 사용자에게 물어야 한다.",
              "Decryption succeeded but no BIP39 mnemonic was found — ask the user whether this value "
              "may be opened and checked.")


def _success_result(wallet: str, target: str, pt, label, tried: int, total: int,
                    reveal_file: str, print_plain: bool, reveal_suffix: str) -> dict:
    mnem, indirection, need_review = _classify_plaintext(pt, target)
    revealed_to = _emit_plaintext(wallet, pt, reveal_file, print_plain, reveal_suffix)
    out = {
        "wallet": wallet,
        "installed": True,
        "success": True,
        "terminal": mnem is not None,
        "mnemonic_found": mnem is not None,
        "plaintext_sha256_12": _h(pt),
        "candidates_total": total,
        "tried": tried,
        # Label only, so the password never reaches the LLM.
        "matched_label": label,
        "note": _success_note(mnem, indirection),
    }
    if mnem is not None:
        out["mnemonic"] = {"how": mnem["how"], "words": mnem["words"]}
    if indirection is not None:
        out["vault_indirection"] = indirection
    if need_review:
        out["needs_user_review"] = {
            "question": _L(
                "복호화된 평문에서 BIP39 니모닉을 찾지 못했습니다. 이 값을 열어봐도 될까요? "
                "아니면 제가 열어보고 알려드릴까요?",
                "No BIP39 mnemonic was found in the decrypted plaintext. May I open this value? "
                "Or shall I open it and tell you what it is?"),
            "plaintext_path": revealed_to or _L("(저장 안 됨: reveal 경로 지정 필요)",
                                                 "(not saved: specify a reveal path)"),
        }
    if revealed_to:
        out["revealed_to"] = revealed_to
    return out


def _no_match_result(wallet: str, tried: int, total: int, failures: list) -> dict:
    from decryptors.generated_runner import failure_summary
    groups = _failure_groups(failures)
    return {
        "wallet": wallet,
        "installed": True,
        "success": False,
        "candidates_total": total,
        "tried": tried,
        "failures": groups,
        "note": (_L(f"후보 {tried}개 모두 불일치. 가장 많은 실패({groups[0]['count']}회): {failure_summary(groups[0])}",
                    f"All {tried} candidates mismatched. Most common failure ({groups[0]['count']}x): "
                    f"{failure_summary(groups[0])}") if groups
                 else _L(f"후보 {tried}개 모두 불일치.", f"All {tried} candidates mismatched.")),
        "hint": _L("모든 후보가 같은 줄의 복호화·인증 단계(예: InvalidTag)에서 실패하면 비밀번호 불일치이거나 "
                   "그 앞 단계(KDF·키 길이·인코딩)가 틀린 것이다. 다른 단계·예외(TypeError, KeyError 등)면 코드 오류다.",
                   "If all candidates fail at the same decryption/authentication line (e.g., InvalidTag), it's a "
                   "password mismatch or a wrong earlier step (KDF, key length, encoding). A different "
                   "step/exception (TypeError, KeyError, etc.) is a code error."),
    }


def run(wallet: str, password: str = "", passwords=None, password_file: str = "",
        reveal_file: str = "", print_plain: bool = False, decryptor_path: str = "",
        extractor_path: str = "", ext_id: str = "", reveal_suffix: str = "") -> dict:
    """Try each password candidate on the installed vault. Returns success, fingerprint and file path only."""
    wallet = (wallet or "").strip().lower()
    blocked = _precheck(wallet, ext_id)
    if blocked is not None:
        return blocked
    target = ext_id or wallet

    cands = _candidates(password, passwords, password_file)
    if not cands:
        return {
            "wallet": wallet,
            "installed": True,
            "success": False,
            "note": _L("설치는 확인됨. 복호화를 실행하려면 비밀번호(또는 비밀번호 리스트)가 필요함.",
                       "Installation confirmed. A password (or password list) is required to run decryption."),
        }

    from decryptors.generated_runner import failure_summary
    attempt, extract_err = _make_attempt(target, decryptor_path, extractor_path)
    if attempt is None:
        return {"wallet": wallet, "installed": True, "success": False, "candidates_total": len(cands),
                "tried": 0, "failure": extract_err,
                "note": _L(f"vault 읽기/복호화기 적용 실패: {failure_summary(extract_err)}",
                           f"vault read / decryptor application failed: {failure_summary(extract_err)}")}

    tried = 0
    failures = []
    for tried, (pw, label) in enumerate(cands, 1):
        pt, failure = attempt(pw)
        if failure is not None:
            failures.append(failure)
        if pt is not None:
            return _success_result(wallet, target, pt, label, tried, len(cands),
                                   reveal_file, print_plain, reveal_suffix)

    return _no_match_result(wallet, tried, len(cands), failures)


if __name__ == "__main__":
    # No args: only check what is installed. --print shows plaintext on screen; manual runs only.
    import argparse
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Decrypt an installed wallet vault (plaintext goes to a file or this terminal only)")
    ap.add_argument("wallet", nargs="?", help="metamask|rabby|coinbase|phantom|trust")
    ap.add_argument("password", nargs="?", default="", help="a single password")
    ap.add_argument("--file", "-f", dest="password_file", default="", help="password candidates, one per line")
    ap.add_argument("--reveal", dest="reveal_file", default=os.path.join(_ROOT, "secrets", "output.txt"),
                    help="plaintext output (default secrets/output.txt, written as output.<wallet>.txt)")
    ap.add_argument("--no-reveal", dest="no_reveal", action="store_true",
                    help="do not write the plaintext")
    ap.add_argument("--print", dest="print_plain", action="store_true", help="print the plaintext in this terminal")
    ap.add_argument("--decryptor-file", dest="decryptor_file", default="",
                    help="generated decryptor .py registered by codify (its generated_path); required")
    ap.add_argument("--extractor-file", dest="extractor_file", default="",
                    help="generated extractor .py written with extractorlib")
    ap.add_argument("--ext-id", dest="ext_id", default="",
                    help="extension ID for other extensions; wallet is then just a label")
    args = ap.parse_args()

    if not args.wallet:
        print(json.dumps(check_installed(), ensure_ascii=False, indent=2))
    else:
        res = run(args.wallet, password=args.password, password_file=args.password_file,
                  reveal_file="" if args.no_reveal else args.reveal_file,
                  print_plain=args.print_plain,
                  decryptor_path=args.decryptor_file, extractor_path=args.extractor_file,
                  ext_id=args.ext_id)
        print(json.dumps(res, ensure_ascii=False, indent=2))
