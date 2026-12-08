#!/usr/bin/env python3
"""등록된 복호화기를 이 PC 에 설치된 vault 로 실행한다.

평문은 반환·로그에 담지 않고 SHA-256 앞 12자리 지문으로만 보고한다. 비밀번호는 저장·로그하지
않고, 복호화기의 stdout 은 삼킨다.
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

# 연구용 레지스트리가 아니라 vault 리더가 아는 확장만 이름으로 받는다.
WALLETS = tuple(_wp.EXT_IDS)


def _h(x) -> str | None:
    """평문의 지문(SHA-256 앞 12자리). 평문 자체는 절대 반환하지 않는다."""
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
    """stdout 을 삼키고 실행. 실패하면 (None, 예외 클래스 이름) — 메시지는 값이 섞일 수 있어 내지 않는다."""
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            return fn(*a, **k), None
    except Exception as e:
        from decryptors.generated_runner import _public_type_name
        return None, _public_type_name(e)


def _render_plaintext(pt) -> str:
    """평문을 사람이 읽을 문자열로(찾은 니모닉을 맨 위에). 결과는 비밀이므로 파일·터미널로만 낸다."""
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
    """output.txt → output.<지갑><run_suffix>.txt"""
    safe = re.sub(r"[^0-9A-Za-z._-]+", "_", (wallet or "wallet").strip()) or "wallet"
    root, ext = os.path.splitext(reveal_file)
    return f"{root}.{safe}{run_suffix}{ext}" if ext else f"{reveal_file}.{safe}{run_suffix}"


def _emit_plaintext(wallet: str, pt, reveal_file: str, print_plain: bool, run_suffix: str = "") -> str | None:
    """평문을 파일·터미널로만 내보내고 저장 경로를 돌려준다. print_plain 은 CLI 직접 실행 전용."""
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
        real = sys.__stdout__  # _quiet 의 redirect 를 우회
        real.write(f"\n===== 복호화 평문 — {wallet} (이 PC 사용자 전용) =====\n")
        real.write(text + "\n")
        real.write("=" * 52 + "\n")
        real.flush()
    return revealed_to


def check_installed() -> dict:
    """확장 ID 를 아는 지갑별 이 PC 설치 여부(CLI 용)."""
    avail = set(_wp.available())
    return {"installed": {w: (w in avail) for w in WALLETS},
            "note": _L("설치=해당 확장의 Local Extension Settings/IndexedDB 에서 LevelDB 가 읽힘.",
                       "installed = LevelDB was read from the extension's Local Extension Settings/IndexedDB.")}


def storage_shape(target: str) -> dict:
    """확장(지갑 이름 또는 확장 ID) 저장소의 키와 형식(값 없음)."""
    st, err = _quiet(_wp.storage_record, target)
    return _wp.shape(st) if st is not None else {"error": err}


def _make_attempt(target: str, decryptor_path: str, extractor_path: str = ""):
    """vault 읽기와 복호화기 적재를 한 번만 하고 (attempt(pw), 오류) 를 돌려준다.

    record 는 extractor_path 가 있으면 추출기 출력, 없으면 저장소 전체다.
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
    """같은 실패 보고끼리 묶어 많은 순으로."""
    counts = Counter(json.dumps(f, ensure_ascii=False, sort_keys=True) for f in failures)
    return [{**json.loads(k), "count": n} for k, n in counts.most_common(_MAX_FAILURE_KINDS)]


# 'N. 비밀번호' / 'N) 비밀번호' / 'N: 비밀번호'
_LABEL_RE = re.compile(r"^\s*(\d+)\s*[.)\]:]\s+(.*\S)\s*$")


def _candidates(password, passwords, password_file) -> list:
    """(비밀번호, 라벨) 목록. 중복은 먼저 나온 것만.

    비밀번호 값은 반환하지 않으므로, 사용자는 라벨(번호 양식의 N 또는 줄 번호)로 맞은 줄을 찾는다.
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
    """지원 지갑·설치 여부 확인. 막히면 결과 dict, 통과면 None."""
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
    """(니모닉, 인디렉션, 사용자 확인 필요). 니모닉이 보여야 종결이다.
    아니면 포인터를 따라가고, 가리킬 것도 없으면 사용자에게 묻는다."""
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
    """복호화 성공 시 결과 dict. 평문은 파일·터미널로만 내보낸다."""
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
        # 비밀번호 값 대신 라벨만 돌려준다(LLM 에 새지 않게).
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
    """모든 후보가 실패했을 때. 실패는 종류별로 묶어 보고한다."""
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
    """설치 vault 에 비밀번호 후보를 차례로 시도하고 성공 여부·지문·저장 경로만 반환한다."""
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
    # 인자 없이 실행하면 설치 여부만 본다. --print 는 평문을 화면에 띄우므로 사람이 직접 실행할 때만 쓴다.
    import argparse
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="설치된 지갑 vault 복호화 (평문은 파일/터미널로만 내보냄)")
    ap.add_argument("wallet", nargs="?", help="metamask|rabby|coinbase|phantom|trust")
    ap.add_argument("password", nargs="?", default="", help="단일 비밀번호")
    ap.add_argument("--file", "-f", dest="password_file", default="", help="후보 비밀번호 파일(한 줄당 하나)")
    ap.add_argument("--reveal", dest="reveal_file", default=os.path.join(_ROOT, "secrets", "output.txt"),
                    help="복호화 평문 저장 경로(기본 secrets/output.txt, 지갑별로 output.<지갑>.txt)")
    ap.add_argument("--no-reveal", dest="no_reveal", action="store_true",
                    help="복호화 평문을 파일로 저장하지 않음")
    ap.add_argument("--print", dest="print_plain", action="store_true", help="평문을 이 터미널에 직접 출력")
    ap.add_argument("--decryptor-file", dest="decryptor_file", default="",
                    help="codify 가 등록한 생성 복호화기 .py 경로(codify 의 generated_path). 복호화에 필수")
    ap.add_argument("--extractor-file", dest="extractor_file", default="",
                    help="범용 추출: LLM 이 토대(extractorlib)로 짠 생성 추출기 .py 경로")
    ap.add_argument("--ext-id", dest="ext_id", default="",
                    help="임의 확장 ID(확장 ID 를 아는 5종이 아닐 때). wallet 자리엔 라벨을 준다")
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
