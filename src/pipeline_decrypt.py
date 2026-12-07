#!/usr/bin/env python3
"""
pipeline_decrypt.py — 코드화된 파이프라인 복호화기를 "실제 설치 vault"로 실행
=============================================================================
MCP 플로우의 마지막(선택) 단계. codify 가 선택된 흐름으로 짠 생성 복호화기를 등록한
뒤, 사용자가 "실제로 돌려볼래?" 에 동의하면 이 모듈이:

  1) 지갑이 실제로 설치돼 있는지 확인(check_installed)   ← 비밀번호 불필요
  2) 설치돼 있고 비밀번호를 받으면, 확장 저장소를 읽어 그 생성 복호화기로 복호화
     (run) 하고 성공 여부만 반환                           ← 평문은 반환/출력하지 않음

안전 원칙:
  - 평문(시드·니모닉·프라이빗키)은 절대 반환/로그에 담지 않는다. 성공 증거는 평문의
    SHA-256 앞 12자리 해시로만 보고한다(교차검증 스크립트와 동일 규약).
  - 비밀번호는 인자로만 받고 어디에도 저장/로그하지 않는다.
  - 복호화기들의 stdout(print) 은 전부 삼킨다.

설치 vault 리더(wallet_parser/leveldb_reader)는 도구에 포함된 src/ 에서 import 한다
(도구 자립 — 연구용 정답지 폴더에 의존하지 않는다).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))   # .../src (이 모듈이 있는 폴더)
_ROOT = os.path.dirname(_HERE)                        # 레포 루트


def _find(*candidates: str) -> str:
    for c in candidates:
        if c and os.path.exists(c):
            return os.path.abspath(c)
    return os.path.abspath(candidates[-1])


# 생성 복호화기 하네스·vault 리더·codify 는 이 모듈과 같은 src/ 아래에 있다.
for _p in (_HERE, os.path.join(_HERE, "decryptors"), os.path.join(_HERE, "wallet_access")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# run_decrypt 가 받는 지갑 = 설치 vault 리더가 아는 확장(src/wallet_parser). 연구용 예시
# 레지스트리(research/wallets.py)가 아니라 도구 자신의 리더 능력으로 정한다(도구 자립).
import wallet_parser as _wp  # src/ 의 vault 리더
WALLETS = tuple(_wp.EXT_IDS)

from selection_protocol import EN  # (src) 언어 스위치: DV_LANG=en 이면 LLM·사용자 대상 문구를 영어로


def _L(ko: str, en: str) -> str:
    """DV_LANG 에 따라 한/영 문구를 고른다(LLM·사용자에게 보이는 note·reason·질문 전용)."""
    return en if EN else ko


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
        from generated_runner import _public_type_name  # type: ignore
        return None, _public_type_name(e)


def _render_plaintext(pt) -> str:
    """복호화된 평문(니모닉/키링)을 사람이 읽을 문자열로 렌더한다.

    주의: 반환 문자열은 '비밀 그 자체'다. 절대 run()의 반환 dict(=MCP 채널)나
    로그/원장에 담지 않는다. 오직 사용자 지정 로컬 파일 또는 사용자가 직접 실행한
    터미널 출력으로만 내보낸다.
    """
    # 복호화기 반환형(bytes·JSON 문자열·dict·list)을 하나의 구조로 맞춘 뒤(판정과 같은 정규화),
    # 구조면 JSON 으로 쓴다(Python repr 로 쓰지 않는다). 니모닉은 형태(낱말·UTF-8 바이트·엔트로피·
    # 워드 인덱스)와 무관하게 워드리스트로 대조해 낱말로 풀어 맨 위에 넣고, 원본은 아래에 둔다.
    # 지갑·필드 이름에 의존하지 않는다.
    try:
        import vault_indirection as _vi  # type: ignore  # (src)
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
    """reveal 경로에 지갑 이름을 끼워 지갑별 파일로 분리한다(여러 지갑을 같은 경로로 내보내도
    서로 덮어쓰지 않게). 예: output.txt + metamask → output.metamask.txt, 확장자 없으면
    output + metamask → output.metamask. 같은 지갑을 다시 돌리면 그 지갑 파일만 갱신된다.
    run_suffix(예: "_2")가 있으면 지갑 이름 뒤에 붙여 n 차 실행 평문을 분리한다
    (output.metamask_2.txt) — (n-1)차 평문을 덮어쓰지 않는다."""
    safe = re.sub(r"[^0-9A-Za-z._-]+", "_", (wallet or "wallet").strip()) or "wallet"
    root, ext = os.path.splitext(reveal_file)
    return f"{root}.{safe}{run_suffix}{ext}" if ext else f"{reveal_file}.{safe}{run_suffix}"


def _emit_plaintext(wallet: str, pt, reveal_file: str, print_plain: bool, run_suffix: str = "") -> str | None:
    """평문을 파일(기본)·터미널(--print)로만 내보내고, 저장 경로만 돌려준다.

    - reveal_file: 평문을 이 로컬 파일에 UTF-8로 쓴다(디렉터리 자동 생성). 실제 저장 경로는
      지갑 이름이 끼워진 '지갑별' 파일이고(output.txt → output.<지갑>.txt), 그 실제 경로만
      반환한다 — 여러 지갑을 같은 reveal 경로로 내보내도 서로 덮어쓰지 않는다.
    - print_plain: 억제된 stdout이 아니라 '진짜' 터미널로 평문을 출력한다. 사용자가
      직접 CLI를 실행했을 때만 쓰며, MCP 경유 호출에서는 호출측이 절대 켜지 않는다.
    평문은 이 함수 밖으로(반환값·로그) 새어 나가지 않는다.
    """
    text = _render_plaintext(pt)
    revealed_to = None
    if reveal_file:
        rp = os.path.abspath(_per_wallet_path(reveal_file, wallet, run_suffix))
        d = os.path.dirname(rp)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(rp, "w", encoding="utf-8") as fh:
            fh.write(text + ("\n" if not text.endswith("\n") else ""))
        revealed_to = rp
    if print_plain:
        real = sys.__stdout__  # _quiet의 redirect를 우회한 실제 터미널
        real.write(f"\n===== 복호화 평문 — {wallet} (이 PC 사용자 전용) =====\n")
        real.write(text + "\n")
        real.write("=" * 52 + "\n")
        real.flush()
    return revealed_to


def check_installed() -> dict:
    """비밀번호 없이, 확장 ID 를 아는 지갑 가운데 이 PC(Chrome 프로필)에 설치된 것(CLI 용).
    MCP 에서는 run_decrypt 를 비밀번호 없이 부르면 그 지갑의 설치 여부를 돌려준다."""
    avail = set(_wp.available())
    return {"installed": {w: (w in avail) for w in WALLETS},
            "note": _L("설치=해당 확장의 Local Extension Settings/IndexedDB 에서 LevelDB 가 읽힘.",
                       "installed = LevelDB was read from the extension's Local Extension Settings/IndexedDB.")}


def storage_shape(target: str) -> dict:
    """확장 하나(지갑 이름 또는 확장 ID)의 저장소 구조(키와 형식, 값 없음) — 복호화기 record 의 모양."""
    st, err = _quiet(_wp.storage_record, target)
    return _wp.shape(st) if st is not None else {"error": err}


def _make_attempt(target: str, decryptor_path: str, extractor_path: str = ""):
    """
    설치 vault 를 '한 번만' 읽고 생성 복호화기를 '한 번만' 검증·적재해, 비밀번호 후보 하나로
    복호화하는 함수를 돌려준다 → (attempt(pw) -> (평문_or_None, note), 오류).

    읽기: extractor_path 가 있으면 LLM 이 토대(extractorlib)로 짠 등록 추출기의 출력, 없으면 확장
          저장소 전체 {저장 키: 값}(wallet_parser.storage_record). 지갑별 추출 규칙은 없다.
    복호화: codify 가 등록한 생성 복호화기(선택된 흐름에서 LLM 이 짠 코드)만 쓴다. 내장 스킴
          복호화기는 없다. 그래서 선택·코드 어느 하나가 틀리면 복호화가 실패해 드러난다.
    """
    if not decryptor_path:
        return None, {"stage": "load", "error_type": None,
                      "note": _L("복호화기가 없다. codify 로 선택된 흐름의 복호화기(decryptor_code)를 먼저 등록하라.",
                                 "No decryptor. Register the selected flow's decryptor (decryptor_code) via codify first.")}
    from generated_runner import DECRYPTOR, ContractError, failure_report, load, validate  # type: ignore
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
        """(평문, None) 또는 (None, 정제된 실패 보고). 보고는 값을 담지 않는다(generated_runner 참고)."""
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
    """후보별 실패 보고를 같은 것끼리 묶어 횟수와 함께(많은 순). 보고에 값이 없으므로 묶음도 같다."""
    counts: dict[str, int] = {}
    for f in failures:
        k = json.dumps(f, ensure_ascii=False, sort_keys=True)
        counts[k] = counts.get(k, 0) + 1
    return [{**json.loads(k), "count": n}
            for k, n in sorted(counts.items(), key=lambda kv: -kv[1])[:_MAX_FAILURE_KINDS]]


# 'N. 비밀번호' / 'N) 비밀번호' / 'N: 비밀번호' 번호 양식의 앞머리 라벨.
_LABEL_RE = re.compile(r"^\s*(\d+)\s*[.)\]:]\s+(.*\S)\s*$")


def _candidates(password, passwords, password_file) -> list:
    """단일 비번 / 리스트 / 파일을 (비밀번호, 라벨) 쌍 리스트로.

    라벨은 사용자에게 '몇 번 후보가 맞았는지'만 돌려주기 위한 식별자다. 평문 비밀번호는
    반환 dict 에 싣지 않으므로(LLM 유출 방지), 사용자는 이 라벨로 자기 파일에서 맞은 줄을
    찾는다. 파일은 'N. 비밀번호' 번호 양식을 쓰면 그 N 을, 아니면 물리 줄 번호(빈 줄·#
    주석 포함)를 라벨로 준다. 중복 비밀번호는 먼저 나온 라벨만 남긴다.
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


def run(wallet: str, password: str = "", passwords=None, password_file: str = "",
        reveal_file: str = "", print_plain: bool = False, decryptor_path: str = "",
        extractor_path: str = "", ext_id: str = "", reveal_suffix: str = "") -> dict:
    """
    실제 설치 vault 로 파이프라인 복호화기를 실행하고 성공 여부만 반환.
    비밀번호는 단일 값(password), 리스트(passwords), 또는 파일(password_file,
    한 줄당 하나)로 줄 수 있다 → 레인보우테이블/워드리스트를 순차 시도.

    주의: 지갑 vault 는 salted KDF(PBKDF2/scrypt)라 사전 계산 해시 테이블(진짜 레인보우
    테이블)은 통하지 않는다. 여기서는 '후보 비밀번호 목록을 하나씩 KDF→복호화로 검증'하는
    사전식(dictionary) 시도로 동작한다.

    평문 전달(선택): reveal_file 을 주면 복호화 평문(니모닉/키링)을 지갑별 파일로 쓰고
    (output.txt → output.<지갑>.txt, 여러 지갑 안 겹침) 반환 dict 에는 저장된 실제 '경로'만
    (revealed_to) 싣는다. print_plain=True 면 실제 터미널로
    평문을 출력한다(사용자가 CLI 를 직접 실행한 경우 전용). 어느 경우에도 평문 자체는
    반환 dict·로그·원장에 담기지 않는다.
    """
    wallet = (wallet or "").strip().lower()
    # 확장 ID 를 아는 지갑은 이름으로, 임의 확장은 ext_id 로 읽는다(저장소 전체 record 는 범용).
    if not ext_id and wallet not in WALLETS:
        return {"wallet": wallet, "error": _L(
            f"지원 지갑 아님. {list(WALLETS)} 중 하나. (임의 확장은 ext_id 로 준다)",
            f"Unsupported wallet. One of {list(WALLETS)}. (For an arbitrary extension, pass ext_id.)")}
    target = ext_id or wallet
    if not _wp.storage_dirs(target):
        return {
            "wallet": wallet,
            "installed": False,
            "success": False,
            "note": _L("이 PC 의 Chrome 프로필에서 해당 확장 vault 를 찾지 못함 (미설치이거나 다른 프로필/브라우저).",
                       "The extension's vault was not found in this PC's Chrome profile "
                       "(not installed, or a different profile/browser)."),
        }

    cands = _candidates(password, passwords, password_file)
    if not cands:
        return {
            "wallet": wallet,
            "installed": True,
            "success": False,
            "note": _L("설치는 확인됨. 복호화를 실행하려면 비밀번호(또는 비밀번호 리스트)가 필요함.",
                       "Installation confirmed. A password (or password list) is required to run decryption."),
        }

    from generated_runner import failure_summary  # type: ignore
    attempt, extract_err = _make_attempt(target, decryptor_path, extractor_path)
    if attempt is None:
        return {"wallet": wallet, "installed": True, "success": False, "candidates_total": len(cands),
                "tried": 0, "failure": extract_err,
                "note": _L(f"vault 읽기/복호화기 적용 실패: {failure_summary(extract_err)}",
                           f"vault read / decryptor application failed: {failure_summary(extract_err)}")}

    tried = 0
    failures = []
    for pw, label in cands:
        tried += 1
        pt, failure = attempt(pw)
        note = _SUCCESS_NOTE
        if failure is not None:
            failures.append(failure)
        if pt is not None:
            # [VERIFY PATCH] 종결 판정은 BIP39 니모닉을 실제로 찾았는지로 한다(낱말/UTF-8 바이트/
            # 엔트로피/인덱스 형태 모두 워드리스트로 대조). 못 찾으면 → 포인터 추적(인덱스면 가리킨
            # 레코드를 다음 단계로) 또는, 가리킬 것도 없으면 사용자에게 값 확인을 묻는다. 값 비노출.
            mnem = indirection = None
            need_review = False
            try:
                import vault_indirection as _vi  # type: ignore  # (src)
                mnem = _vi.has_mnemonic(pt)                 # {how, words} 또는 None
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
            # 평문은 파일로만 내보내고(반환엔 경로만), 사용자 확인용으로 저장해 둔다.
            revealed_to = _emit_plaintext(wallet, pt, reveal_file, print_plain, reveal_suffix)
            if mnem is not None:
                n = _L(f"BIP39 니모닉 {mnem['words']}단어 확인({mnem['how']}).",
                       f"BIP39 mnemonic confirmed: {mnem['words']} words ({mnem['how']}).")
                note = f"{_SUCCESS_NOTE} — {n}"
            elif indirection is not None:
                note = _L("인덱스/포인터가 복호화됨(니모닉 아님) — 가리키는 레코드를 한 단계 더 복호화해야 한다.",
                          "An index/pointer was decrypted (not a mnemonic) — the referenced record must be "
                          "decrypted one more step.")
            else:
                note = _L("복호화는 됐으나 BIP39 니모닉을 찾지 못함 — 이 값을 열어 확인해도 될지 사용자에게 물어야 한다.",
                          "Decryption succeeded but no BIP39 mnemonic was found — ask the user whether this value "
                          "may be opened and checked.")
            out = {
                "wallet": wallet,
                "installed": True,
                "success": True,
                # 종결(= 니모닉까지 복원)인지. 인덱스거나 니모닉 미탐이면 아직 아니다.
                "terminal": mnem is not None,
                "mnemonic_found": mnem is not None,
                "plaintext_sha256_12": _h(pt),
                "candidates_total": len(cands),
                "tried": tried,
                # 맞은 후보의 '라벨'만 돌려준다(평문 비밀번호는 반환하지 않음 — LLM 유출 방지).
                # 사용자는 이 번호로 자기 비밀번호 파일에서 맞은 줄을 직접 확인한다.
                "matched_label": label,
                "note": note,
            }
            if mnem is not None:
                out["mnemonic"] = {"how": mnem["how"], "words": mnem["words"]}   # 값 아님(형태·낱말 수만)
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
                out["revealed_to"] = revealed_to   # 평문이 아니라 '저장 경로'만
            return out  # 평문은 의도적으로 제외

    groups = _failure_groups(failures)
    return {
        "wallet": wallet,
        "installed": True,
        "success": False,
        "candidates_total": len(cands),
        "tried": tried,
        # 정제된 실패 보고(예외 종류·생성 코드 줄·호출 체인·코드 상수 메시지). 값은 담지 않는다.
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


if __name__ == "__main__":
    # 기본: 설치 확인만(비밀번호 불필요).
    #   python pipeline_decrypt.py                      → 설치된 지갑 목록
    #   python pipeline_decrypt.py <wallet> <pw>        → 실제 복호화(성공여부/지문만)
    #   python pipeline_decrypt.py <wallet> --file wl.txt
    #
    # 평문 전달:
    #   (기본)           복호화 평문을 레포의 secrets/output.<지갑>.txt 에 저장(반환엔 경로만)
    #   --reveal <파일>  저장 경로 변경 / --no-reveal  저장하지 않음
    #   --print          평문을 이 터미널에 직접 출력 (사용자가 직접 실행할 때만!)
    #   예) python pipeline_decrypt.py coinbase --file secrets/pw.txt --print
    #
    # 경고: --print 는 평문(니모닉·키)을 화면에 띄운다. 자동화 도구(MCP)가 아니라
    #       사람이 직접, 신뢰된 PC 에서만 사용할 것. 저장 파일도 사용 후 삭제 권장.
    import argparse
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="설치된 지갑 vault 복호화 (평문은 파일/터미널로만 내보냄)")
    ap.add_argument("wallet", nargs="?", help="metamask|rabby|coinbase|phantom|trust")
    ap.add_argument("password", nargs="?", default="", help="단일 비밀번호")
    ap.add_argument("--file", "-f", dest="password_file", default="", help="후보 비밀번호 파일(한 줄당 하나)")
    _default_reveal = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   "secrets", "output.txt")
    ap.add_argument("--reveal", dest="reveal_file", default=_default_reveal,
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
        # 반환 dict 에는 평문이 없다(지문·경로만). 안전하게 그대로 출력.
        print(json.dumps(res, ensure_ascii=False, indent=2))
