#!/usr/bin/env python3
"""
generated_runner.py — LLM 이 작성한 코드(복호화기·추출기)의 계약·검증·실행 하네스
=====================================================================================
범용화의 공통 뼈대. 해석 레이어(LLM)가 토대 라이브러리만으로 조립해 짠 코드를 받아
① 계약을 지키는지 검증하고 ② out/ 에 등록하고 ③ 축소 네임스페이스에서 실행한다.
한 패턴, 두 쓰임:

  • 복호화기(DECRYPTOR): `def decrypt(record, password)` — 토대 cryptolib 로 조립.
    codify 가 선택된 흐름을 바탕으로 LLM 에게 짜게 한 코드다(스킴 템플릿 없음).
  • 추출기(EXTRACTOR):  `def extract(records, ext_id)` — 토대 extractorlib 로 조립.
    설치 확장의 LevelDB 레코드(범용 리더가 준 (key,value) 목록)에서 '정규화된 vault
    레코드'를 뽑는다. 지갑별 regex 추출을 LLM 이 대신 작성 → 저장소 리더가 범용화된다.

── 계약(contract) ───────────────────────────────────────────────────────────
  decrypt(record, password) -> bytes | str | list       # record: 확장 저장소 전체 {저장 키: 값}
                                                        #   (범용 추출기를 주면 그 출력)
  extract(records, ext_id)  -> dict | bytes | list       # records: [(key_bytes,val_bytes)...]
토대의 심볼은 전역 주입되므로 그대로 호출하면 된다. 명시적 import 는 각 쓰임의
allowlist 모듈만 허용한다(복호화기=cryptolib+데이터 stdlib, 추출기=extractorlib+re+데이터).

── 안전 경계(정직한 한계) ─────────────────────────────────────────────────────
검증기는 AST 로 (a) import 를 allowlist 로 제한하고, (b) os/sys/subprocess/open/eval/
exec/input 등 I/O·동적실행을 금지하고, (c) dunder(`__...__`) 이름/속성 접근을 막는다
(흔한 exec 샌드박스 탈출 차단). 실행은 builtins 를 축소하고 import 를 allowlist 로
제한한 네임스페이스에서 한다. 이는 **심층 방어**지 완전한 샌드박스가 아니다 — 순수
파이썬 exec 는 이론상 탈출 가능. 실질 보호는: 코드를 짜는 주체가 증거에서 조립하는
분석용 LLM 이고, 실행 전 사람이 코드를 보고, 오직 사용자 본인 vault 를 사용자 본인
비밀번호로만 돌린다는 운영 전제다. (논문/README 에 명시.)
"""
from __future__ import annotations

import ast
import sys
import traceback
from pathlib import Path
from typing import Any, Iterable, Optional

_HERE = Path(__file__).resolve().parent          # .../src/decryptors
_BASE = _HERE.parent.parent                       # 레포 루트
_WALLET_ACCESS = _BASE / "src" / "wallet_access"  # extractorlib 위치


# ── 쓰임별 계약 preset ────────────────────────────────────────────────────────
# func: 계약 함수명 / arity: 인자 수 / imports: import 허용 모듈 / inject: 전역 주입 모듈 /
# subdir: 등록 폴더.
DECRYPTOR = {
    "func": "decrypt", "arity": 2,
    "imports": {"cryptolib", "json", "base64", "binascii", "struct", "hashlib"},
    "inject": ["cryptolib"],
    "subdir": "llm_output/decrypt_code",
    "signature": "def decrypt(record, password):",
}
EXTRACTOR = {
    "func": "extract", "arity": 2,
    "imports": {"extractorlib", "re", "json", "base64", "binascii", "struct"},
    "inject": ["extractorlib"],
    "subdir": "llm_output/extract_code",
    "signature": "def extract(records, ext_id):",
}

# 이름·속성으로도 쓰면 안 되는 토큰(동적 실행·I/O·내부 침투).
_FORBIDDEN_NAMES = {
    "eval", "exec", "compile", "open", "__import__", "input", "globals", "locals",
    "vars", "getattr", "setattr", "delattr", "os", "sys", "subprocess", "socket",
    "importlib", "builtins", "breakpoint", "memoryview",
}


class ContractError(ValueError):
    """생성 코드가 계약/안전 검증을 통과하지 못함."""


def _module_search_paths() -> None:
    for p in (str(_HERE), str(_WALLET_ACCESS)):
        if p not in sys.path:
            sys.path.insert(0, p)


def _check_ast(code: str, spec: dict) -> list[str]:
    """AST 정적 검사. 위반 사유 목록(빈 리스트면 통과)."""
    issues: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return [f"구문 오류: {e}"]

    func, arity, allowed = spec["func"], spec["arity"], spec["imports"]
    has_contract = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                if n.name.split(".")[0] not in allowed:
                    issues.append(f"허용되지 않은 import: {n.name}")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] not in allowed:
                issues.append(f"허용되지 않은 from-import: {node.module}")
        elif isinstance(node, ast.Name) and node.id in _FORBIDDEN_NAMES:
            issues.append(f"금지된 이름 사용: {node.id}")
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__") and node.attr.endswith("__"):
            issues.append(f"dunder 속성 접근 금지: .{node.attr}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func:
            a = node.args
            total = len(getattr(a, "posonlyargs", [])) + len(a.args)
            if total != arity:
                issues.append(f"{func}() 는 인자 {arity}개여야 함(현재 {total})")
            else:
                has_contract = True

    if not has_contract and not any(f"{func}()" in m for m in issues):
        issues.append(f"계약 함수 미정의: `{spec['signature']}` 가 필요하다")
    return issues


def _restricted_import(allowed: Iterable[str]):
    """allowlist 모듈만 import 를 허용하는 __import__ 대체(샌드박스용)."""
    allow = set(allowed)
    real = __import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if name.split(".")[0] not in allow:
            raise ImportError(f"import 금지(allowlist 밖): {name}")
        return real(name, globals, locals, fromlist, level)
    return _imp


def _safe_builtins(allowed_imports: Iterable[str]) -> dict[str, Any]:
    """축소 builtins — 데이터 조작 + allowlist 제한 import. I/O·동적실행·반성 없음."""
    names = (
        "len range enumerate zip map filter sorted reversed min max sum abs all any "
        "int float str bytes bytearray list tuple dict set frozenset bool bin hex ord chr "
        "isinstance issubclass print repr format divmod pow round slice type next iter"
    ).split()
    import builtins as _b
    ns = {k: getattr(_b, k) for k in names if hasattr(_b, k)}
    ns["__import__"] = _restricted_import(allowed_imports)
    return ns


def _namespace(spec: dict) -> dict[str, Any]:
    """실행 네임스페이스: 축소 builtins + inject 모듈 심볼 전역 주입 + 제한 import."""
    _module_search_paths()
    ns: dict[str, Any] = {"__builtins__": _safe_builtins(spec["imports"])}
    for modname in spec["inject"]:
        mod = __import__(modname)
        ns[modname] = mod
        for sym in getattr(mod, "__all__", []):
            ns[sym] = getattr(mod, sym)
    return ns


# ── 공개 API(일반) ────────────────────────────────────────────────────────────
def validate(code: str, spec: dict) -> dict[str, Any]:
    issues = _check_ast(code or "", spec)
    return {"ok": not issues, "issues": issues, "signature": spec["signature"],
            "allowed_imports": sorted(spec["imports"]),
            "primitives": f"{spec['inject'][0]} (전역 주입 + import 허용)"}


def registered_path(name: str, spec: dict) -> str:
    """등록 파일 경로 규칙(등록과 조회가 같은 규칙을 쓴다): out/<subdir>/<안전한 이름>.py"""
    safe = "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in (name or spec["func"]))
    return str(_BASE / "out" / spec["subdir"] / f"{safe}.py")


def register(code: str, name: str, spec: dict) -> dict[str, Any]:
    """검증(한 번)을 통과한 코드만 out/<subdir>/<name>.py 로 저장한다.
    반환: validate 결과 + 통과 시 path·name. 통과하지 못하면 저장하지 않고 ok=False 로 돌려준다."""
    v = validate(code, spec)
    if not v["ok"]:
        return v
    path = Path(registered_path(name, spec))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code, encoding="utf-8")
    return {**v, "path": str(path), "name": path.stem}


def load(code: str, spec: dict):
    """검증 → 축소 네임스페이스 exec → 계약 함수를 돌려준다. 한 번 불러 여러 입력(비밀번호
    후보 등)에 거듭 호출한다(입력마다 다시 검증·컴파일하지 않는다)."""
    v = validate(code, spec)
    if not v["ok"]:
        raise ContractError("; ".join(v["issues"]))
    ns = _namespace(spec)
    exec(compile(code, f"<generated_{spec['func']}>", "exec"), ns)  # noqa: S102 (연구 도구, 검증·축소 네임스페이스)
    fn = ns.get(spec["func"])
    if not callable(fn):
        raise ContractError(f"{spec['func']}() 를 찾을 수 없음(검증 통과했는데 비정상).")
    return fn


def load_path(path: str, spec: dict):
    return load(Path(path).read_text(encoding="utf-8"), spec)


def run(code: str, args: tuple, spec: dict) -> Any:
    """한 번 실행(load 후 호출). 결과 반환(평문/레코드는 로그 안 함)."""
    return load(code, spec)(*args)


# ── 정제된 실패 보고 ──────────────────────────────────────────────────────────
# 실패를 LLM 에 돌려줄 때 예외 메시지를 그대로 내지 않는다. 메시지에는 실행 중의 값(비밀번호·
# 평문·vault 값)이 섞일 수 있다(예: int(password) 의 ValueError, 평문 JSON 키의 KeyError).
# 보고에는 실행 전에 정해진 것만 싣는다: 예외 클래스 이름(import 가능한 실제 클래스), 생성 코드의
# 줄 번호와 그 줄의 코드, 그 줄 아래 호출 체인의 함수 이름, 그리고 생성 코드 안의 문자열 상수와
# 정확히 같은 메시지(예: assert False, "미확인: …" / KeyError("vault")). 어느 것도 실행 중 값에서
# 만들어지지 않으므로 평문·비밀번호가 섞일 수 없다(어느 줄에서 실패했는지라는 사실만 드러난다).
_REPORT_CODE_LINE = 200
_REPORT_CHAIN = 3


def _code_strings(code: str) -> set[str]:
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        return set()
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _public_type_name(exc: BaseException) -> str:
    """예외 클래스 이름. 모듈에서 그 이름으로 다시 찾히는 실제 클래스만 쓴다(실행 중 type() 으로
    만든 클래스는 이름에 값을 담을 수 있으므로 건너뛰고 그 기반 클래스 이름을 쓴다)."""
    for cls in type(exc).__mro__:
        mod = sys.modules.get(getattr(cls, "__module__", "") or "")
        if mod is not None and getattr(mod, cls.__name__, None) is cls and cls.__name__.isidentifier():
            return cls.__name__
    return "Exception"


def failure_report(exc: BaseException, code: str, spec: dict) -> dict[str, Any]:
    """생성 코드 실행 실패의 정제된 보고(위 원칙). 값은 담지 않는다."""
    gen = f"<generated_{spec['func']}>"
    frames = traceback.extract_tb(exc.__traceback__)
    idx = max((i for i, f in enumerate(frames) if f.filename == gen), default=None)
    out: dict[str, Any] = {"error_type": _public_type_name(exc), "line": None, "code_line": None,
                           "call_chain": [], "message": None}
    if idx is not None:
        line = frames[idx].lineno
        lines = (code or "").splitlines()
        out["line"] = line
        if line and 0 < line <= len(lines):
            out["code_line"] = lines[line - 1].strip()[:_REPORT_CODE_LINE]
        out["call_chain"] = [f"{Path(f.filename).stem}.{f.name}" for f in frames[idx + 1:]][-_REPORT_CHAIN:]
    consts = _code_strings(code)
    for cand in [str(exc)] + [a for a in getattr(exc, "args", ()) if isinstance(a, str)]:
        if cand and cand in consts:
            out["message"] = cand[:_REPORT_CODE_LINE]
            break
    return out


def failure_summary(f: dict[str, Any]) -> str:
    """정제된 보고 한 줄 요약(보고에 든 것만 쓴다)."""
    if f.get("issues"):
        return f"{f.get('stage', '')} 실패: " + "; ".join(f["issues"])[:_REPORT_CODE_LINE]
    s = f"{f.get('error_type') or '실패'}"
    if f.get("line"):
        s += f" @ {f.get('stage', 'run')} line {f['line']}: {f.get('code_line') or ''}"
    if f.get("call_chain"):
        s += f" → {' → '.join(f['call_chain'])}"
    if f.get("message"):
        s += f" ({f['message']})"
    if f.get("note"):
        s += f" — {f['note']}"
    return s


def run_checked(code: str, args: tuple, spec: dict) -> tuple[Any, Optional[dict[str, Any]]]:
    """load → 호출. (결과, None) 또는 (None, 정제된 실패 보고). 결과(평문)는 보고에 넣지 않는다.
    stage: load(계약·안전 검증 또는 모듈 실행) / run(계약 함수 실행)."""
    try:
        fn = load(code, spec)
    except ContractError:
        return None, {"stage": "load", "error_type": "ContractError", "issues": validate(code, spec)["issues"]}
    except Exception as e:  # noqa: BLE001 — 모듈 최상위 실행 실패
        return None, {"stage": "load", **failure_report(e, code, spec)}
    try:
        res = fn(*args)
    except Exception as e:  # noqa: BLE001
        return None, {"stage": "run", **failure_report(e, code, spec)}
    if res is None:
        return None, {"stage": "run", "error_type": None, "note": f"{spec['func']}() 가 None 을 반환"}
    return res, None


# ── 쓰임별 래퍼 ───────────────────────────────────────────────────────────────
def validate_code(code: str) -> dict[str, Any]:
    return validate(code, DECRYPTOR)


def validate_extractor(code: str) -> dict[str, Any]:
    return validate(code, EXTRACTOR)


def run_generated(code: str, record: Any, password: str) -> Any:
    return run(code, (record, password), DECRYPTOR)


def run_extractor(code: str, records: Any, ext_id: str = "") -> Any:
    return run(code, (records, ext_id), EXTRACTOR)


# ── 자체검증 ──────────────────────────────────────────────────────────────────
def _selftest() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    # (1) 복호화기: 토대만으로 짠 생성본 라운드트립(PBKDF2 → AES-GCM 합성 레코드).
    import base64 as _b64
    import os as _os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
    from cryptolib import pbkdf2 as _pbkdf2  # type: ignore
    secret = b'[{"type":"HD Key Tree","data":{"mnemonic":"zoo zoo wrong"}}]'
    salt, iv = _os.urandom(32), _os.urandom(16)
    ct = AESGCM(_pbkdf2("correct horse battery staple", salt, 1000, 32, "sha256")).encrypt(iv, secret, None)
    vault = {"data": _b64.b64encode(ct).decode(), "iv": _b64.b64encode(iv).decode(),
             "salt": _b64.b64encode(salt).decode(), "keyMetadata": {"params": {"iterations": 1000}}}
    gcm_code = (
        "def decrypt(record, password):\n"
        "    data = from_b64(record['data'])\n"
        "    iv   = from_b64(record['iv'])\n"
        "    salt = from_b64(record['salt'])\n"
        "    iters = int(record['keyMetadata']['params']['iterations'])\n"
        "    return aes_gcm_decrypt(pbkdf2(password, salt, iters, 32, 'sha256'), iv, data)\n"
    )
    assert validate_code(gcm_code)["ok"]
    assert run_generated(gcm_code, vault, "correct horse battery staple") == secret
    try:
        run_generated(gcm_code, vault, "wrong"); raise AssertionError("틀린 비번 통과")
    except AssertionError:
        raise
    except Exception:
        pass
    print("  [ok] decryptor: 생성 복호화기 복호화 일치 + 틀린 비번 거부")

    # (2) 복호화기 import 경로(제한 import 가 실제로 동작하는지): `from cryptolib import ...`, `import json`.
    imp_code = (
        "from cryptolib import from_b64, pbkdf2, aes_gcm_decrypt, find_records\n"
        "def decrypt(record, password):\n"
        "    import json\n"
        "    path, rec = find_records(record, ['data', 'iv', 'salt'])[0]\n"
        "    iters = int(rec['keyMetadata']['params']['iterations'])\n"
        "    pt = aes_gcm_decrypt(pbkdf2(password, from_b64(rec['salt']), iters, 32),"
        " from_b64(rec['iv']), from_b64(rec['data']))\n"
        "    return json.dumps(json.loads(pt), separators=(',', ':')).encode()\n"
    )
    assert validate_code(imp_code)["ok"]
    store = {"meta": {"version": 1}, "state": {"Keyring": {"vault": vault}}}
    assert run_generated(imp_code, store, "correct horse battery staple") == secret
    print("  [ok] decryptor: allowlist import + 저장소 사전에서 find_records 로 레코드를 찾아 복호화")

    # (3) 추출기: 합성 LevelDB 레코드(browser-passworder blob)에서 vault 추출.
    import json as _json
    inner = _json.dumps({"data": "ZGF0YQ==", "iv": "aXZf", "salt": "c2FsdA==",
                         "keyMetadata": {"params": {"iterations": 600000}}},
                        separators=(",", ":"))
    stored = _json.dumps({"vault": inner}, separators=(",", ":"))  # 확장 storage 모양(compact)
    records = [(b"meta", b'{"migrationVersion":1}'),
               (b"data", stored.encode("latin-1"))]
    ext_code = (
        "import re\n"
        "def extract(records, ext_id):\n"
        "    text = records_blob(records)\n"
        "    m = re.search(r'\"vault\":\"(\\{.*?\\})\"', text, re.S)\n"
        "    return unescape_json(m.group(1))\n"
    )
    assert validate_extractor(ext_code)["ok"], validate_extractor(ext_code)["issues"]
    rec = run_extractor(ext_code, records, "demoext")
    assert rec["data"] == "ZGF0YQ==" and rec["keyMetadata"]["params"]["iterations"] == 600000, rec
    print("  [ok] extractor: 합성 레코드에서 vault {data,iv,salt} 추출")

    # (4) 안전: 금지 패턴은 두 쓰임 모두 거부.
    bad = [
        ("decryptor import os", DECRYPTOR, "def decrypt(record, password):\n import os\n return b''\n"),
        ("extractor open", EXTRACTOR, "def extract(records, ext_id):\n return open('x').read()\n"),
        ("dunder", DECRYPTOR, "def decrypt(record, password):\n return ().__class__\n"),
        ("extractor wrong name", EXTRACTOR, "def parse(records):\n return records\n"),
    ]
    for label, spec, code in bad:
        assert not validate(code, spec)["ok"], f"'{label}' 통과돼선 안 됨"
        assert not register(code, "selftest_bad", spec)["ok"], f"'{label}' 등록돼선 안 됨"
        try:
            run(code, ({}, ""), spec); raise AssertionError(f"'{label}' 실행 안 막힘")
        except ContractError:
            pass
    print("  [ok] 안전: import os / open / dunder / 계약명 오류 전부 거부(두 쓰임)")
    print("자체검증 통과: 복호화기+추출기 생성 코드 동작 + 제한 import 동작 + 금지 패턴 차단.")


if __name__ == "__main__":
    _selftest()
