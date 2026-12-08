#!/usr/bin/env python3
"""LLM 이 짠 복호화기(decrypt(record, password))·추출기(extract(records, ext_id))를 검증·등록·실행한다.

AST 검사(import allowlist, I/O·동적 실행·dunder 금지)와 축소 builtins 는 심층 방어일 뿐 샌드박스가
아니다. 순수 파이썬 exec 는 탈출할 수 있으므로, 사용자 본인 vault 를 본인 비밀번호로만 돌린다는
운영 전제에 기댄다.
"""
from __future__ import annotations

import ast
import builtins
import contextlib
import importlib
import sys
import traceback
from pathlib import Path
from typing import Any, Iterable

_BASE = Path(__file__).resolve().parents[2]
# 생성 코드는 계약상 이 이름으로 import 한다. 실제 위치는 src/ 아래 패키지다.
_PROVIDED = {"cryptolib": "decryptors.cryptolib", "extractorlib": "wallet_access.extractorlib"}

# imports: import 를 허용할 모듈, inject: 심볼을 전역으로 넣어 줄 모듈, subdir: out/ 아래 등록 폴더.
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

_FORBIDDEN_NAMES = {
    "eval", "exec", "compile", "open", "__import__", "input", "globals", "locals",
    "vars", "getattr", "setattr", "delattr", "os", "sys", "subprocess", "socket",
    "importlib", "builtins", "breakpoint", "memoryview",
}


class ContractError(ValueError):
    """생성 코드가 계약/안전 검증을 통과하지 못함."""


def _check_ast(code: str, spec: dict) -> list[str]:
    """위반 사유 목록. 비어 있으면 통과."""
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
    allow = set(allowed)
    real = __import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if name.split(".")[0] not in allow:
            raise ImportError(f"import 금지(allowlist 밖): {name}")
        if name in _PROVIDED:
            return importlib.import_module(_PROVIDED[name])
        return real(name, globals, locals, fromlist, level)
    return _imp


def _safe_builtins(allowed_imports: Iterable[str]) -> dict[str, Any]:
    names = (
        "len range enumerate zip map filter sorted reversed min max sum abs all any "
        "int float str bytes bytearray list tuple dict set frozenset bool bin hex ord chr "
        "isinstance issubclass print repr format divmod pow round slice type next iter"
    ).split()
    ns = {k: getattr(builtins, k) for k in names if hasattr(builtins, k)}
    ns["__import__"] = _restricted_import(allowed_imports)
    return ns


def _namespace(spec: dict) -> dict[str, Any]:
    ns: dict[str, Any] = {"__builtins__": _safe_builtins(spec["imports"])}
    for modname in spec["inject"]:
        mod = importlib.import_module(_PROVIDED[modname])
        ns[modname] = mod
        for sym in getattr(mod, "__all__", []):
            ns[sym] = getattr(mod, sym)
    return ns


def validate(code: str, spec: dict) -> dict[str, Any]:
    issues = _check_ast(code or "", spec)
    return {"ok": not issues, "issues": issues, "signature": spec["signature"],
            "allowed_imports": sorted(spec["imports"]),
            "primitives": f"{spec['inject'][0]} (전역 주입 + import 허용)"}


def registered_path(name: str, spec: dict) -> str:
    """out/<subdir>/<안전한 이름>.py. 등록과 조회가 같이 쓴다."""
    safe = "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in (name or spec["func"]))
    return str(_BASE / "out" / spec["subdir"] / f"{safe}.py")


def register(code: str, name: str, spec: dict) -> dict[str, Any]:
    """검증을 통과한 코드만 저장한다. 반환은 validate 결과(통과하면 path·name 추가)."""
    v = validate(code, spec)
    if not v["ok"]:
        return v
    path = Path(registered_path(name, spec))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code, encoding="utf-8")
    return {**v, "path": str(path), "name": path.stem}


def load(code: str, spec: dict):
    """검증 후 축소 네임스페이스에서 실행해 계약 함수를 돌려준다. 비밀번호 후보마다 재사용한다."""
    v = validate(code, spec)
    if not v["ok"]:
        raise ContractError("; ".join(v["issues"]))
    ns = _namespace(spec)
    exec(compile(code, f"<generated_{spec['func']}>", "exec"), ns)  # 검증을 통과한 코드만, 축소 네임스페이스에서
    fn = ns.get(spec["func"])
    if not callable(fn):
        raise ContractError(f"{spec['func']}() 를 찾을 수 없음(검증 통과했는데 비정상).")
    return fn


def load_path(path: str, spec: dict):
    return load(Path(path).read_text(encoding="utf-8"), spec)


def run(code: str, args: tuple, spec: dict) -> Any:
    return load(code, spec)(*args)


# 실패 보고에 예외 메시지를 그대로 싣지 않는다. int(password) 의 ValueError 처럼 비밀번호·평문이
# 섞일 수 있기 때문이다. 실행 전에 정해진 것만 싣는다: 실제 예외 클래스 이름, 생성 코드의 줄 번호와
# 그 줄, 아래 호출 체인의 함수 이름, 그리고 생성 코드의 문자열 상수와 정확히 같은 메시지.
_REPORT_CODE_LINE = 200
_REPORT_CHAIN = 3


def _code_strings(code: str) -> set[str]:
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        return set()
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _public_type_name(exc: BaseException) -> str:
    """모듈에서 그 이름으로 다시 찾히는 클래스 이름. 실행 중 type() 으로 만든 클래스는 이름에 값을
    담을 수 있어 건너뛰고 기반 클래스로 올라간다."""
    for cls in type(exc).__mro__:
        mod = sys.modules.get(getattr(cls, "__module__", "") or "")
        if mod is not None and getattr(mod, cls.__name__, None) is cls and cls.__name__.isidentifier():
            return cls.__name__
    return "Exception"


def failure_report(exc: BaseException, code: str, spec: dict) -> dict[str, Any]:
    """생성 코드 실행 실패의 정제된 보고. 실행 중 값은 담지 않는다."""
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


def validate_code(code: str) -> dict[str, Any]:
    return validate(code, DECRYPTOR)


def validate_extractor(code: str) -> dict[str, Any]:
    return validate(code, EXTRACTOR)


def run_generated(code: str, record: Any, password: str) -> Any:
    return run(code, (record, password), DECRYPTOR)


def run_extractor(code: str, records: Any, ext_id: str = "") -> Any:
    return run(code, (records, ext_id), EXTRACTOR)


def _selftest() -> None:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")

    # PBKDF2 → AES-GCM 합성 레코드 라운드트립
    import base64 as _b64
    import os as _os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
    from .cryptolib import pbkdf2 as _pbkdf2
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
        run_generated(gcm_code, vault, "wrong")
    except Exception:
        pass
    else:
        raise AssertionError("틀린 비번 통과")
    print("  [ok] decryptor: 생성 복호화기 복호화 일치 + 틀린 비번 거부")

    # 제한 import 가 실제로 동작하는지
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

    import json as _json
    inner = _json.dumps({"data": "ZGF0YQ==", "iv": "aXZf", "salt": "c2FsdA==",
                         "keyMetadata": {"params": {"iterations": 600000}}},
                        separators=(",", ":"))
    stored = _json.dumps({"vault": inner}, separators=(",", ":"))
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
            run(code, ({}, ""), spec)
        except ContractError:
            pass
        else:
            raise AssertionError(f"'{label}' 실행 안 막힘")
    print("  [ok] 안전: import os / open / dunder / 계약명 오류 전부 거부(두 쓰임)")
    print("자체검증 통과: 복호화기+추출기 생성 코드 동작 + 제한 import 동작 + 금지 패턴 차단.")


if __name__ == "__main__":
    _selftest()
