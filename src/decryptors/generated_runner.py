#!/usr/bin/env python3
from __future__ import annotations

import ast
import builtins
import contextlib
import importlib
import sys
import traceback
from pathlib import Path
from typing import Any, Iterable

from selection_protocol import L as _L

_BASE = Path(__file__).resolve().parents[2]
_PROVIDED = {"cryptolib": "decryptors.cryptolib", "extractorlib": "wallet_access.extractorlib"}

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
    pass


_SAFE_BUILTINS = (
    "len range enumerate zip map filter sorted reversed min max sum abs all any "
    "int float str bytes bytearray list tuple dict set frozenset bool bin hex ord chr "
    "isinstance issubclass print repr format divmod pow round slice type next iter"
).split()


def _bound_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            names.add(node.id)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
    return names


def _available(spec: dict) -> set[str]:
    names = set(_SAFE_BUILTINS) | set(spec["inject"])
    for modname in spec["inject"]:
        names.update(getattr(importlib.import_module(_PROVIDED[modname]), "__all__", []))
    return names


def _check_ast(code: str, spec: dict) -> list[str]:
    issues: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return [_L(f"구문 오류: {e}", f"syntax error: {e}")]

    func, arity, allowed = spec["func"], spec["arity"], spec["imports"]
    has_contract = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                if n.name.split(".")[0] not in allowed:
                    issues.append(_L(f"허용되지 않은 import: {n.name}", f"import not allowed: {n.name}"))
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] not in allowed:
                issues.append(_L(f"허용되지 않은 from-import: {node.module}", f"from-import not allowed: {node.module}"))
        elif isinstance(node, ast.Name) and node.id in _FORBIDDEN_NAMES:
            issues.append(_L(f"금지된 이름 사용: {node.id}", f"forbidden name: {node.id}"))
        elif isinstance(node, ast.ExceptHandler) and node.type is not None:
            issues.append(_L("예외 클래스 이름 사용 불가: `except:` 만 쓴다",
                             "exception class names are not available: use a bare `except:`"))
        elif isinstance(node, ast.Raise) and node.exc is not None:
            issues.append(_L("raise 대신 assert 를 쓴다", "use assert instead of raise"))
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__") and node.attr.endswith("__"):
            issues.append(_L(f"dunder 속성 접근 금지: .{node.attr}", f"dunder attribute not allowed: .{node.attr}"))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func:
            a = node.args
            total = len(getattr(a, "posonlyargs", [])) + len(a.args)
            if total != arity:
                issues.append(_L(f"{func}() 는 인자 {arity}개여야 함(현재 {total})",
                                 f"{func}() must take {arity} arguments, not {total}"))
            else:
                has_contract = True

    known = _bound_names(tree) | _available(spec)
    for name in sorted({n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
                       - known - _FORBIDDEN_NAMES):
        issues.append(_L(f"실행 환경에 없는 이름: {name}", f"name not available at run time: {name}"))

    if not has_contract and not any(f"{func}()" in m for m in issues):
        issues.append(_L(f"계약 함수 미정의: `{spec['signature']}` 가 필요하다",
                         f"missing `{spec['signature']}`"))
    return issues


def _restricted_import(allowed: Iterable[str]):
    allow = set(allowed)
    real = __import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if name.split(".")[0] not in allow:
            raise ImportError(_L(f"import 금지(allowlist 밖): {name}", f"import not allowed: {name}"))
        if name in _PROVIDED:
            return importlib.import_module(_PROVIDED[name])
        return real(name, globals, locals, fromlist, level)
    return _imp


def _safe_builtins(allowed_imports: Iterable[str]) -> dict[str, Any]:
    ns = {k: getattr(builtins, k) for k in _SAFE_BUILTINS if hasattr(builtins, k)}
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
            "primitives": _L(f"{spec['inject'][0]} (전역 주입 + import 허용)",
                             f"{spec['inject'][0]}, injected as globals and importable")}


def registered_path(name: str, spec: dict) -> str:
    safe = "".join(ch if (ch.isalnum() or ch in "-_.") else "_" for ch in (name or spec["func"]))
    return str(_BASE / "out" / spec["subdir"] / f"{safe}.py")


def register(code: str, name: str, spec: dict) -> dict[str, Any]:
    v = validate(code, spec)
    if not v["ok"]:
        return v
    path = Path(registered_path(name, spec))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code, encoding="utf-8")
    return {**v, "path": str(path), "name": path.stem}


def load(code: str, spec: dict):
    v = validate(code, spec)
    if not v["ok"]:
        raise ContractError("; ".join(v["issues"]))
    ns = _namespace(spec)
    exec(compile(code, f"<generated_{spec['func']}>", "exec"), ns)
    fn = ns.get(spec["func"])
    if not callable(fn):
        raise ContractError(_L(f"{spec['func']}() 를 찾을 수 없음(검증 통과했는데 비정상).",
                               f"{spec['func']}() not found after validation"))
    return fn


def load_path(path: str, spec: dict):
    return load(Path(path).read_text(encoding="utf-8"), spec)


def run(code: str, args: tuple, spec: dict) -> Any:
    return load(code, spec)(*args)


# Exception messages can hold the password or plaintext, so reports carry only the class name and code positions.
_REPORT_CODE_LINE = 200
_REPORT_CHAIN = 3


def _code_strings(code: str) -> set[str]:
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        return set()
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _public_type_name(exc: BaseException) -> str:
    for cls in type(exc).__mro__:
        mod = sys.modules.get(getattr(cls, "__module__", "") or "")
        if mod is not None and getattr(mod, cls.__name__, None) is cls and cls.__name__.isidentifier():
            return cls.__name__
    return "Exception"


def failure_report(exc: BaseException, code: str, spec: dict) -> dict[str, Any]:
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
        return f"{f.get('stage', '')} failed: " + "; ".join(f["issues"])[:_REPORT_CODE_LINE]
    s = f"{f.get('error_type') or 'failed'}"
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
        raise AssertionError("wrong password accepted")
    print("  [ok] decryptor: decrypts, rejects a wrong password")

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
    print("  [ok] decryptor: allowlisted import, find_records over the storage dict")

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
    print("  [ok] extractor: pulls vault {data,iv,salt} from synthetic records")

    bad = [
        ("decryptor import os", DECRYPTOR, "def decrypt(record, password):\n import os\n return b''\n"),
        ("extractor open", EXTRACTOR, "def extract(records, ext_id):\n return open('x').read()\n"),
        ("dunder", DECRYPTOR, "def decrypt(record, password):\n return ().__class__\n"),
        ("extractor wrong name", EXTRACTOR, "def parse(records):\n return records\n"),
    ]
    for label, spec, code in bad:
        assert not validate(code, spec)["ok"], f"'{label}' should not validate"
        assert not register(code, "selftest_bad", spec)["ok"], f"'{label}' should not register"
        try:
            run(code, ({}, ""), spec)
        except ContractError:
            pass
        else:
            raise AssertionError(f"'{label}' was not blocked")
    print("  [ok] safety: import os, open, dunder and wrong entry name all rejected")
    print("self-test passed")


if __name__ == "__main__":
    _selftest()
