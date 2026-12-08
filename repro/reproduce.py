#!/usr/bin/env python3
"""Check that this checkout reproduces the paper's final run.

    python repro/reproduce.py                 # prompts and candidates; needs jelly/
    python repro/reproduce.py --decrypt       # also decrypt; needs the vault and secrets/pw.txt
    python repro/reproduce.py trust rabby     # selected wallets only

For each wallet the evidence package and selection prompt are rebuilt and compared with
expected.json: prompt SHA-256, decryption candidates and main nodes. With --decrypt the
final-run decryptors in decryptors/ run on the installed vault and the plaintext
fingerprint is compared. Plaintext is never written.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

os.environ["DV_LANG"] = "en"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import jelly_mcp as J  # noqa: E402
import pipeline_decrypt as PD  # noqa: E402
import selection_protocol as SP  # noqa: E402

EXPECTED = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))["wallets"]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_prompt(wallet: str, exp: dict, work: Path) -> list[str]:
    cg, src = ROOT / exp["callgraph"], ROOT / exp["src"]
    if not cg.is_file():
        return [f"missing {exp['callgraph']}"]
    prefix = work / wallet
    J.build_package(str(cg), str(src), f"{prefix}_llm.json", f"{prefix}.json", f"{prefix}.html", no_html=True)
    pkg = json.loads(Path(f"{prefix}_llm.json").read_text(encoding="utf-8"))
    cands = sorted((str(c["decrypt_function_id"]) for c in pkg["decrypt_candidates"]), key=int)
    nodes = ",".join(sorted((str(n["id"]) for n in pkg["main_nodes"]), key=int))
    errors = []
    if cands != exp["candidates"]:
        errors.append(f"candidates {cands} != {exp['candidates']}")
    if _sha(nodes) != exp["main_nodes_sha256"]:
        errors.append("main nodes differ")
    if _sha(SP.build_prompt_for(pkg)) != exp["prompt_sha256"]:
        errors.append("selection prompt differs")
    return errors


def check_decrypt(wallet: str, exp: dict, password_file: str) -> list[str]:
    res = PD.run(wallet, password_file=password_file, reveal_file="",
                 decryptor_path=str(HERE / "decryptors" / exp["decryptor"]))
    if not res.get("installed"):
        return ["vault not found"]
    if not res.get("success"):
        return ["decryption failed"]
    got = res.get("plaintext_sha256_12")
    return [] if got == exp["fingerprint"] else [f"fingerprint {got} != {exp['fingerprint']}"]


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce the final run")
    ap.add_argument("wallets", nargs="*", help=", ".join(EXPECTED))
    ap.add_argument("--decrypt", action="store_true", help="also decrypt the installed vaults")
    ap.add_argument("--password-file", default=str(ROOT / "secrets" / "pw.txt"))
    args = ap.parse_args()
    unknown = set(args.wallets) - set(EXPECTED)
    if unknown:
        ap.error(f"unknown wallet: {', '.join(sorted(unknown))}")

    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for wallet in args.wallets or EXPECTED:
            exp = EXPECTED[wallet]
            errors = check_prompt(wallet, exp, Path(tmp))
            if args.decrypt:
                errors += check_decrypt(wallet, exp, args.password_file)
            failed += bool(errors)
            print(f"{'FAIL' if errors else 'ok'}  {wallet}  {'; '.join(errors)}".rstrip(), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
