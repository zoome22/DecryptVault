#!/usr/bin/env python3
"""Rebuild each wallet's evidence package and selection prompt from the Jelly inputs and compare
them with the 2026-12-07 final run.

    python repro/reproduce.py                            # inputs in jelly/
    python repro/reproduce.py --jelly jelly_inputs.tar.xz
    python repro/reproduce.py trust rabby

Packages and prompts are written to out/repro/<wallet>/, where the MCP tools or run_pipeline.py
can pick them up for the LLM steps.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tarfile
import tempfile
from pathlib import Path

os.environ["DV_LANG"] = "en"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import jelly_mcp as J  # noqa: E402
import selection_protocol as SP  # noqa: E402

EXPECTED = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))["wallets"]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check(wallet: str, jelly: Path, out: Path) -> list[str]:
    exp = EXPECTED[wallet]
    cg = jelly / exp["callgraph"]
    if not cg.is_file():
        return [f"missing {cg}"]
    out.mkdir(parents=True, exist_ok=True)
    prefix = out / wallet
    J.build_package(str(cg), str(jelly / exp["src"]), f"{prefix}_llm.json", f"{prefix}.json",
                    f"{prefix}.html", no_html=True)
    pkg = json.loads(Path(f"{prefix}_llm.json").read_text(encoding="utf-8"))
    prompt = SP.build_prompt_for(pkg)
    (out / "selection_prompt.txt").write_text(prompt, encoding="utf-8")

    cands = sorted((str(c["decrypt_function_id"]) for c in pkg["decrypt_candidates"]), key=int)
    nodes = ",".join(sorted((str(n["id"]) for n in pkg["main_nodes"]), key=int))
    errors = []
    if cands != exp["candidates"]:
        errors.append(f"candidates {cands} != {exp['candidates']}")
    if _sha(nodes) != exp["main_nodes_sha256"]:
        errors.append("main nodes differ")
    if _sha(prompt) != exp["prompt_sha256"]:
        errors.append("selection prompt differs")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Reproduce the final run from the Jelly inputs")
    ap.add_argument("wallets", nargs="*", help=", ".join(EXPECTED))
    ap.add_argument("--jelly", default=str(ROOT / "jelly"), help="jelly/ directory or jelly_inputs.tar.xz")
    ap.add_argument("--out", default=str(ROOT / "out" / "repro"))
    args = ap.parse_args()
    unknown = set(args.wallets) - set(EXPECTED)
    if unknown:
        ap.error(f"unknown wallet: {', '.join(sorted(unknown))}")

    with tempfile.TemporaryDirectory() as tmp:
        jelly = Path(args.jelly)
        if jelly.is_file():
            with tarfile.open(jelly) as tar:
                tar.extractall(tmp, filter="data")
            jelly = Path(tmp) / "jelly"
        failed = 0
        for wallet in args.wallets or EXPECTED:
            errors = check(wallet, jelly, Path(args.out) / wallet)
            failed += bool(errors)
            print(f"{'FAIL' if errors else 'ok'}  {wallet}  {'; '.join(errors)}".rstrip(), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
