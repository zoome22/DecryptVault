#!/usr/bin/env python3
"""Run the MCP server's pipeline from the command line, one step at a time.

No LLM is called. Each step writes the prompt for the LLM to out/llm_input/ and stops; pass the answer
back on the next run to continue.

  1) python run_pipeline.py --callgraph CG --src SRC --tag NAME                  -> selection prompt
  2) ... --skip-subgraph --selection-file answer.txt                             -> code prompt
  3) ... --skip-subgraph --selection-file answer.txt --decryptor-file dec.py     -> reconstruction prompt
  4) step 3 + --flow-file flow.json                                              -> result HTML
  5) step 3 + --wallet W --decrypt --password-file secrets/pw.txt                -> decrypt installed vault
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
LLM_INPUT = BASE / "out" / "llm_input"
SUBGRAPH = BASE / "out" / "subgraph"
FLOW_DIR = BASE / "out" / "llm_output" / "decrypt_flow"

with contextlib.suppress(Exception):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


class Stop(Exception):
    pass


def _parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Wallet vault decryption analysis, step by step without MCP")
    ap.add_argument("--callgraph", required=True, help="Jelly call-graph JSON")
    ap.add_argument("--src", default=".", help="extension source the call graph was built from (default .)")
    ap.add_argument("--tag", default="", help="output name (default: call-graph file name)")
    ap.add_argument("--skip-subgraph", action="store_true", help="reuse out/llm_input/<tag>.llm.json")
    ap.add_argument("--html", action="store_true", help="also write the subgraph HTML")
    ap.add_argument("--selection-file", default="", help="the LLM's full answer to the selection prompt (with select=N)")
    ap.add_argument("--func-id", default="", help="selected function id (must match select= in --selection-file)")
    ap.add_argument("--model", default="", help="model that wrote the answer (logged only)")
    ap.add_argument("--decryptor-file", default="", help="decryptor .py the LLM wrote from the code prompt")
    ap.add_argument("--flow-file", default="", help="result JSON the LLM filled from the reconstruction prompt; renders HTML")
    ap.add_argument("--decrypt", action="store_true", help="decrypt the installed vault with the registered decryptor")
    ap.add_argument("--wallet", default="", help="(--decrypt) metamask, rabby, coinbase, phantom or trust")
    ap.add_argument("--ext-id", default="", help="(--decrypt) extension ID for any other extension")
    ap.add_argument("--extractor-file", default="", help="(--decrypt, optional) record extractor .py written by the LLM")
    ap.add_argument("--password-file", default="", help="(--decrypt) password candidates, one per line")
    ap.add_argument("--password", default="", help="(--decrypt) a single password")
    ap.add_argument("--reveal", default=str(BASE / "secrets" / "output.txt"),
                    help="(--decrypt) plaintext output; becomes output.<wallet>.txt")
    ap.add_argument("--no-reveal", action="store_true", help="(--decrypt) do not write the plaintext")
    return ap.parse_args(argv)


def _prepare_package(mcp, args, pkg: Path) -> None:
    if args.skip_subgraph:
        if not pkg.exists():
            print(f"[1] no package at {pkg} (run again without --skip-subgraph)")
            raise Stop("NO_PACKAGE")
        print(f"[1] using existing package {pkg.name}")
        return
    cg, src = Path(args.callgraph).resolve(), Path(args.src).resolve()
    if not cg.is_file():
        print(f"[1] call graph not found: {cg}")
        raise Stop("NO_INPUT")
    print("[1] building subgraph...")
    try:
        mcp.build_package(str(cg), str(src), str(pkg), str(SUBGRAPH / f"{args.tag}.json"),
                          str(SUBGRAPH / f"{args.tag}.html"), no_html=not args.html)
    except RuntimeError as e:
        print(f"[1] build failed:\n{str(e)[-600:]}")
        raise Stop("GEN_FAIL") from e
    print(f"[1] package -> {pkg}")


def _selection(sl, args) -> tuple[str, str]:
    if not args.selection_file:
        return args.func_id, ""
    answer = Path(args.selection_file).read_text(encoding="utf-8")
    picked = sl.parse(answer)["select"] or ""
    if args.func_id and picked and args.func_id != picked:
        raise SystemExit(f"[!] --func-id={args.func_id} does not match select={picked} in the answer")
    if not (args.func_id or picked):
        raise SystemExit("[!] the answer has no select= line; pass --func-id")
    return args.func_id or picked, answer


def _write(name: str, text: str) -> Path:
    path = LLM_INPUT / name
    path.write_text(text, encoding="utf-8")
    return path


def _ask_selection(mcp, pkg: Path, tag: str) -> None:
    got = mcp.selection_prompt(pkg, json.loads(pkg.read_text(encoding="utf-8")), "cli.run_pipeline")
    path = _write(f"{tag}.selection_prompt.txt", got["selection_prompt"])
    print(f"[2] selection prompt ({got['version']}) -> {path}\n"
          "    save the LLM's full answer and rerun with --skip-subgraph --selection-file")
    raise Stop("NEED_SELECTION")


def _codify(mcp, args, pkg: str, func: str, answer: str, decryptor_code: str) -> dict:
    print(f"[2] codify (func {func})")
    res = mcp.codify(pkg, func_id=func, selection_response=answer, model=args.model,
                     wallet=args.wallet or args.ext_id)
    if res.get("status") == "code_required" and decryptor_code:
        res = mcp.codify(pkg, func_id=func, decryptor_code=decryptor_code)
    status = res.get("status")
    if status == "code_required":
        path = _write(f"{args.tag}.code_prompt.txt", res["code_prompt"])
        print(f"    code prompt -> {path}\n"
              "    rerun with the LLM's decryptor as --decryptor-file")
        raise Stop("NEED_DECRYPTOR")
    if status != "ok":
        print(f"    status={status}  {res.get('reason') or res.get('why') or res.get('generated_issues') or ''}")
        raise Stop(str(status))
    print(f"    decryptor registered -> {res.get('generated_path')}")
    path = _write(f"{args.tag}.reconstruction_prompt.txt", res["reconstruction_prompt"])
    print(f"    reconstruction prompt -> {path}")
    return res


def _export(mcp, args) -> None:
    if not args.flow_file:
        print("    pass the LLM's result JSON as --flow-file to render the HTML")
        return
    print("[3] rendering result HTML...")
    try:
        res = mcp.export_verified_flow(Path(args.flow_file).read_text(encoding="utf-8"),
                                       output_prefix=str(FLOW_DIR / args.tag))
    except (ValueError, RuntimeError, OSError) as e:
        print(f"    failed: {e}")
        raise Stop("EXPORT_FAIL") from e
    print(f"    HTML → {res['html']}")


def _decrypt(mcp, args, pkg: str, func: str) -> bool | None:
    if not args.decrypt:
        return None
    if not (args.wallet or args.ext_id):
        print("[4] skipping decryption: needs --wallet or --ext-id")
        return None
    print(f"[4] decrypting installed vault ({args.ext_id or args.wallet})")
    dec = mcp.run_decrypt(args.wallet or args.tag, pkg, func,
                          password=args.password, password_file=args.password_file,
                          reveal_file="" if args.no_reveal else args.reveal,
                          ext_id=args.ext_id,
                          extractor_path=str(Path(args.extractor_file).resolve()) if args.extractor_file else "")
    dec.pop("next_step", None)
    print("    " + json.dumps(dec, ensure_ascii=False))
    return bool(dec.get("success"))


def run(args) -> str:
    import jelly_mcp as mcp
    import selection_log as sl

    decryptor_code = Path(args.decryptor_file).read_text(encoding="utf-8") if args.decryptor_file else ""
    LLM_INPUT.mkdir(parents=True, exist_ok=True)
    SUBGRAPH.mkdir(parents=True, exist_ok=True)
    pkg = LLM_INPUT / f"{args.tag}.llm.json"

    _prepare_package(mcp, args, pkg)
    func, answer = _selection(sl, args)
    recorded = sl.latest_response(str(pkg), func) if func and answer else None
    if recorded and recorded.get("response") == answer:
        answer = ""  # same answer as last run: don't log it twice
    if not func:
        _ask_selection(mcp, pkg, args.tag)
    _codify(mcp, args, str(pkg), func, answer, decryptor_code)
    _export(mcp, args)
    ok = _decrypt(mcp, args, str(pkg), func)
    return "DONE" if ok is None else ("DECRYPTED" if ok else "DECRYPT_FAILED")


def main(argv=None) -> int:
    args = _parse_args(argv)
    args.tag = args.tag or Path(args.callgraph).name.split(".")[0]
    try:
        status = run(args)
    except Stop as s:
        status = str(s)
    print(f"\n[{args.tag}] {status}")
    return 0 if status in {"DONE", "DECRYPTED"} or status.startswith("NEED_") else 1


if __name__ == "__main__":
    raise SystemExit(main())
