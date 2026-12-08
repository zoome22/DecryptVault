#!/usr/bin/env python3
"""Rerun the 2026-12-07 final run from the Jelly inputs and compare.

    python repro/reproduce.py                          # package and selection prompt; inputs in jelly/
    python repro/reproduce.py --jelly jelly_inputs.tar.xz
    python repro/reproduce.py --llm                    # also selection, codify and export via claude -p
    python repro/reproduce.py --llm --decrypt rabby    # also decrypt the installed vault

No decryptor is shipped; with --llm the model writes it through the MCP tools, as in the final run.
Each run goes to out/repro/<run id>/. Plaintext is never written; only the mnemonic fingerprint is compared.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

os.environ["DV_LANG"] = "en"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import jelly_mcp as J  # noqa: E402
import selection_log as SL  # noqa: E402
import selection_protocol as SP  # noqa: E402

EXPECTED = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))["wallets"]
TOOLS = ",".join(f"mcp__jelly__{t}" for t in
                 ("extract_subgraph", "get_function_source", "codify", "run_decrypt", "export_verified_flow"))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build(wallet: str, jelly: Path, out: Path, run_id: str) -> tuple[Path | None, list[str]]:
    exp = EXPECTED[wallet]
    cg = jelly / exp["callgraph"]
    if not cg.is_file():
        return None, [f"missing {cg}"]
    out.mkdir(parents=True, exist_ok=True)
    prefix = out / f"{wallet}-{run_id}"
    J.build_package(str(cg), str(jelly / exp["src"]), f"{prefix}_llm.json", f"{prefix}.json",
                    f"{prefix}.html", no_html=True)
    pkg_path = Path(f"{prefix}_llm.json")
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    prompt = SP.build_prompt_for(pkg)
    SL.record_prompt(str(pkg_path), prompt, SP.VERSION, "repro")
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
    return pkg_path, errors


def claude_cli() -> str:
    if os.environ.get("CLAUDE_CLI"):
        return os.environ["CLAUDE_CLI"]
    found = shutil.which("claude")
    if found:
        return found
    root = Path(os.environ.get("LOCALAPPDATA", "")) / "Claude-Data"
    installed = sorted(root.glob("*/claude-code/*/*/claude.exe"), key=lambda p: p.stat().st_mtime)
    if installed:
        return str(installed[-1])
    sys.exit("claude CLI not found; set CLAUDE_CLI")


def run_claude(prompt: str, cwd: Path, log: Path, args, tools: str, mcp: Path | None = None) -> list[dict]:
    env = {k: v for k, v in os.environ.items()
           if not (k.startswith("CLAUDE") or k.startswith("MCP_") or k == "AI_AGENT")}
    env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
    cmd = [claude_cli(), "-p", "--model", args.model, "--tools", tools, "--allowedTools", tools,
           "--permission-mode", "dontAsk", "--strict-mcp-config", "--no-session-persistence",
           "--setting-sources", "project", "--output-format", "stream-json", "--verbose",
           "--max-budget-usd", str(args.budget)]
    if mcp:
        cmd[2:2] = ["--mcp-config", str(mcp)]
    with open(log, "w", encoding="utf-8") as fo:
        subprocess.run(cmd, input=prompt, cwd=str(cwd), env=env, stdout=fo, stderr=subprocess.STDOUT,
                       text=True, encoding="utf-8")
    events = []
    for line in log.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            pass
    return events


def final_text(events: list[dict]) -> str:
    text = ""
    for e in events:
        if e.get("type") == "assistant":
            for c in e.get("message", {}).get("content", []):
                if c.get("type") == "text":
                    text = c["text"]
    return text


def tool_results(events: list[dict], name: str) -> list[dict]:
    calls, out = {}, []
    for e in events:
        for c in e.get("message", {}).get("content", []) if isinstance(e.get("message"), dict) else []:
            if c.get("type") == "tool_use":
                calls[c["id"]] = c["name"]
            elif c.get("type") == "tool_result" and calls.get(c.get("tool_use_id")) == f"mcp__jelly__{name}":
                body = c.get("content")
                if isinstance(body, list):
                    body = "".join(b.get("text", "") for b in body if isinstance(b, dict))
                try:
                    out.append(json.loads(body))
                except (TypeError, ValueError):
                    out.append({"raw": body})
    return out


def select(wallet: str, out: Path, args) -> tuple[str | None, str]:
    # Same as the final run: a folder outside the repo holding only task.txt, Read as the only tool.
    with tempfile.TemporaryDirectory() as box:
        shutil.copy(out / "selection_prompt.txt", Path(box) / "task.txt")
        events = run_claude("Read task.txt in this folder and answer as it instructs.", Path(box),
                            out / "select.jsonl", args, "Read")
    text = final_text(events)
    (out / "selection_response.txt").write_text(text, encoding="utf-8")
    return SL.parse(text).get("select"), text


METHOD = """You have the DecryptVault MCP tools (mcp__jelly__*). Wallet: {wallet}. Package: {pkg}

The stage-1 selection is done: func {fid}. Its full answer, to pass on unchanged:

<stage1_selection>
{resp}
</stage1_selection>

One-shot rules: each function gets one decryptor. If codify returns generated_invalid, fix the code until \
it is accepted; that does not count as a fix. If a decryption fails, stop and do not resubmit.

1. codify(llm_json="{pkg}", func_id="{fid}", selection_response=<the stage-1 answer, verbatim>, \
wallet="{wallet}") returns code_prompt.
2. Write def decrypt(record, password) as code_prompt says and send it with codify(llm_json="{pkg}", \
func_id="{fid}", decryptor_code=<code>). Go through the review it returns, then register the final code with \
reviewed=true. Keep the reconstruction_prompt.
{decrypt}{last}. Fill result_skeleton from the last reconstruction_prompt so that every stage is present and \
call export_verified_flow(result_json=<filled skeleton>, output_prefix="{prefix}") once.

Report only the function ids, the scheme and the fingerprint. Never print plaintext or passwords."""

DECRYPT = """3. The user has agreed to decrypt the installed vault. Call run_decrypt(wallet="{wallet}", \
llm_json="{pkg}", func_id="{fid}", password_file="{pw}", reveal_file=""). On a terminal success go to step 5. \
On failure go to step 5 and report the failure.
4. If the result has stage2_selection_prompt, answer it and send the full answer with \
codify(llm_json="{pkg}", func_id=<its select>, selection_response=<answer>). Then call \
codify(llm_json="{pkg}", func_id=<stage-2 id>) for the code_prompt, write the stage-2 decryptor and \
register it as in step 2, then call run_decrypt as in step 3 with the stage-2 id.
"""


def method(wallet: str, pkg: Path, fid: str, resp: str, out: Path, args) -> dict:
    mcp = out / "mcp.json"
    env = {"DV_LANG": "en", **({"LOCALAPPDATA": str(Path(args.vault).resolve())} if args.vault else {})}
    mcp.write_text(json.dumps({"mcpServers": {"jelly": {
        "command": sys.executable, "args": [str(ROOT / "jelly_mcp.py")], "env": env}}}),
        encoding="utf-8")
    fmt = {"wallet": wallet, "pkg": str(pkg), "fid": fid, "pw": str(Path(args.password_file).resolve())}
    prompt = METHOD.format(**fmt, resp=resp, prefix=(out / wallet).as_posix(),
                           decrypt=DECRYPT.format(**fmt) if args.decrypt else "",
                           last=5 if args.decrypt else 3)
    events = run_claude(prompt, ROOT, out / "method.jsonl", args, TOOLS, mcp)
    codes = [r for r in tool_results(events, "codify") if r.get("status") == "ok"]
    runs = tool_results(events, "run_decrypt")
    last = runs[-1] if runs else {}
    return {"codified": [r.get("selected_func") for r in codes],
            "exported": any(r.get("status") == "ok" for r in tool_results(events, "export_verified_flow")),
            "stage2": next((r.get("func_id") for r in runs[1:]), None),
            "fingerprint": last.get("plaintext_sha256_12"),
            "mnemonic": last.get("mnemonic_sha256_12")}


def check_llm(wallet: str, pkg: Path, out: Path, args) -> list[str]:
    exp = EXPECTED[wallet]
    fid, resp = select(wallet, out, args)
    if fid != exp["select"]:
        return [f"select {fid} != {exp['select']}"]
    res = method(wallet, pkg, fid, resp, out, args)
    errors = []
    if fid not in res["codified"]:
        errors.append("no decryptor registered")
    if not res["exported"]:
        errors.append("no export")
    if args.decrypt:
        if exp.get("stage2") and res["stage2"] != exp["stage2"]:
            errors.append(f"stage 2 {res['stage2']} != {exp['stage2']}")
        if res["mnemonic"] != exp["mnemonic_fingerprint"]:
            got = res["mnemonic"] or ("no mnemonic in plaintext" if res["fingerprint"] else "decryption failed")
            errors.append(f"mnemonic {got} != {exp['mnemonic_fingerprint']}")
        elif res["fingerprint"] != exp["plaintext_fingerprint"]:
            print(f"      {wallet}: same mnemonic, plaintext returned in another form", flush=True)
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Rerun the final run from the Jelly inputs")
    ap.add_argument("wallets", nargs="*", help=", ".join(EXPECTED))
    ap.add_argument("--jelly", default=str(ROOT / "jelly"), help="jelly/ directory or jelly_inputs.tar.xz")
    ap.add_argument("--llm", action="store_true", help="run the LLM steps with claude -p")
    ap.add_argument("--decrypt", action="store_true", help="with --llm, also decrypt the installed vault")
    ap.add_argument("--password-file", default=str(ROOT / "secrets" / "pw.txt"))
    ap.add_argument("--vault", default=str(ROOT / "vault_transfer") if (ROOT / "vault_transfer").is_dir() else "",
                    help="folder used as LOCALAPPDATA, holding Google/Chrome/User Data; default vault_transfer/")
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--budget", default="30", help="--max-budget-usd per claude -p call, in estimated API dollars")
    args = ap.parse_args()
    unknown = set(args.wallets) - set(EXPECTED)
    if unknown:
        ap.error(f"unknown wallet: {', '.join(sorted(unknown))}")
    if args.decrypt and not args.llm:
        ap.error("--decrypt needs --llm")

    run_id = time.strftime("%Y%m%d-%H%M%S")
    run_dir = ROOT / "out" / "repro" / run_id
    with tempfile.TemporaryDirectory() as tmp:
        jelly = Path(args.jelly)
        if jelly.is_file():
            with tarfile.open(jelly) as tar:
                tar.extractall(tmp, filter="data")
            jelly = Path(tmp) / "jelly"
        failed = 0
        for wallet in args.wallets or EXPECTED:
            out = run_dir / wallet
            pkg, errors = build(wallet, jelly, out, run_id)
            if args.llm and not errors:
                errors = check_llm(wallet, pkg, out, args)
            failed += bool(errors)
            print(f"{'FAIL' if errors else 'ok'}  {wallet}  {'; '.join(errors)}".rstrip(), flush=True)
    print(run_dir)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
