"""Regression snapshot: sha256 of prompts, algorithm lines, tool descriptions, result HTML and engine output.

    python tests/snapshot.py prompts            # prompts, algorithm lines, tool descriptions (ko/en per DV_LANG)
    python tests/snapshot.py render             # result HTML (needs jelly/)
    python tests/snapshot.py engine [wallet..]  # extraction engine output (needs jelly/)
    python tests/snapshot.py ... --dump DIR     # write raw text to DIR instead of hashes, for diffing
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"
JELLY = ROOT / "jelly"

sys.path[:0] = [str(ROOT), str(ROOT / "src")]

ENGINE_CASES = {"trust": ("trust/jelly_result.json", "trust")}
for _w in ("metamask-13.55.0.0", "coinbase-3.151.0", "phantom-26.38.1", "rabby-0.94.15"):
    for _cg in sorted((JELLY / _w / "callgraph").glob("*.callgraph.json")):
        ENGINE_CASES[f"{_w.split('-')[0]}_{_cg.name.split('.')[0]}"] = (f"{_w}/callgraph/{_cg.name}", f"{_w}/src")
ENGINE_CMD = [sys.executable, "-m", "subgraph"]

SHAPE = {"data": {"KeyringController": {"vault": {"data": "str(400,base64)", "iv": "str(24,base64)",
                                                  "salt": "str(44,base64)",
                                                  "keyMetadata": {"params": {"iterations": "int"}}}},
                  "other": {"crypto": {"cipher": "str", "kdfparams": {"salt": "str(64,hex)", "n": "int"}}}}}


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _flows():
    return {p.name.split(".")[0]: _load(p) for p in sorted((FIX / "flows").glob("*.verified.json"))}


def prompts() -> dict:
    import algorithm
    import code_protocol as C
    import reconstruction_protocol as R
    import selection_log as SL
    import selection_protocol as SP
    from decryptors import codify_from_package as CF

    import jelly_mcp as J

    out: dict = {}
    responses = _load(FIX / "selection_responses.json")
    for pf in sorted((FIX / "pkgs").glob("*_llm.json")):
        pkg, k = _load(pf), pf.stem
        out[f"{k}:sel"] = SP.build_prompt(pkg)
        out[f"{k}:sel_libs"] = SP.render_candidates(pkg, include_libs=True) + SP.render_flow(pkg, include_libs=True)
        out[f"{k}:s2_none"] = SP.build_stage2_prompt_for(pkg)
        out[f"{k}:s2_recs"] = SP.build_stage2_prompt(pkg, [{"key": "x", "shape": SHAPE}, {"key": "y", "shape": None}])
        for c in pkg.get("decrypt_candidates", []):
            fid = str(c["decrypt_function_id"])
            cand, _ = CF.find_candidate(pkg, fid)
            ev = CF.candidate_evidence(pkg, fid)
            out[f"{k}:{fid}:evidence"] = repr(ev)
            out[f"{k}:{fid}:algorithm"] = algorithm.from_classification(ev)
            for j, resp in enumerate(responses[:6]):
                out[f"{k}:{fid}:code{j}"] = C.build_prompt(func_id=fid, response=resp, shape=SHAPE, pkg=pkg,
                                                         cand=cand, cited={fid, "1", "2"})
            out[f"{k}:{fid}:code_noshape"] = C.build_prompt(func_id=fid, response=responses[0], pkg=pkg, cand=cand)
        out[f"{k}:find_missing"] = [repr(CF.find_candidate(pkg, x)) for x in ("", "nope")]
    out["versions"] = [SP.VERSION, SP.VERSION_STAGE2, C.VERSION, R.VERSION, C.PRIMITIVES]
    out["code_nopkg"] = C.build_prompt(func_id="1", response="", shape={"a": 1})
    for j, resp in enumerate(responses):
        ps = SL.parse_stages(resp, {"1", "2"})
        out[f"resp{j}:parse"] = repr((SL.parse(resp), ps, SL.parse_stages(resp)))
        sk = R.skeleton(func_id="7", llm_json="x.json", stages=R.stages_draft(ps["stages"]))
        out[f"resp{j}:recon"] = R.build_prompt(func_id="7", skel=sk, response=resp)
    out["recon_empty"] = R.build_prompt(func_id="7", skel=R.skeleton(func_id="7", llm_json="y"))
    for w, flow in _flows().items():
        lines = algorithm.for_flow(flow, ROOT)
        out[f"flow:{w}:algorithm"] = lines
        out[f"flow:{w}:gaps"] = R.algorithm_gaps(lines)
    out["pkg_label"] = [CF.pkg_label(p) for p in ("a/b.llm.json", "c_llm.json", "d.json", "e", ".json")]
    out["mcp_tools"] = [t.model_dump() for t in asyncio.run(J.mcp.list_tools())]
    out["mcp_instructions"] = J.INSTRUCTIONS
    return out


def render() -> dict:
    from visualize import render_verified_graph as RV

    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for w, flow in _flows().items():
            for excl in ((), ("code", "reasoning")):
                target = Path(tmp) / f"{w}.html"
                RV.render(w, flow, target, exclude=excl)
                out[f"{w}:{'+'.join(excl) or 'all'}"] = target.read_text(encoding="utf-8")
    return out


def engine(names: list[str]) -> dict:
    out = {}
    env = {**os.environ, "PYTHONIOENCODING": "utf-8",
           "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])}
    with tempfile.TemporaryDirectory() as tmp:
        for name in names or list(ENGINE_CASES):
            cg, src = ENGINE_CASES[name]
            base = Path(tmp) / name
            proc = subprocess.run([*ENGINE_CMD, "--jelly", str(JELLY / cg),
                                   "--src-dir", str(JELLY / src), "--no-html",
                                   "--json", f"{base}.json", "--llm-json", f"{base}_llm.json"],
                                  cwd=tmp, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if proc.returncode:
                raise RuntimeError(f"{name}: exit {proc.returncode}\n{proc.stderr[-2000:]}")
            out[f"{name}:stdout"] = proc.stdout.replace(tmp, "<tmp>")
            for key, path in (("graph", Path(f"{base}.json")), ("llm", Path(f"{base}_llm.json"))):
                out[f"{name}:{key}"] = path.read_text(encoding="utf-8") if path.exists() else "<none>"
    return out


def _text(v) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True, default=repr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["prompts", "render", "engine"])
    ap.add_argument("names", nargs="*")
    ap.add_argument("--dump")
    args = ap.parse_args()
    data = {"prompts": prompts, "render": render}.get(args.kind, lambda: engine(args.names))()
    if args.dump:
        d = Path(args.dump)
        d.mkdir(parents=True, exist_ok=True)
        for k, v in data.items():
            (d / (k.replace(":", "__").replace("/", "_") + ".txt")).write_text(_text(v), encoding="utf-8")
    digest = {k: hashlib.sha256(_text(v).encode("utf-8")).hexdigest() for k, v in sorted(data.items())}
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(digest, indent=1))


if __name__ == "__main__":
    main()
