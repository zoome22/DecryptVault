"""CLI entry point: augment call graph, BFS, trace params, write outputs.

Run from src/:
  python -m subgraph --jelly callgraph.json --src-dir <src> [--max-neighbors 5 --max-depth 4]
"""

import argparse
import json
import os
import sys
from collections import Counter

from .crossmodule import build_cross_module_edges
from .edges import (
    build_call_site_map,
    build_di_injection_edges,
    build_helper_callback_edges,
)
from .output import build_llm_payload, build_output
from .recipe import build_param_map
from .roles import (
    bfs_subgraph,
    build_graph,
    identify_target_functions,
    select_display_graph,
)
from .sources import format_location, get_source, load_jelly, load_sources


def print_report(target_funcs, nodes, edges, roles, jelly):
    file_list = jelly.get("files", [])
    print("\n" + "="*60)
    print("  Seed functions (key_derivation)")
    print("="*60)
    for fid, info in sorted(target_funcs.items(), key=lambda x: int(x[0])):
        print(f"  [func {fid:>6}]  {format_location(info['loc_str'], file_list)}")

    print(f"\n  Role nodes: {dict(sorted(Counter(roles.values()).items()))}")
    print(f"  Subgraph: {len(nodes)} nodes, {len(edges)} edges")


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m subgraph",
        description="Build the vault-decryption subgraph and LLM evidence package from a Jelly call graph"
    )
    parser.add_argument("--jelly",    required=True)
    parser.add_argument("--src-dir",  required=True)
    parser.add_argument("--max-neighbors", type=int, default=5,
                        help="max callers/callees to follow per node and direction (default 5)")
    parser.add_argument("--max-depth", type=int, default=4,
                        help="max BFS depth (default 4)")
    parser.add_argument("--output",   default="subgraph.html")
    parser.add_argument("--json",     default="subgraph.json")
    parser.add_argument("--llm-json", default="subgraph_llm.json")
    parser.add_argument("--no-html", action="store_true",
                        help="skip the HTML graph (json and llm-json are still written)")
    parser.add_argument("--theme", choices=["dark", "light"], default="dark",
                        help="default HTML theme; switch later with the Theme button or ?theme=")
    return parser.parse_args(argv)


def _load(args):
    jelly = load_jelly(args.jelly)
    print(f"\n[*] loading sources: {args.src_dir}")
    sources = load_sources(args.src_dir, jelly.get("files", []))
    if not sources:
        print("[!] no source files; check --src-dir")
        sys.exit(1)
    return jelly, sources


def _seed_functions(jelly, sources):
    print("\n[*] matching keywords...")
    detected_funcs = identify_target_functions(jelly, sources)
    target_funcs = {
        fid: info
        for fid, info in detected_funcs.items()
        if any(g.startswith("key_derivation") for g in info.get("matched", {}))
    }
    print(f"    {len(target_funcs)} seed functions")
    if not target_funcs:
        print("[!] no seed functions")
        sys.exit(0)
    return target_funcs


def _augmented_call_graph(jelly, sources):
    """Jelly edges plus cross-module, wrapper/callback and DI edges.

    Returns (callee_of, caller_of, cross_records); cross_records are the added edges' call sites.
    """
    print("\n[*] building call graph...")
    callee_of, caller_of = build_graph(jelly)

    # Each step sees the edges added by the previous ones
    cross_records = []
    for label, step in (
        ("cross-module", lambda: build_cross_module_edges(jelly, sources)),
        ("name-preserving wrapper/callback", lambda: build_helper_callback_edges(jelly, sources, caller_of, callee_of)),
        ("DI property injection", lambda: build_di_injection_edges(jelly, sources, caller_of, callee_of)),
    ):
        print(f"[*] adding {label} edges...")
        step_edges, step_records = step()
        for caller, callee in step_edges:
            callee_of[caller].add(callee)
            caller_of[callee].add(caller)
        cross_records += step_records
    return callee_of, caller_of, cross_records


def _trace_params(jelly, sources, display_nodes, edge_sites):
    print("[*] tracing parameters...")
    node_list_tmp = [
        {"id": fid, "source": get_source(jelly.get("functions", {}).get(fid, ""), sources)}
        for fid in sorted(display_nodes, key=int)
    ]
    param_map = build_param_map(node_list_tmp, jelly, sources, call_site_map=edge_sites)

    print("\n[*] extracted parameters:")
    for fid, info in sorted(param_map.items(), key=lambda x: int(x[0])):
        if info["params"]:
            print(f"  func {fid}: params={info['params']}")
    return param_map


def _graph_json(args, jelly, target_funcs, analysis, display, graph_data, param_map):
    file_list = jelly.get("files", [])
    analysis_nodes, analysis_edges = analysis
    display_nodes, display_edges = display
    return {
        "meta": {
            "seed_count":    len(target_funcs),
            "analysis_node_count": len(analysis_nodes),
            "analysis_edge_count": len(analysis_edges),
            "node_count":    len(display_nodes),
            "edge_count":    len(display_edges),
            "max_neighbors": args.max_neighbors,
            "max_depth":     args.max_depth,
            "jelly_file":    args.jelly,
        },
        "seeds": {
            fid: {
                "location": info["loc_str"],
                "file":     format_location(info["loc_str"], file_list),
                "matched":  info["matched"],
            }
            for fid, info in target_funcs.items()
        },
        "nodes":      graph_data["nodes"],
        "edges":      graph_data["edges"],
        "call_sites": graph_data["call_sites"],
        "edge_call_sites": graph_data["edge_call_sites"],
        "param_map":  param_map,
        "flow_summary": graph_data["flow_summary"],
    }


def _write_html(args, html):
    if html is not None:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"\n[*] HTML -> {args.output}")
    else:
        print("\n[*] HTML skipped (--no-html)")


def _dump_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def main(argv=None):
    args = _parse_args(argv)
    jelly, sources = _load(args)
    target_funcs = _seed_functions(jelly, sources)
    callee_of, caller_of, cross_records = _augmented_call_graph(jelly, sources)

    seeds = set(target_funcs)
    print(f"[*] BFS (max_neighbors={args.max_neighbors}, max_depth={args.max_depth})...")
    analysis_nodes, analysis_edges, analysis_roles = bfs_subgraph(
        seeds, callee_of, caller_of, jelly, sources,
        max_neighbors=args.max_neighbors,
        max_depth=args.max_depth,
    )

    display_nodes, display_edges, display_roles = select_display_graph(
        seeds, analysis_nodes, analysis_edges, analysis_roles)
    print(
        f"    [*] display graph, seed-forward filter: "
        f"{len(analysis_nodes)}->{len(display_nodes)} nodes, "
        f"{len(analysis_edges)}->{len(display_edges)} edges"
    )

    edge_sites = build_call_site_map(jelly, sources, cross_records, relevant_fids=display_nodes)
    param_map = _trace_params(jelly, sources, display_nodes, edge_sites)
    print_report(target_funcs, display_nodes, display_edges, display_roles, jelly)

    html, graph_data = build_output(
        target_funcs, display_nodes, display_edges, display_roles, jelly, sources, edge_sites, param_map,
        make_html=not args.no_html, theme=args.theme, callee_of_full=callee_of,
    )
    _write_html(args, html)

    _dump_json(args.json, _graph_json(args, jelly, target_funcs, (analysis_nodes, analysis_edges),
                                      (display_nodes, display_edges), graph_data, param_map))
    print(f"[*] JSON -> {args.json}")

    llm_out = build_llm_payload(target_funcs, graph_data)
    # Recorded so reconstruction and export don't need the input paths again
    llm_out["inputs"] = {"jelly": os.path.abspath(args.jelly), "src_dir": os.path.abspath(args.src_dir)}
    _dump_json(args.llm_json, llm_out)
    print(f"[*] LLM JSON -> {args.llm_json}")
