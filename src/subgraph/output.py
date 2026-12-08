"""Graph JSON, HTML and the LLM evidence package."""

import functools
import json
import os

from .flow import build_flow_summary, collect_evidence
from .roles import GROUP_COLORS, ROLE_COLORS, classify_role_flags
from .sources import format_location, get_source

# Template tokens like __GRAPH_DATA__ are filled with str.replace, since format() would trip on JS braces.
_TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "subgraph_template.html")


@functools.lru_cache(maxsize=1)
def _html_template():
    with open(_TEMPLATE_PATH, encoding="utf-8") as f:
        return f.read()


HTML_SOURCE_LIMIT = 20000   # max chars of node source in the HTML detail panel


def build_output(target_funcs, nodes, edges, roles, jelly, sources, edge_sites, param_map=None, make_html=True,
                 callee_of_full=None, theme="dark"):
    file_list = jelly.get("files", [])
    functions = jelly.get("functions", {})
    param_map = param_map or {}

    node_list = []
    for fid in sorted(nodes, key=int):
        loc_str = functions.get(fid, "")
        source  = get_source(loc_str, sources)
        pinfo   = param_map.get(fid, {})
        node_list.append({
            "id":               fid,
            "location":         loc_str,
            "file":             format_location(loc_str, file_list),
            "is_seed":          fid in target_funcs,
            "matched_keywords": target_funcs[fid]["matched"] if fid in target_funcs else {},
            "role":             roles.get(fid, "key_derivation" if fid in target_funcs else ""),
            "role_flags":       classify_role_flags(source),
            "source":           source,
            "params":           pinfo.get("params", {}),
            "traced":           pinfo.get("traced", {}),
        })

    by_callee = edge_sites.get("by_callee", {})
    by_edge = edge_sites.get("by_edge", {})
    edge_list = []
    for caller, callee in sorted(edges):
        sites = by_edge.get(f"{caller}->{callee}", [])[:20]
        edge_list.append({
            "caller": caller,
            "callee": callee,
            "edge_types": sorted({site.get("edge_type", "unknown") for site in sites}),
            "call_sites": sites,
        })
    call_sites_out = {
        fid: by_callee.get(fid, [])[:20]
        for fid in sorted(nodes, key=int)
        if by_callee.get(fid)
    }

    graph_data = {
        "meta":       {"seed_count": len(target_funcs), "node_count": len(nodes), "edge_count": len(edges)},
        "nodes":      node_list,
        "edges":      edge_list,
        "call_sites": call_sites_out,
        "edge_call_sites": {
            key: value[:20]
            for key, value in by_edge.items()
            if key.split("->", 1)[0] in nodes and key.split("->", 1)[1] in nodes
        },
        "flow_summary": build_flow_summary(target_funcs, nodes, edges, roles, jelly, sources, param_map,
                                           callee_of_full=callee_of_full),
    }

    if not make_html:
        return None, graph_data

    # Wrapper nodes around a whole bundle can be several MB of source, so truncate for HTML.
    html_nodes = []
    for n in graph_data["nodes"]:
        src = n.get("source") or ""
        if len(src) > HTML_SOURCE_LIMIT:
            n = dict(n)
            n["source"] = src[:HTML_SOURCE_LIMIT]
            n["source_truncated"] = len(src)
        html_nodes.append(n)
    html_data = dict(graph_data, nodes=html_nodes)

    all_colors = {**GROUP_COLORS, **ROLE_COLORS}
    html = _html_template()
    html = html.replace("__GRAPH_DATA__",   json.dumps(html_data, ensure_ascii=False))
    html = html.replace("__GROUP_COLORS__", json.dumps(all_colors, ensure_ascii=False))
    html = html.replace("__DEFAULT_THEME__", "light" if theme == "light" else "dark")
    return html, graph_data


def compact_source(src, limit=1200):
    src = " ".join((src or "").split())
    if len(src) <= limit:
        return src
    return src[:limit] + " ...[truncated]"


def build_llm_payload(target_funcs, graph_data):
    """All decrypt candidates are included, not just the top one."""
    flow = graph_data.get("flow_summary", {})
    nodes_by_id = {node["id"]: node for node in graph_data.get("nodes", [])}
    main_ids = flow.get("main_node_ids") or []
    main_edges = flow.get("main_edges") or []
    if not main_ids:
        main_ids = [
            node["id"]
            for group in ("key_derivation", "decrypt", "storage_entrypoints")
            for node in flow.get(group, [])
        ]

    compact_nodes = []
    for fid in main_ids:
        node = nodes_by_id.get(fid)
        if not node:
            continue
        compact_nodes.append({
            "id": fid,
            "file": node.get("file"),
            "role": node.get("role"),
            "evidence": node.get("evidence") or collect_evidence(node.get("source", "") or ""),
            "params": node.get("params", {}),
            "traced": node.get("traced", {}),
            "code": compact_source(node.get("source", "")),
        })

    node_ids = {node["id"] for node in compact_nodes}
    full_edge_index = {
        (edge.get("caller"), edge.get("callee")): edge
        for edge in graph_data.get("edges", [])
    }
    # Edges carry only {caller, callee}; call sites go once into main_call_sites
    compact_edges = []
    compact_call_sites = {}
    for edge in main_edges:
        caller, callee = edge.get("caller"), edge.get("callee")
        if caller not in node_ids or callee not in node_ids:
            continue
        full = full_edge_index.get((caller, callee), edge)
        compact_edges.append({"caller": caller, "callee": callee})
        sites = full.get("call_sites")
        if sites:
            compact_call_sites[f"{caller}->{callee}"] = sites
    # Drop fields derivable from others (missing_roles, paths, edges, ...)
    decrypt_candidates = [{
        "rank": candidate.get("rank"),
        "decrypt_function_id": candidate.get("decrypt_function_id"),
        "status": candidate.get("status"),
        "JSON_wallet": candidate.get("JSON_wallet", False),
        "lowlevel_library": candidate.get("lowlevel_library", False),
        "evidence_score": candidate.get("evidence_score"),
        "crypto_parameters": candidate.get("crypto_parameters", []),
        "role_coverage": candidate.get("role_coverage", {}),
        "node_ids": candidate.get("node_ids", []),
    } for candidate in flow.get("decrypt_candidates", [])]

    return {
        "schema_version": "llm-decrypt-flow-v3",
        "task": "Analyze and explain the browser extension vault decryption logic from this compact call graph.",
        "graph_meta": graph_data.get("meta", {}),
        "decrypt_candidates": decrypt_candidates,
        "main_nodes": compact_nodes,
        "main_edges": compact_edges,
        "main_call_sites": compact_call_sites,
    }
