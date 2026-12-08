"""명령행 진입점: 호출 그래프 보완 → BFS → 파라미터 추적 → 산출물 저장.

사용법(src/ 에서):
  python -m subgraph --jelly callgraph.json --src-dir <소스> [--max-neighbors 5 --max-depth 4]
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
    print("  식별된 시드 함수 (key_derivation)")
    print("="*60)
    for fid, info in sorted(target_funcs.items(), key=lambda x: int(x[0])):
        print(f"  [func {fid:>6}]  {format_location(info['loc_str'], file_list)}")

    print(f"\n  역할 노드: {dict(sorted(Counter(roles.values()).items()))}")
    print(f"  서브그래프: {len(nodes)} nodes, {len(edges)} edges")


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m subgraph",
        description="Jelly 호출 그래프에서 vault 복호화 서브 그래프·LLM 증거 패키지 생성"
    )
    parser.add_argument("--jelly",    required=True)
    parser.add_argument("--src-dir",  required=True)
    parser.add_argument("--max-neighbors", type=int, default=5,
                        help="각 노드에서 방향별로 따라갈 최대 caller/callee 수 (기본 5)")
    parser.add_argument("--max-depth", type=int, default=4,
                        help="BFS 최대 탐색 깊이 (기본 4)")
    parser.add_argument("--output",   default="subgraph.html")
    parser.add_argument("--json",     default="subgraph.json")
    parser.add_argument("--llm-json", default="subgraph_llm.json")
    parser.add_argument("--no-html", action="store_true",
                        help="개발 중 속도용: HTML 그래프 생성/저장 생략 (json/llm-json 은 생성)")
    parser.add_argument("--theme", choices=["dark", "light"], default="dark",
                        help="HTML 기본 테마 (light=흰 배경). 열린 HTML 에서도 Theme 버튼·?theme= 로 전환")
    return parser.parse_args(argv)


def _load(args):
    jelly = load_jelly(args.jelly)
    print(f"\n[*] 소스 파일 로딩: {args.src_dir}")
    sources = load_sources(args.src_dir, jelly.get("files", []))
    if not sources:
        print("[!] 소스 파일 없음. --src-dir 경로 확인하세요.")
        sys.exit(1)
    return jelly, sources


def _seed_functions(jelly, sources):
    print("\n[*] 키워드 매칭 중...")
    detected_funcs = identify_target_functions(jelly, sources)
    target_funcs = {
        fid: info
        for fid, info in detected_funcs.items()
        if any(g.startswith("key_derivation") for g in info.get("matched", {}))
    }
    print(f"    시드 함수 {len(target_funcs)}개 식별")
    if not target_funcs:
        print("[!] 시드 함수 없음.")
        sys.exit(0)
    return target_funcs


def _augmented_call_graph(jelly, sources):
    """Jelly 간선에 모듈 간, 래퍼/콜백, DI 간선을 더한 (callee_of, caller_of, 보완 호출 지점 기록)."""
    print("\n[*] 콜그래프 구성 중...")
    callee_of, caller_of = build_graph(jelly)

    # 각 보완 단계는 앞 단계에서 더한 간선을 본다
    cross_records = []
    for label, step in (
        ("cross-module", lambda: build_cross_module_edges(jelly, sources)),
        ("이름 보존 래퍼·콜백 인자", lambda: build_helper_callback_edges(jelly, sources, caller_of, callee_of)),
        ("DI 속성 주입", lambda: build_di_injection_edges(jelly, sources, caller_of, callee_of)),
    ):
        print(f"[*] {label} 엣지 보완 중...")
        step_edges, step_records = step()
        for caller, callee in step_edges:
            callee_of[caller].add(callee)
            caller_of[callee].add(caller)
        cross_records += step_records
    return callee_of, caller_of, cross_records


def _trace_params(jelly, sources, display_nodes, edge_sites):
    print("[*] 파라미터 추적 중...")
    node_list_tmp = [
        {"id": fid, "source": get_source(jelly.get("functions", {}).get(fid, ""), sources)}
        for fid in sorted(display_nodes, key=int)
    ]
    param_map = build_param_map(node_list_tmp, jelly, sources, call_site_map=edge_sites)

    print("\n[*] 파라미터 추출 결과:")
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
        print(f"\n[*] HTML 저장: {args.output}")
    else:
        print("\n[*] HTML 생략 (--no-html)")


def _dump_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def main(argv=None):
    args = _parse_args(argv)
    jelly, sources = _load(args)
    target_funcs = _seed_functions(jelly, sources)
    callee_of, caller_of, cross_records = _augmented_call_graph(jelly, sources)

    seeds = set(target_funcs)
    print(f"[*] BFS 탐색 중 (max_neighbors={args.max_neighbors}, max_depth={args.max_depth})...")
    analysis_nodes, analysis_edges, analysis_roles = bfs_subgraph(
        seeds, callee_of, caller_of, jelly, sources,
        max_neighbors=args.max_neighbors,
        max_depth=args.max_depth,
    )

    display_nodes, display_edges, display_roles = select_display_graph(
        seeds, analysis_nodes, analysis_edges, analysis_roles)
    print(
        f"    [*] 표시용 그래프 seed-forward 필터: "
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
    print(f"[*] JSON 저장: {args.json}")

    llm_out = build_llm_payload(target_funcs, graph_data)
    # 뒤 단계(재구성, export)가 입력 경로를 다시 받지 않도록 남긴다
    llm_out["inputs"] = {"jelly": os.path.abspath(args.jelly), "src_dir": os.path.abspath(args.src_dir)}
    _dump_json(args.llm_json, llm_out)
    print(f"[*] LLM JSON 저장: {args.llm_json}")
