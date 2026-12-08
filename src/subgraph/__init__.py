"""Jelly 호출 그래프에서 vault 복호화 서브 그래프와 LLM 증거 패키지를 만든다.

KDF 구현체를 seed 로 잡고, 보완한 호출 그래프를 BFS 로 훑어 복호화 후보와 파라미터 출처를 정리한다.

모듈
  sources     Jelly, 소스 로딩, 위치 해석, 함수 범위 인덱스
  roles       seed 키워드, 역할 분류, 호출 그래프, BFS
  trace       호출 인자, 선언, 스코프 상수 값 역추적
  recipe      암호 파라미터, 레시피 추출, 키 체인, 파라미터 맵
  crossmodule 번들 모듈 간 호출 간선 복원
  edges       이름 보존 래퍼, 콜백, DI 간선, 호출 지점 맵
  flow        복호화 후보별 흐름 요약
  output      그래프 JSON, HTML, LLM 증거 패키지
  cli         명령행 (python -m subgraph)

규칙을 바꿔 실험하려면 subgraph.flow 의 전역(_VAULT_SOURCE_PATS, CIPHER_CATALOG_MIN_MODES)을 바꾼다.
여기서 다시 내보낸 이름은 사본이라 바꿔도 효과가 없다.
"""

from .cli import main, print_report
from .crossmodule import build_cross_module_edges
from .edges import build_call_site_map, build_di_injection_edges, build_helper_callback_edges
from .flow import build_flow_story, build_flow_summary, collect_evidence, extract_vault_source, forwarding_wrapper_target
from .output import build_llm_payload, build_output, compact_source
from .recipe import (
    build_param_map,
    extract_crypto_recipe,
    extract_params_from_source,
    resolve_freevar_kdf_params,
    resolve_freevar_recipe,
    resolve_static_prop_kdf_params,
    trace_decrypted_inputs,
)
from .roles import (
    DECRYPT_PRIMS,
    KEYWORD_GROUPS,
    ROLE_KEYWORDS,
    bfs_subgraph,
    build_graph,
    classify_role,
    classify_role_flags,
    identify_target_functions,
    keep_connected_graph,
    keep_seed_connected_graph,
    select_display_graph,
)
from .sources import format_location, get_source, load_inputs, load_jelly, load_sources, parse_func_location
from .trace import extract_call_args, get_callsite_snippet, trace_value, trace_value_interproc

__all__ = [
    "DECRYPT_PRIMS", "KEYWORD_GROUPS", "ROLE_KEYWORDS",
    "bfs_subgraph", "build_call_site_map", "build_cross_module_edges", "build_di_injection_edges",
    "build_flow_story", "build_flow_summary", "build_graph", "build_helper_callback_edges",
    "build_llm_payload", "build_output", "build_param_map", "classify_role", "classify_role_flags",
    "collect_evidence", "compact_source", "extract_call_args", "extract_crypto_recipe",
    "extract_params_from_source", "extract_vault_source", "format_location", "forwarding_wrapper_target",
    "get_callsite_snippet", "get_source", "identify_target_functions", "keep_connected_graph",
    "keep_seed_connected_graph", "load_inputs", "load_jelly", "load_sources", "main", "parse_func_location",
    "print_report", "resolve_freevar_kdf_params", "resolve_freevar_recipe", "resolve_static_prop_kdf_params",
    "select_display_graph", "trace_decrypted_inputs", "trace_value", "trace_value_interproc",
]
