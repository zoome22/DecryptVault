"""Build the vault-decryption subgraph and LLM evidence package from a Jelly call graph.

KDF implementations are the seeds. A BFS over the augmented call graph collects decrypt
candidates and where their parameters come from.

Modules
  sources     Jelly and source loading, location parsing, function range index
  roles       seed keywords, role classification, call graph, BFS
  trace       value back-tracing through call args, declarations, scope constants
  recipe      crypto params, recipe extraction, key chain, param map
  crossmodule call edges between bundled modules
  edges       name-preserving wrappers, callbacks, DI edges, call site map
  flow        flow summary per decrypt candidate
  output      graph JSON, HTML, LLM evidence package
  cli         command line, python -m subgraph

To experiment with the rules, change globals such as _VAULT_SOURCE_PATS and
CIPHER_CATALOG_MIN_MODES in subgraph.flow. The names re-exported here are copies; changing them has no effect.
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
