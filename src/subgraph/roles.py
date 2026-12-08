"""Seed keyword matching, node role classification, call graph construction and BFS subgraph."""

from collections import defaultdict, deque

from .sources import _extract_func_span, get_source, parse_func_location

# A tuple in require_all means any one of them (API aliases, casing variants).
KEYWORD_GROUPS = {
    "key_derivation": {
        # WebCrypto: importKey the password, then PBKDF2 via deriveKey or deriveBits
        "require_all": [
            "importKey",
            "PBKDF2",
            ("deriveKey", "deriveBits"),
            "salt",
            "iterations",
            "hash",
            "length",
        ],
        "require_any": [],
    },
    # KDF implementations outside WebCrypto. Keywords come only from the specs and reference argument names.
    #   scrypt : RFC 7914, Node.js crypto.scrypt, Web3 Secret Storage kdfparams{n, r, p, dklen, salt}
    #   pbkdf2 : RFC 8018, Node.js crypto.pbkdf2, Web3 Secret Storage kdfparams{c, dklen, prf, salt}
    #   argon2 : RFC 9106 Argon2(P, S, parallelism p, tag length T, memory m, passes t)
    "key_derivation_scrypt": {
        "require_all": [("scrypt", "Scrypt", "SCRYPT")],
        "require_any": ["salt", "N", "dkLen", "dklen", "keylen", "kdfparams"],
    },
    "key_derivation_pbkdf2": {
        "require_all": [("pbkdf2", "Pbkdf2", "PBKDF2")],
        "require_any": ["salt", "iterations", "dkLen", "dklen", "keylen", "digest"],
    },
    "key_derivation_argon2": {
        "require_all": [("argon2", "Argon2", "ARGON2")],
        "require_any": ["salt", "parallelism"],
    },
}


GROUP_COLORS = {
    "key_derivation": "#e67e22",
}

# Keywords for tagging nodes reached during BFS
ROLE_KEYWORDS = {
    "storage": {
        # Platform storage API names only: chrome.storage and Web Storage.
        "require_any": [
            "chrome.storage", "storage.local", "storage.session",
            "local.get", "session.get",
            "getItem",
        ],
    },
    "decrypt": {
        "require_any": [
            "crypto.subtle.decrypt",
            "subtle.decrypt",
            "subtle.unwrapKey",
            "createDecipheriv",
            "createDecipher",
        ],
    },
    "plaintext": {
        # Spec terms: BIP-39 mnemonic, passphrase, BIP-32 master key, private key.
        "require_any": [
            "mnemonic", "passphrase",
            "privateKey", "private_key",
            "masterKey", "master_key",
        ],
    },
}

ROLE_COLORS = {
    "storage":   "#2980b9",
    "decrypt":   "#e74c3c",
    "plaintext": "#8e44ad",
}


def identify_target_functions(jelly, sources):
    """Seed candidates matching KEYWORD_GROUPS, as {fid: {loc, loc_str, matched}}."""
    functions = jelly.get("functions", {})
    total = len(functions)
    results = {}
    print(f"    [*] matching keywords in {total:,} functions...")

    for i, (fid, loc_str) in enumerate(functions.items()):
        if i % 10000 == 0:
            print(f"        {i:,} / {total:,}")
        loc = parse_func_location(loc_str)
        if not loc or loc["file_idx"] not in sources:
            continue
        lines = sources[loc["file_idx"]]["lines"]
        if loc["start_row"] == loc["end_row"]:
            # Single-line function: search within the range instead of slicing a huge bundle line.
            row = loc["start_row"] - 1
            if row >= len(lines):
                continue
            line = lines[row]
            col_s = max(0, loc["start_col"] - 1)
            col_e = min(len(line), loc["end_col"])

            def contains(kw, _l=line, _s=col_s, _e=col_e):
                return _l.find(kw, _s, _e) != -1
        else:
            span = _extract_func_span(lines, loc)

            def contains(kw, _sp=span):
                return kw in _sp

        def has(kw, _c=contains):
            return any(_c(k) for k in kw) if isinstance(kw, tuple) else _c(kw)

        matched = {}
        for group, cond in KEYWORD_GROUPS.items():
            req_all = cond.get("require_all", [])
            req_any = cond.get("require_any", [])
            if req_all and not all(has(kw) for kw in req_all):
                continue
            if req_any and not any(has(kw) for kw in req_any):
                continue
            flat = [k for kw in req_all + req_any for k in (kw if isinstance(kw, tuple) else (kw,))]
            matched[group] = [k for k in flat if contains(k)]

        if matched:
            results[fid] = {"loc": loc, "loc_str": loc_str, "matched": matched}
    return results


# Standard decrypt primitives: WebCrypto (subtle), Node crypto (createDecipher*),
# NaCl secretbox (libsodium, tweetnacl, XSalsa20-Poly1305).
DECRYPT_PRIMS = (
    "crypto.subtle.decrypt", "subtle.decrypt", "subtle.unwrapKey",
    "createDecipheriv", "createDecipher",
    "secretbox.open", "crypto_secretbox_open", "secretbox_open",
)


def classify_role(fid, jelly, sources):
    loc_str = jelly.get("functions", {}).get(fid, "")
    src_raw = get_source(loc_str, sources)
    if not src_raw:
        return None

    # A decrypt primitive wins over storage or plaintext hints.
    if any(kw in src_raw for kw in DECRYPT_PRIMS):
        return "decrypt"

    for role, cond in ROLE_KEYWORDS.items():
        if any(kw in src_raw for kw in cond.get("require_any", [])):
            return role

    # A plain decrypt( call (wrapper) counts only when there are no storage or plaintext hints.
    if "decrypt(" in src_raw:
        return "decrypt"
    return None


def classify_role_flags(source):
    """All role flags visible in source, for display and search. Unlike classify_role, not exclusive."""
    src = source or ""
    flags = []
    if any(kw in src for kw in ROLE_KEYWORDS["storage"]["require_any"]):
        flags.append("storage")
    if any(kw in src for kw in DECRYPT_PRIMS):
        flags.append("decrypt")
    elif "decrypt(" in src:
        flags.append("decrypt_call")
    if any(kw in src for kw in ROLE_KEYWORDS["plaintext"]["require_any"]):
        flags.append("plaintext")
    return flags


def build_graph(jelly):
    callee_of = defaultdict(set)
    caller_of = defaultdict(set)
    for edge in jelly.get("fun2fun", []):
        if len(edge) < 2:
            continue
        caller, callee = str(edge[0]), str(edge[1])
        callee_of[caller].add(callee)
        caller_of[callee].add(caller)
    return callee_of, caller_of


_semantic_score_cache = {}


def _semantic_neighbor_score(fid, jelly, sources):
    """Neighbor priority: number of stages with visible hints (vault load, KDF, decrypt, plaintext parse). Unweighted."""
    if fid in _semantic_score_cache:
        return _semantic_score_cache[fid]

    source = get_source(jelly.get("functions", {}).get(fid, ""), sources)
    lower = source.lower()
    stages = (
        "storage" in lower and (".get(" in source or "getItem" in source),
        any(t in lower for t in ("derivekey", "derivebits", "pbkdf2", "scrypt", "argon2")),
        "decrypt(" in source or any(p in source for p in DECRYPT_PRIMS),
        any(t in lower for t in ("json.parse", "textdecoder", "mnemonic", "privatekey", "password")),
    )
    score = sum(stages)
    _semantic_score_cache[fid] = score
    return score


def _rank_neighbors(fids, jelly, sources, limit):
    ranked = sorted(set(fids), key=lambda fid: (-_semantic_neighbor_score(fid, jelly, sources), int(fid)))
    return ranked[:limit]


def bfs_subgraph(seeds, callee_of, caller_of, jelly, sources, max_neighbors=5, max_depth=4):
    """Expand from seeds to callers and callees, up to max_neighbors per direction and max_depth hops."""
    visited = set(seeds)
    edges = set()
    roles = {}
    classified = set()   # includes nodes with no role, so they aren't reclassified

    def remember_role(fid):
        if fid in seeds or fid in classified:
            return
        classified.add(fid)
        role = classify_role(fid, jelly, sources)
        if role:
            roles[fid] = role

    queue = deque((fid, 0) for fid in seeds)
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue

        neighbors = [(caller, node, caller)
                     for caller in _rank_neighbors(caller_of.get(node, []), jelly, sources, max_neighbors)]
        neighbors += [(node, callee, callee)
                      for callee in _rank_neighbors(callee_of.get(node, []), jelly, sources, max_neighbors)]

        for caller, callee, nb in neighbors:
            edges.add((caller, callee))
            if nb in visited:
                continue
            visited.add(nb)
            remember_role(nb)
            queue.append((nb, depth + 1))

    return visited, edges, roles


def keep_connected_graph(nodes, edges, roles, seeds=None):
    """Drop nodes (and their roles) with no edges. Seeds are kept."""
    seeds = set(seeds or [])
    connected = {fid for edge in edges for fid in edge}
    kept_nodes = {n for n in nodes if n in connected or n in seeds}
    kept_edges = {
        (caller, callee)
        for caller, callee in edges
        if caller in kept_nodes and callee in kept_nodes
    }
    kept_roles = {fid: role for fid, role in roles.items() if fid in kept_nodes}
    return kept_nodes, kept_edges, kept_roles


def keep_seed_connected_graph(seeds, nodes, edges, roles):
    """Keep only the components connected to a seed, ignoring direction."""
    node_set = set(nodes)
    adjacent = defaultdict(list)
    for caller, callee in edges:
        if caller in node_set and callee in node_set:
            adjacent[caller].append(callee)
            adjacent[callee].append(caller)

    reachable = set(seeds) & node_set
    queue = deque(reachable)
    while queue:
        node = queue.popleft()
        for nb in adjacent.get(node, []):
            if nb not in reachable:
                reachable.add(nb)
                queue.append(nb)

    kept_edges = {
        (caller, callee)
        for caller, callee in edges
        if caller in reachable and callee in reachable
    }
    kept_roles = {fid: role for fid, role in roles.items() if fid in reachable}
    return reachable, kept_edges, kept_roles


def select_display_graph(seeds, analysis_nodes, analysis_edges, analysis_roles):
    """Graph shown in the report, HTML and JSON."""
    nodes, edges, roles = keep_connected_graph(analysis_nodes, analysis_edges, analysis_roles, seeds=seeds)
    return keep_seed_connected_graph(seeds, nodes, edges, roles)
