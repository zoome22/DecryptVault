"""seed 키워드 매칭, 노드 역할 분류, 호출 그래프 구성과 BFS 서브그래프."""

from collections import defaultdict, deque

from .sources import _extract_func_span, get_source, parse_func_location

# require_all 의 튜플 항목은 '이 가운데 하나'를 뜻한다(API 별칭, 표기 대소문자).
KEYWORD_GROUPS = {
    "key_derivation": {
        # WebCrypto: 비밀번호를 importKey 로 올린 뒤 PBKDF2 로 키(deriveKey) 또는 비트(deriveBits)를 유도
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
    # WebCrypto 밖의 KDF 구현체. 키워드는 표준 문서와 표준 구현의 인자 이름에서만 가져온다.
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

# BFS 중 만난 노드에 역할을 붙이는 키워드
ROLE_KEYWORDS = {
    "storage": {
        # 플랫폼 저장소 API 이름만: Chrome 확장 저장소와 Web Storage.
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
        # 표준 문서의 용어: BIP-39 mnemonic, passphrase, BIP-32 master key, private key.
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
    """KEYWORD_GROUPS 조건을 만족하는 함수(seed 후보)를 {fid: {loc, loc_str, matched}} 로."""
    functions = jelly.get("functions", {})
    total = len(functions)
    results = {}
    print(f"    [*] {total:,}개 함수 키워드 매칭 중...")

    for i, (fid, loc_str) in enumerate(functions.items()):
        if i % 10000 == 0:
            print(f"        {i:,} / {total:,}")
        loc = parse_func_location(loc_str)
        if not loc or loc["file_idx"] not in sources:
            continue
        lines = sources[loc["file_idx"]]["lines"]
        if loc["start_row"] == loc["end_row"]:
            # 한 줄짜리 함수: 메가라인 번들에서 부분 문자열을 복사하지 않고 범위 안에서 찾는다.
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


# 복호화 프리미티브(표준 API): WebCrypto(subtle) / Node crypto(createDecipher*) /
# NaCl secretbox(libsodium, tweetnacl, XSalsa20-Poly1305).
DECRYPT_PRIMS = (
    "crypto.subtle.decrypt", "subtle.decrypt", "subtle.unwrapKey",
    "createDecipheriv", "createDecipher",
    "secretbox.open", "crypto_secretbox_open", "secretbox_open",
)


def classify_role(fid, jelly, sources):
    """노드 소스로 역할(storage/decrypt/plaintext)을 정한다."""
    loc_str = jelly.get("functions", {}).get(fid, "")
    src_raw = get_source(loc_str, sources)
    if not src_raw:
        return None

    # 복호화 프리미티브가 있으면 저장소, 평문 단서가 함께 있어도 decrypt 로 본다.
    if any(kw in src_raw for kw in DECRYPT_PRIMS):
        return "decrypt"

    for role, cond in ROLE_KEYWORDS.items():
        if any(kw in src_raw for kw in cond.get("require_any", [])):
            return role

    # 일반 decrypt( 호출(래퍼)은 저장소, 평문 단서가 없을 때만 decrypt 로 본다.
    if "decrypt(" in src_raw:
        return "decrypt"
    return None


def classify_role_flags(source):
    """표시와 검색용으로 소스에서 보이는 역할 표시를 모두 돌려준다."""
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
    """이웃 우선순위 점수: 단서가 보이는 복호화 단계(vault 로드, KDF, 복호화, 평문 해석) 수. 가중치 없음."""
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
    """seed 에서 호출자, 피호출자 양방향으로 방향별 max_neighbors 개씩, max_depth 홉까지 넓힌다."""
    visited = set(seeds)
    edges = set()
    roles = {}
    classified = set()   # 역할이 없던 노드도 기억해 다시 분류하지 않는다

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
    """간선에 하나도 걸리지 않은 노드, 역할을 버린다(seed 는 남긴다)."""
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
    """seed 와 (방향 무시하고) 연결된 성분만 남긴다."""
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
    """분석 결과에서 보고서, HTML, JSON 에 보여 줄 그래프를 고른다."""
    nodes, edges, roles = keep_connected_graph(analysis_nodes, analysis_edges, analysis_roles, seeds=seeds)
    return keep_seed_connected_graph(seeds, nodes, edges, roles)
