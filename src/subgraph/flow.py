"""복호화 후보별 흐름 요약: 역할 충족, 암호 파라미터, 라이브러리 표시."""

import os
import re
from collections import defaultdict, deque

from .recipe import (
    _KDF_NAME_RE,
    _MAX_RECIPE_SOURCE_LEN,
    _RUNTIME_PARAM_RE,
    DELEGATION_MAX_HOPS,
    extract_crypto_recipe,
    extract_params_from_source,
    resolve_freevar_kdf_params,
    resolve_freevar_recipe,
    resolve_static_prop_kdf_params,
    trace_decrypted_inputs,
)
from .roles import DECRYPT_PRIMS
from .sources import _build_function_range_index, format_location, get_source
from .trace import _IDENT_RE

# DV_LANG=en 이면 decrypt_output 체인 설명만 영어로 쓴다. 기본은 한국어.
_DV_EN = os.environ.get("DV_LANG", "").lower() == "en"


# traced 인자에서 vault 컨테이너의 출처 식을 찾는다. 플랫폼 API 와 직렬화 형식만 보고
# 지갑별 이름 목록은 두지 않는다.
_VAULT_SOURCE_PATS = [
    (re.compile(r'storage\.(?:local|session|sync)\.(?:get|getItem)\([^)]{0,60}\)'), "browser-storage"),
    (re.compile(r'JSON\.parse\([^)]{0,40}\)'), "parsed-json"),
]


def _cipher_mode(name):
    """cipher 이름을 운용 방식(모드) 하나로 정규화한다. 키 길이 차이(aes-128/256)는 같은 모드로 본다."""
    n = str(name).lower()
    if "xsalsa" in n or "secretbox" in n:
        return "xsalsa20-poly1305"
    if "chacha" in n:
        return "chacha20-poly1305"
    m = re.search(r"(gcm|ctr|cbc|ccm|ocb|ofb|cfb|ecb)", n)
    return m.group(1) if m else n


# 한 후보에서 서로 다른 모드가 이만큼 보이면 범용 라이브러리(lowlevel_library)로 본다.
# vault 레코드는 cipher 를 하나로 정하므로(V3 keystore 의 crypto.cipher, browser-passworder 의 AES-GCM)
# 여러 모드를 다루는 코드는 모드 디스패치 테이블이다.
CIPHER_CATALOG_MIN_MODES = 2


# V3 keystore 필드 경로. 번들마다 슬래시·점 표기가 달라 둘 다 받는다.
_KS_FIELD_RE = re.compile(r'(?:^|[^\w])crypto[/.](?:ciphertext|cipherparams|cipher|kdfparams|kdf|mac)')


def extract_vault_source(traced):
    """노드 traced({arg: [producer...]}) 에서 vault 컨테이너 출처 식 (label, 식) 목록을 뽑는다."""
    out = []
    seen = set()
    for prods in (traced or {}).values():
        for pr in prods:
            val = pr.get("value", "") or ""
            for rx, label in _VAULT_SOURCE_PATS:
                m = rx.search(val)
                if m:
                    key = (label, m.group(0))
                    if key not in seen:
                        seen.add(key)
                        out.append((label, m.group(0)))
    return out


LLM_EVIDENCE_PATTERNS = {
    "storage_access": [
        "storage", "getItem", "setItem", "localStorage", "sessionStorage",
        "chrome.storage", "indexedDB",
    ],
    "key_derivation": [
        "PBKDF2", "deriveKey", "deriveBits", "scrypt", "hkdf",
        "importKey",
    ],
    "encryption": [
        "encrypt", "subtle.encrypt",
    ],
    "decryption": [
        "decrypt", "subtle.decrypt", "unwrapKey",
    ],
    "encoding_or_parsing": [
        "JSON.parse", "JSON.stringify", "base64", "utf-8", "TextEncoder",
        "TextDecoder",
    ],
    "secret_material": [
        "password", "passphrase", "privateKey", "secret", "mnemonic",
        "seedPhrase", "token",
    ],
}


def collect_evidence(source, max_hits_per_group=6):
    """소스에 보이는 LLM_EVIDENCE_PATTERNS 키워드. 소문자 키워드는 대소문자를 가리지 않는다."""
    source = source or ""
    evidence = {}
    lower_source = source.lower()
    for group, keywords in LLM_EVIDENCE_PATTERNS.items():
        hits = [kw for kw in keywords if kw in (lower_source if kw.islower() else source)]
        if hits:
            evidence[group] = hits[:max_hits_per_group]
    return evidence


def build_flow_story(storage_nodes, key_nodes, decrypt_nodes, roles):
    """찾은 역할로 흐름 힌트 문장을 만든다."""
    role_values = set(roles.values())
    story = []
    if storage_nodes:
        story.append("Load encrypted vault data or related key material from storage.")
    if key_nodes:
        story.append("Derive or hash password-based key material.")
    if decrypt_nodes:
        story.append("Decrypt the protected payload.")
    if "plaintext" in role_values:
        story.append("Parse, decode, or consume the resulting plaintext-like material.")
    if not story:
        story.append("Follow the retained call paths and use node evidence to infer the data flow.")
    return story


# 경계 래퍼: 본문이 `return a.b.c(받은 인자 그대로)` 뿐인 함수. 구현이 번들 밖(WASM·런타임 API)이면
# 실제 API 이름은 이 마지막 JS 프레임에만 보인다.
_FWD_WRAPPER_RE = re.compile(
    r'\s*(?:static\s+)?(?:async\s+)?(?:function\b\s*\*?\s*)?(?:' + r'[A-Za-z_$][\w$]*' + r')?\s*'
    r'\(([^()]*)\)\s*\{\s*return\s+'
    r'((?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\(([^()]*)\)\s*;?\s*\}')
_FWD_TRAIL_TOL = 2   # get_source 가 함수 끝 뒤 글자를 하나 더 붙여 줄 때가 있어 허용하는 꼬리 길이


def forwarding_wrapper_target(src):
    """src 가 경계 래퍼면 호출 대상 식, 아니면 None."""
    m = _FWD_WRAPPER_RE.match(src or "")
    if not m or len((src or "").rstrip()) - m.end() > _FWD_TRAIL_TOL:
        return None
    params = [p.strip() for p in m.group(1).split(",") if p.strip()]
    args = [a.strip() for a in m.group(3).split(",") if a.strip()]
    if params != args or not all(_IDENT_RE.fullmatch(p) for p in params):
        return None
    return m.group(2)


def _operation_features(src):
    """언어·API 수준의 동작 특징(지갑별 이름은 쓰지 않는다)."""
    lower = src.lower()
    storage_context = any(token in lower for token in (
        "storage", "indexeddb", "localstorage", "sessionstorage", "vault"
    ))
    read = storage_context and any(token in src for token in (
        ".get(", "getItem(", ".getAll(", ".openCursor("
    ))
    write = storage_context and any(token in src for token in (
        ".set(", "setItem(", ".put(", ".add("
    ))
    decrypt = any(token in src for token in (
        ".decrypt(", "subtle.decrypt(", "unwrapKey(",
        "secretbox.open(", "crypto_secretbox_open",
    ))
    encrypt = any(token in src for token in (
        ".encrypt(", "subtle.encrypt(", "wrapKey("
    ))
    kdf = any(token in lower for token in (
        "pbkdf2", "derivekey", "derivebits", "scrypt", "argon2", "hkdf"
    ))
    consume = any(token in src for token in (
        "JSON.parse(", "TextDecoder", "deserialize", "decode("
    ))
    credential = any(token in lower for token in (
        "password", "passphrase", "credential", "pin"
    ))
    encrypted_input = any(token in lower for token in (
        "ciphertext", "encrypted", "cipherparams", "nonce", "iv"
    ))
    integrity = any(token in lower for token in (
        "mac", "tag", "digest", "checksum", "authenticate", "timingsafeequal"
    ))
    material_transform = any(token in src for token in (
        ".slice(", ".subarray(", "Buffer.from(", "Uint8Array(", "TextEncoder"
    ))
    plaintext_hint = any(token in lower for token in (
        "mnemonic", "privatekey", "private_key"
    ))
    return {
        "read": read,
        "write": write,
        "decrypt": decrypt,
        "encrypt": encrypt,
        "kdf": kdf,
        "consume": consume,
        "credential": credential,
        "encrypted_input": encrypted_input,
        "integrity": integrity,
        "material_transform": material_transform,
        "plaintext_hint": plaintext_hint,
        "broad_wrapper": len(src) > 2000,
    }


def _library_flags(crypto_parameters):
    """(JSON_wallet, lowlevel_library). 표시만 하고 후보와 순서는 그대로 둔다.
    V3 keystore 필드를 읽는 코드는 외부 keystore 파일 가져오기 코덱이다(설치 vault 아님)."""
    json_wallet = any(
        _KS_FIELD_RE.search(str(cp.get("value", ""))) for cp in crypto_parameters
    )
    cipher_vals = {
        str(cp.get("value")).lower() for cp in crypto_parameters
        if cp.get("provenance") == "cipher"
    }
    lowlevel_library = len({_cipher_mode(c) for c in cipher_vals}) >= CIPHER_CATALOG_MIN_MODES
    return json_wallet, lowlevel_library


def _id_pair_key(edge):
    return int(edge[0]), int(edge[1])


class _FlowContext:
    """build_flow_summary 의 공유 상태: 서브그래프 인접 목록과 노드별 캐시."""

    def __init__(self, target_funcs, nodes, edges, roles, jelly, sources, param_map, callee_of_full):
        self.target_funcs = target_funcs
        self.roles = roles
        self.jelly = jelly
        self.sources = sources
        self.param_map = param_map
        self.node_set = set(nodes)
        self.adjacency = defaultdict(list)
        self.directed_edges = set(edges)
        # 집합 순회 순서는 해시 시드에 따라 바뀌므로 id 순으로 인접 목록을 만들어 경로 선택을 고정한다.
        for caller, callee in sorted(edges, key=_id_pair_key):
            self.adjacency[caller].append(callee)
            self.adjacency[callee].append(caller)
        self._src_cache = {}
        self._node_info_cache = {}
        self._op_features_cache = {}
        self._freevar_range_index = _build_function_range_index(jelly)
        self._freevar_cache = {}
        self._node_params_cache = {}   # 같은 노드가 여러 후보에 나온다
        self._chain_cache = {}
        self._all_chains = None
        self._full_callees = callee_of_full or {}
        self.storage_nodes = []

    # ── 노드 단위 ──

    def source_of(self, fid):
        if fid not in self._src_cache:
            self._src_cache[fid] = get_source(self.jelly.get("functions", {}).get(fid, ""), self.sources)
        return self._src_cache[fid]

    def node_info(self, fid):
        if fid in self._node_info_cache:
            return self._node_info_cache[fid]
        loc_str = self.jelly.get("functions", {}).get(fid, "")
        source = self.source_of(fid)
        pinfo = self.param_map.get(fid, {})
        info = {
            "id": fid,
            "file": format_location(loc_str, self.jelly.get("files", [])),
            "role": self.roles.get(fid, "key_derivation" if fid in self.target_funcs else ""),
            "params": pinfo.get("params", {}),
            "traced": pinfo.get("traced", {}),
            "evidence": collect_evidence(source),
            "source_preview": source[:500],
        }
        self._node_info_cache[fid] = info
        return info

    def func_span(self, fid):
        return len(self.source_of(fid))

    def operation_features(self, fid):
        if fid not in self._op_features_cache:
            self._op_features_cache[fid] = _operation_features(self.source_of(fid))
        return self._op_features_cache[fid]

    def crypto_feature(self, fid):
        f = self.operation_features(fid)
        return f["kdf"] or f["decrypt"] or f["encrypt"] or f["integrity"]

    def extract_node_crypto_params(self, fid):
        cached = self._node_params_cache.get(fid)
        if cached is not None:
            return cached
        jelly, sources = self.jelly, self.sources
        src = self.source_of(fid)
        # 거대 모듈 래퍼에서는 한 글자 속성 등이 파라미터로 잘못 잡혀 일부 추출을 건너뛴다
        huge = len(src) > _MAX_RECIPE_SOURCE_LEN
        items = []
        if not huge:
            items += [(name, "literal", value, fid) for name, value in extract_params_from_source(src).items()]
        items += [(it["name"], it["provenance"], it["value"], fid) for it in extract_crypto_recipe(src)
                  if not (huge and it["name"] == "byte_length")]
        if any(p in src for p in DECRYPT_PRIMS):
            items += [(*r, fid) for r in resolve_freevar_recipe(
                fid, src, jelly, sources, self._freevar_range_index, self._freevar_cache)]
        if not huge:
            if _KDF_NAME_RE.search(src) or "deriveKey" in src or "deriveBits" in src:
                items += [(*r, fid) for r in resolve_freevar_kdf_params(
                    fid, src, jelly, sources, self._freevar_range_index, self._freevar_cache)]
            items += [(*r, fid) for r in resolve_static_prop_kdf_params(fid, src, jelly, sources)]
            items += [(m.group(1), "runtime", m.group(0), fid) for m in _RUNTIME_PARAM_RE.finditer(src)]
        self._node_params_cache[fid] = items
        return items

    # ── 경로 탐색 ──

    def path_edges(self, path):
        out = []
        for a, b in zip(path, path[1:]):
            if (a, b) in self.directed_edges:
                out.append((a, b))
            elif (b, a) in self.directed_edges:
                out.append((b, a))
        return out

    def _directed_path(self, start, target):
        if start == target:
            return [start]
        queue = deque([start])
        prev = {start: None}
        while queue:
            current = queue.popleft()
            for nxt in self.adjacency.get(current, []):
                if (current, nxt) not in self.directed_edges or nxt in prev:
                    continue
                prev[nxt] = current
                if nxt == target:
                    path = [nxt]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])
                    return list(reversed(path))
                queue.append(nxt)
        return []

    def nearest_path(self, starts, target, max_len=7):
        """starts 중 하나에서 target 까지 호출 방향으로 가는 가장 짧은 경로(max_len 이하).
        방향을 무시하면 공유 래퍼를 거쳐 무관한 암호 코드가 한 흐름으로 묶인다."""
        best = []
        for start in starts:
            candidate = self._directed_path(start, target)
            if candidate and len(candidate) <= max_len and (
                not best or len(candidate) < len(best)
            ):
                best = candidate
        return best

    def delegation_paths(self, start):
        """start 에서 호출 방향으로 DELEGATION_MAX_HOPS 홉 안의 저장소·KDF·복호화 노드까지 가장 짧은 경로들."""
        prev = {start: None}
        frontier = [start]
        out = []
        for _ in range(DELEGATION_MAX_HOPS):
            nxt = []
            for cur in frontier:
                for nb in sorted(self.adjacency.get(cur, []), key=int):
                    if (cur, nb) not in self.directed_edges or nb in prev:
                        continue
                    prev[nb] = cur
                    nxt.append(nb)
                    f = self.operation_features(nb)
                    if nb in self.target_funcs or self.roles.get(nb) in ("storage", "decrypt") \
                            or f["read"] or f["kdf"] or f["decrypt"]:
                        path = [nb]
                        while prev[path[-1]] is not None:
                            path.append(prev[path[-1]])
                        out.append(list(reversed(path)))
            frontier = nxt
        return out

    def dataflow_closure(self, base_nodes, max_rounds=2):
        """후보를 서브그래프 안에서 넓힌다: 인자 값의 생산자와, 같은 호출자가 부르는 암호 관련 형제."""
        closure = set(base_nodes)
        for _ in range(max_rounds):
            added = set()
            for fid in list(closure):
                traced = (self.param_map.get(fid, {}) or {}).get("traced", {}) or {}
                for records in traced.values():
                    for rec in records:
                        producer = rec.get("from")
                        if producer and producer in self.node_set and producer not in closure:
                            added.add(producer)
                for orchestrator in self.adjacency.get(fid, []):
                    if (orchestrator, fid) not in self.directed_edges:
                        continue
                    for sibling in self.adjacency.get(orchestrator, []):
                        if (orchestrator, sibling) in self.directed_edges and sibling in self.node_set \
                                and sibling not in closure and self.crypto_feature(sibling):
                            added.add(sibling)
            if not added:
                break
            closure |= added
        return closure

    def all_chains(self):
        """서브그래프의 복호화 노드별 키 체인 [(변수, 호출 이름, 경로)]. 한 번만 계산한다."""
        if self._all_chains is None:
            self._all_chains = {}
            decrypts = (x for x, r in self.roles.items() if r == "decrypt" and x in self.node_set)
            for f in sorted(decrypts, key=int):
                lst = trace_decrypted_inputs(f, self.jelly, self.sources, self._full_callees, self._chain_cache)
                if lst:
                    self._all_chains[f] = lst
        return self._all_chains

    def boundary_wrappers(self, base_nodes):
        """base_nodes 가 부르는 경계 래퍼 가운데 전체 호출 그래프에서 피호출자가 없는 것."""
        out = set()
        for fid in sorted(base_nodes, key=int):
            for callee in self.adjacency.get(fid, []):
                if callee in base_nodes or callee in out or callee not in self.node_set \
                        or (fid, callee) not in self.directed_edges or self._full_callees.get(callee):
                    continue
                if forwarding_wrapper_target(self.source_of(callee)):
                    out.add(callee)
        return out

    # ── 후보 구성 ──

    def candidate_roles(self, candidate_nodes):
        features = [self.operation_features(fid) for fid in candidate_nodes]
        return {
            "encrypted_source": any(f["read"] or f["encrypted_input"] for f in features),
            "credential_source": any(f["credential"] for f in features),
            "key_derivation": any(f["kdf"] for f in features),
            "key_material_transform": any(f["material_transform"] for f in features),
            "integrity_or_authentication": any(f["integrity"] for f in features),
            "decryption": any(f["decrypt"] for f in features),
            "plaintext_decoding": any(f["consume"] for f in features),
            "target_plaintext_consumer": any(f["plaintext_hint"] for f in features),
        }

    def recipe_parameters(self, candidate_nodes):
        """후보 노드들의 암호 파라미터를 (name, provenance, value) 마다 하나씩 모은다."""
        found = {}
        # 처음 나온 노드가 from_func 가 되므로 id 순으로 돈다
        for fid in sorted(candidate_nodes, key=int):
            for name, prov, val, ff in self.extract_node_crypto_params(fid):
                found.setdefault((name, prov, str(val)),
                                 {"name": name, "provenance": prov, "value": val, "from_func": ff})

        return sorted(found.values(), key=lambda p: (p["provenance"], p["name"]))

    def _gather_candidate(self, decrypt_fid):
        """복호화 노드 주변의 생산자·소비자 경로를 모은다. (노드 집합, 경로, 키 체인 기록)."""
        candidate_nodes = {decrypt_fid}
        paths = []

        # 직접 호출자는 범용 암호 함수에 넘기는 실제 인자를 가진다
        direct_callers = sorted(
            (fid for fid in self.adjacency.get(decrypt_fid, []) if (fid, decrypt_fid) in self.directed_edges),
            key=int,
        )
        for caller in direct_callers:
            candidate_nodes.add(caller)
            paths.append([caller, decrypt_fid])

        storage_path = self.nearest_path(self.storage_nodes, decrypt_fid)
        if storage_path:
            paths.append(storage_path)
            candidate_nodes.update(storage_path)

        # 콜백·래퍼로 저장소 읽기·KDF·복호화를 맡기는 경우
        for path in self.delegation_paths(decrypt_fid):
            paths.append(path)
            candidate_nodes.update(path)

        # 다단계 vault: 앞 단계 복호화의 평문을 이 단계의 키로 쓴다
        chain_recs = [(decrypt_fid, var, name, path)
                      for var, name, path in self.all_chains().get(decrypt_fid, [])]
        for f, _, _, path in chain_recs:
            p = [f] + path
            paths.append(p)
            candidate_nodes.update(x for x in p if x in self.node_set)
        return candidate_nodes, paths, chain_recs

    def _candidate_edges(self, paths, candidate_nodes):
        candidate_edge_set = set()
        for path in paths:
            candidate_edge_set.update(self.path_edges(path))
        for caller, callee in self.directed_edges:
            if caller in candidate_nodes and callee in candidate_nodes:
                candidate_edge_set.add((caller, callee))
        return candidate_edge_set

    def _crypto_parameters(self, core_nodes, chain_recs):
        """레시피 파라미터에 vault 출처 식과 키 체인(decrypt_output) 기록을 덧붙인다."""
        crypto_parameters = self.recipe_parameters(core_nodes)
        vs_seen = set()
        for fid in sorted(core_nodes, key=int):
            traced = (self.param_map.get(fid, {}) or {}).get("traced", {})
            for label, expr in extract_vault_source(traced):
                if (label, expr) in vs_seen:
                    continue
                vs_seen.add((label, expr))
                crypto_parameters.append({
                    "name": "vault_source", "provenance": "vault_source",
                    "value": expr, "detail": label, "from_func": fid,
                })
        for f, var, name, path in chain_recs:
            tail = (f" (value {var} is the decryption output of {path[-1]})" if _DV_EN
                    else f" (값 {var} 는 {path[-1]} 의 복호화 출력)")
            crypto_parameters.append({
                "name": var, "provenance": "decrypt_output",
                "value": f"{f}: {var} = {name}() → " + " → ".join(path) + tail,
                "from_func": path[-1],
            })
        return crypto_parameters

    def build_decrypt_candidate(self, decrypt_fid, index):
        """복호화 노드 하나를 둘러싼 생산자·소비자를 모아 후보를 만든다."""
        candidate_nodes, paths, chain_recs = self._gather_candidate(decrypt_fid)
        candidate_nodes = self.dataflow_closure(candidate_nodes)

        # 경계 래퍼는 증거로만 싣는다. 역할·파라미터·순위는 래퍼를 빼고 계산한다.
        core_nodes = set(candidate_nodes)
        candidate_nodes = core_nodes | self.boundary_wrappers(core_nodes)
        candidate_edge_set = self._candidate_edges(paths, candidate_nodes)

        coverage = self.candidate_roles(core_nodes)
        missing = [name for name, present in coverage.items() if not present]
        # 제시 순서에만 쓴다
        evidence_score = sum(map(bool, coverage.values()))
        crypto_parameters = self._crypto_parameters(core_nodes, chain_recs)
        status = "COMPLETE" if not missing else ("PARTIAL" if coverage["decryption"] else "INSUFFICIENT")
        json_wallet, lowlevel_library = _library_flags(crypto_parameters)

        ordered_nodes = sorted(candidate_nodes, key=int)
        return {
            "candidate_id": f"decrypt_candidate_{index}",
            "decrypt_function_id": decrypt_fid,
            "decrypt_span": self.func_span(decrypt_fid),
            "status": status,
            "JSON_wallet": json_wallet,
            "lowlevel_library": lowlevel_library,
            "library_codec": json_wallet or lowlevel_library,
            "evidence_score": evidence_score,
            "crypto_parameters": crypto_parameters,
            "role_coverage": coverage,
            "missing_roles": missing,
            "node_ids": ordered_nodes,
            "nodes": [self.node_info(fid) for fid in ordered_nodes],
            "edges": [
                {"caller": caller, "callee": callee}
                for caller, callee in sorted(candidate_edge_set, key=_id_pair_key)
            ],
            "paths": paths,
        }

    def ranked_candidates(self, decrypt_nodes):
        """복호화 노드별 후보. rank 는 제시 순서일 뿐이다: 역할 충족 수, 짧은 함수, id 순.
        라이브러리 표시는 쓰지 않는다."""
        decrypt_candidates = [
            self.build_decrypt_candidate(fid, index)
            for index, fid in enumerate(decrypt_nodes, 1)
        ]
        decrypt_candidates.sort(
            key=lambda candidate: (
                -candidate["evidence_score"],
                self.func_span(candidate["decrypt_function_id"]),
                int(candidate["decrypt_function_id"]),
            )
        )
        for index, candidate in enumerate(decrypt_candidates, 1):
            candidate["rank"] = index
        return decrypt_candidates


def build_flow_summary(target_funcs, nodes, edges, roles, jelly, sources, param_map=None, callee_of_full=None):
    """복호화 노드마다 후보를 만들고 데이터 흐름 역할의 충족 여부와 파라미터 증거를 붙인다."""
    ctx = _FlowContext(target_funcs, nodes, edges, roles, jelly, sources, param_map or {}, callee_of_full)
    node_set = ctx.node_set

    storage_nodes = sorted(
        (fid for fid, role in roles.items() if role == "storage" and fid in node_set), key=int)
    decrypt_nodes = sorted(
        (fid for fid, role in roles.items() if role == "decrypt" and fid in node_set), key=int)
    key_nodes = sorted((fid for fid in target_funcs if fid in node_set), key=int)
    ctx.storage_nodes = storage_nodes

    decrypt_candidates = ctx.ranked_candidates(decrypt_nodes)

    main_nodes = set(key_nodes + decrypt_nodes)
    main_nodes.update(fid for candidate in decrypt_candidates for fid in candidate["node_ids"])
    main_edges = {
        (edge["caller"], edge["callee"])
        for candidate in decrypt_candidates
        for edge in candidate["edges"]
    }

    return {
        "story": build_flow_story(storage_nodes, key_nodes, decrypt_nodes, roles),
        "storage_entrypoints": [ctx.node_info(fid) for fid in storage_nodes],
        "decrypt_candidates": decrypt_candidates,
        "main_node_ids": sorted(main_nodes, key=int),
        "main_edges": [
            {"caller": c, "callee": e}
            for c, e in sorted(main_edges, key=_id_pair_key)
        ],
        "key_derivation": [ctx.node_info(fid) for fid in key_nodes],
        "decrypt": [ctx.node_info(fid) for fid in decrypt_nodes],
        "edge_count": len(edges),
        "node_count": len(nodes),
    }
