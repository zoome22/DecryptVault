#!/usr/bin/env python3
"""
jelly_subgraph_v2.py — Jelly 호출 그래프에서 vault 복호화 서브 그래프와 LLM 증거 패키지를 만든다.

절차(논문 3장): KDF 구현체를 seed 로 찾고, Jelly 간선에 번들러·콜백·DI 간선을 보완한 그래프에서
BFS 로 서브 그래프를 만든 뒤, 역할 분류·파라미터 출처 추적으로 복호화 후보를 구성한다.
출력: 서브 그래프 HTML, 전체 JSON, LLM 패키지(JSON).

사용법:
  python jelly_subgraph_v2.py --jelly callgraph.json --src-dir <소스> [--max-neighbors 5 --max-depth 4]
"""

import json
import argparse
import os
import sys
import bisect
import functools
from pathlib import Path
from collections import defaultdict, deque

# 언어 스위치: DV_LANG=en 이면 증거 패키지에 들어가는 사람이 읽는 주석(decrypt_output 체인 설명)을
# 영어로 쓴다. 번역만 — 구조·값·체인(함수 id)·순서는 바꾸지 않는다. 기본은 한국어(과거 실행 재현).
_DV_EN = os.environ.get("DV_LANG", "").lower() == "en"


# require_all 의 튜플 항목은 '이 가운데 하나'를 뜻한다(API 별칭·표기 대소문자).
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
    #   scrypt : RFC 7914 scrypt(P, S, N, r, p, dkLen), Node.js crypto.scrypt(password, salt, keylen,
    #            {N, r, p}), Web3 Secret Storage kdfparams{n, r, p, dklen, salt}
    #   pbkdf2 : RFC 8018 PBKDF2(P, S, c, dkLen), Node.js crypto.pbkdf2(password, salt, iterations,
    #            keylen, digest), Web3 Secret Storage kdfparams{c, dklen, prf, salt}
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

# ── 2차 역할 식별 키워드 (BFS 중 만나면 역할 부여) ──────────────────────────────
ROLE_KEYWORDS = {
    "storage": {          # 시작점: 암호화된 vault 로드
        # 플랫폼 저장소 API 이름만: Chrome 확장 저장소(chrome.storage.local/session 의 get)와
        # Web Storage(getItem).
        "require_any": [
            "chrome.storage", "storage.local", "storage.session",
            "local.get", "session.get",
            "getItem",
        ],
    },
    "decrypt": {          # 중간: 실제 복호화 실행 (WebCrypto / node-crypto)
        "require_any": [
            "crypto.subtle.decrypt",
            "subtle.decrypt",
            "subtle.unwrapKey",
            "createDecipheriv",
            "createDecipher",
        ],
    },
    "plaintext": {        # 끝점: 평문 결과물
        # 표준 문서의 용어: BIP-39 mnemonic·passphrase, BIP-32 master key, 개인키(private key).
        "require_any": [
            "mnemonic", "passphrase",
            "privateKey", "private_key",
            "masterKey", "master_key",
        ],
    },
}

ROLE_COLORS = {
    "storage":   "#2980b9",   # 파랑 다이아몬드
    "decrypt":   "#e74c3c",   # 빨강 원
    "plaintext": "#8e44ad",   # 보라 삼각형
}


# ── 파일 로딩 ─────────────────────────────────────────────────────────────────────

def load_jelly(path):
    print(f"[*] 젤리 JSON 로딩: {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    print(f"    files     : {len(data.get('files', []))}")
    print(f"    functions : {len(data.get('functions', {}))}")
    print(f"    fun2fun   : {len(data.get('fun2fun', []))}")
    return data


import re as _re_patch  # [VERIFY PATCH]
_ASTRAL_RE = _re_patch.compile("[\U00010000-\U0010FFFF]")  # [VERIFY PATCH]


def load_sources(src_dir, file_list):
    src_path = Path(src_dir)
    sources = {}
    for idx, rel_path in enumerate(file_list):
        candidate = src_path / rel_path
        if candidate.exists():
            try:
                text  = candidate.read_text(encoding="utf-8", errors="replace")
                # [VERIFY PATCH] Jelly columns count UTF-16 code units; widen each non-BMP char to two
                # BMP placeholders so Python string offsets line up with Jelly's columns.
                text  = _ASTRAL_RE.sub("��", text)
                lines = text.splitlines()
                is_bundle = any(len(l) > 100000 for l in lines)
                sources[idx] = {"lines": lines, "text": text, "is_bundle": is_bundle}
                print(f"    [ok] [{idx}] {rel_path} ({len(lines)} lines, {'BUNDLE' if is_bundle else 'normal'})")
            except Exception as e:
                print(f"    [!!] [{idx}] {rel_path} 읽기 실패: {e}")
        else:
            print(f"    [--] [{idx}] {rel_path} 파일 없음")
    return sources


def load_inputs(jelly_path, src_dir):
    """Jelly JSON 과 소스를 함께 읽는다(엔진 밖 호출용). 진행 출력은 stderr 로 보내 호출측의
    표준출력(MCP stdio·JSON 출력)을 더럽히지 않는다."""
    import contextlib
    with contextlib.redirect_stdout(sys.stderr):
        data = load_jelly(str(jelly_path))
        return data, load_sources(str(src_dir or "."), data.get("files", []))


# ── 위치 파싱 / 소스 추출 ─────────────────────────────────────────────────────────

@functools.lru_cache(maxsize=131072)
def parse_func_location(loc_str):
    parts = loc_str.split(":")
    if len(parts) != 5:
        return None
    try:
        return {
            "file_idx":  int(parts[0]),
            "start_row": int(parts[1]),
            "start_col": int(parts[2]),
            "end_row":   int(parts[3]),
            "end_col":   int(parts[4]),
        }
    except ValueError:
        return None


def format_location(loc_str, file_list):
    parts = loc_str.split(":")
    if len(parts) < 2:
        return loc_str
    try:
        fidx  = int(parts[0])
        row   = parts[1]
        fname = file_list[fidx] if fidx < len(file_list) else f"file[{fidx}]"
        return f"{fname}:{row}"
    except (ValueError, IndexError):
        return loc_str


def _extract_func_span(lines, loc):
    """함수의 소스를 start_row/col ~ end_row/col 로 잘라낸다(여러 줄에 걸친 함수는 그 줄 전체)."""
    sr = loc["start_row"] - 1
    if sr < 0 or sr >= len(lines):
        return ""
    if loc["start_row"] == loc["end_row"]:
        line = lines[sr]
        return line[max(0, loc["start_col"] - 1):min(len(line), loc["end_col"])]
    er = min(len(lines), loc["end_row"])
    chunk = lines[sr:er]
    if not chunk:
        return ""
    first = chunk[0][max(0, loc["start_col"] - 1):]
    if len(chunk) == 1:
        return first
    last = chunk[-1][:loc["end_col"]]
    return "\n".join([first, *chunk[1:-1], last])


def get_source(loc_str, sources):
    """함수의 정확한 소스코드 반환 (multi-row span 지원; 번들/일반 공통)."""
    loc = parse_func_location(loc_str)
    if not loc:
        return ""
    fidx = loc["file_idx"]
    if fidx not in sources:
        return ""
    return _extract_func_span(sources[fidx]["lines"], loc)


# ── 키워드 매칭 ───────────────────────────────────────────────────────────────────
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
# NaCl secretbox(libsodium·tweetnacl, XSalsa20-Poly1305).
DECRYPT_PRIMS = (
    "crypto.subtle.decrypt", "subtle.decrypt", "subtle.unwrapKey",
    "createDecipheriv", "createDecipher",
    "secretbox.open", "crypto_secretbox_open", "secretbox_open",
)


# ── 2차 역할 분류 ─────────────────────────────────────────────────────────────────

def classify_role(fid, jelly, sources):
    """노드 소스에서 역할(storage/decrypt/plaintext) 분류"""
    loc_str = jelly.get("functions", {}).get(fid, "")
    src_raw = get_source(loc_str, sources)
    if not src_raw:
        return None

    # 복호화 프리미티브가 있으면 저장소·평문 단서가 함께 있어도 decrypt 로 본다.
    if any(kw in src_raw for kw in DECRYPT_PRIMS):
        return "decrypt"

    for role, cond in ROLE_KEYWORDS.items():
        if any(kw in src_raw for kw in cond.get("require_any", [])):
            return role

    # 일반 decrypt( 호출(래퍼)은 저장소·평문 단서가 없을 때만 decrypt 로 본다.
    if "decrypt(" in src_raw:
        return "decrypt"
    return None


def classify_role_flags(source):
    """Return all observed role/evidence flags for display and search."""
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


# ── 그래프 구성 ───────────────────────────────────────────────────────────────────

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

def _semantic_neighbor_score(fid, jelly, sources, direction):
    """이웃 우선순위 점수 = 흔적이 보이는 복호화 단계 수(논문 [표 8]).

    제2장의 vault 복호화 네 단계(vault 로드·KDF·복호화·평문 해석)마다 단서가 있으면 1씩
    더하고, 단계 사이에 가중치를 두지 않는다. 복호화 단서는 역할 분류와 같은 복호화
    키워드([표 9])다. 동점이면 함수 id 순이다(_rank_neighbors). 방향(direction)은 점수에
    쓰지 않는다.
    """
    if fid in _semantic_score_cache:
        return _semantic_score_cache[fid]

    source = get_source(jelly.get("functions", {}).get(fid, ""), sources)
    lower = source.lower()
    stages = (
        "storage" in lower and (".get(" in source or "getItem" in source),                   # vault 로드
        any(t in lower for t in ("derivekey", "derivebits", "pbkdf2", "scrypt", "argon2")),  # KDF
        "decrypt(" in source or any(p in source for p in DECRYPT_PRIMS),                     # 복호화
        any(t in lower for t in ("json.parse", "textdecoder", "mnemonic", "privatekey",
                                 "password")),                                               # 평문 해석
    )
    score = sum(stages)
    _semantic_score_cache[fid] = score
    return score

def _rank_neighbors(fids, jelly, sources, direction, limit):
    ranked = sorted(
        set(fids),
        key=lambda fid: (-_semantic_neighbor_score(fid, jelly, sources, direction), int(fid)),
    )
    return ranked[:limit]


# ── BFS: 역할 노드 찾을 때까지 탐색 ─────────────────────────────────────────────

def bfs_subgraph(seeds, callee_of, caller_of, jelly, sources, max_neighbors=5, max_depth=4):
    """
    Build the relationship graph around key_derivation seeds.

    The graph is intentionally bounded:
    - start from key_derivation seeds
    - walk both callers and callees
    - keep up to max_neighbors in each direction per node
    - continue for max_depth hops
    """
    visited = set(seeds)
    edges = set()
    roles = {}
    classified = set()   # 역할 없음(None)도 기억해 같은 노드를 재분류하지 않는다(출력 불변)

    def remember_role(fid):
        if fid in seeds:
            return None
        if fid not in roles and fid not in classified:
            classified.add(fid)
            role = classify_role(fid, jelly, sources)
            if role:
                roles[fid] = role
        return roles.get(fid)

    for fid in seeds:
        remember_role(fid)

    queue = deque((fid, 0) for fid in seeds)
    while queue:
        node, depth = queue.popleft()
        remember_role(node)
        if depth >= max_depth:
            continue

        neighbors = []
        for caller in _rank_neighbors(
            caller_of.get(node, []), jelly, sources, "caller", max_neighbors
        ):
            neighbors.append((caller, node, caller))
        for callee in _rank_neighbors(
            callee_of.get(node, []), jelly, sources, "callee", max_neighbors
        ):
            neighbors.append((node, callee, callee))

        for caller, callee, nb in neighbors:
            edges.add((caller, callee))
            if nb in visited:
                continue
            visited.add(nb)
            remember_role(nb)
            queue.append((nb, depth + 1))

    return visited, edges, roles


def keep_connected_graph(nodes, edges, roles, seeds=None):
    """Drop nodes/roles that are not present in any retained edge, except seeds."""
    seeds = set(seeds or [])
    connected = set()
    for caller, callee in edges:
        connected.add(caller)
        connected.add(callee)

    kept_nodes = {n for n in nodes if n in connected or n in seeds}
    kept_edges = {
        (caller, callee)
        for caller, callee in edges
        if caller in kept_nodes and callee in kept_nodes
    }
    kept_roles = {
        fid: role
        for fid, role in roles.items()
        if fid in kept_nodes
    }
    return kept_nodes, kept_edges, kept_roles


def keep_seed_connected_graph(seeds, nodes, edges, roles):
    """
    Keep the component connected to seed nodes, ignoring edge direction.
    This preserves both upstream inputs such as storage and downstream consumers.
    """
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
    kept_roles = {
        fid: role
        for fid, role in roles.items()
        if fid in reachable
    }
    return reachable, kept_edges, kept_roles


def select_display_graph(seeds, analysis_nodes, analysis_edges, analysis_roles):
    """Convert broad analysis results into the graph shown in reports/HTML/JSON."""
    connected_nodes, connected_edges, connected_roles = keep_connected_graph(
        analysis_nodes,
        analysis_edges,
        analysis_roles,
        seeds=seeds,
    )
    return keep_seed_connected_graph(
        seeds,
        connected_nodes,
        connected_edges,
        connected_roles,
    )


import os as _os
import re as _re

# 파라미터 추출 정규식 패턴 (표준 파라미터 이름의 리터럴 값)
PARAM_PATTERNS = {
    "iterations": [
        r"iterations[\s]*:[\s]*([\d_e.]+)",
        r'"c"[\s]*:[\s]*([\d]+)',
    ],
    "hash": [
        r'hash[\s]*:[\s]*["\']([^"\']+)["\']',
        r'(SHA-?\d+)',
    ],
    "N": [
        # scrypt 비용 인자는 2 ** 14, 1 << 14 처럼 2의 거듭제곱 식으로 쓰는 일이 흔하다.
        r'\bN\b[\s]*[:=][\s]*(\d+(?:\s*(?:\*\*|<<)\s*\d+)?)',
        r'"n"[\s]*:[\s]*([\d]+)',
    ],
    "r_param": [
        r'\br\b[\s]*[:=][\s]*([\d]+)',
    ],
    "p_param": [
        r'\bp\b[\s]*[:=][\s]*([\d]+)',
    ],
    "dklen": [
        r'dklen[\s]*[:=][\s]*([\d]+)',
        r'length[\s]*:[\s]*([\d]+)',
        r'keylen[\s]*[:=][\s]*([\d]+)',
    ],
    "key_slice": [
        r'\.slice\((\d{2,}),\s*(\d+)\)',   # 최소 10 이상 오프셋
        r'\.subarray\((\d{2,}),\s*(\d+)\)',
    ],
}


_POW_EXPR_RE = _re.compile(r'(\d+)\s*(\*\*|<<)\s*(\d+)')


def _eval_pow_expr(v):
    """'2 ** 12' · '1 << 14' 같은 정수 거듭제곱 식이면 값으로, 아니면 그대로."""
    m = _POW_EXPR_RE.fullmatch(v.strip()) if isinstance(v, str) else None
    if not m:
        return v
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    if b > 64:
        return v
    return str(a ** b if op == "**" else a << b)


def extract_params_from_source(source):
    """소스 스니펫에서 알고리즘 파라미터 정규식으로 추출"""
    result = {}
    for param, patterns in PARAM_PATTERNS.items():
        for pat in patterns:
            m = _re.search(pat, source)
            if m:
                groups = m.groups()
                result[param] = groups if len(groups) > 1 else _eval_pow_expr(groups[0])
                break
    return result


def get_callsite_snippet(callsite_loc, sources):
    """callsite 위치 소스 추출 — 인자 컨텍스트 확보를 위해 앞쪽 200col 포함"""
    loc = parse_func_location(callsite_loc)
    if not loc:
        return "", 0
    fidx = loc["file_idx"]
    if fidx not in sources:
        return "", 0
    src = sources[fidx]
    if src["is_bundle"]:
        row = loc["start_row"] - 1
        if row >= len(src["lines"]):
            return "", 0
        line = src["lines"][row]
        cs = max(0, loc["start_col"] - 200)
        ce = min(len(line), loc["end_col"] + 100)
        return line[cs:ce], cs
    else:
        lines = src["lines"]
        start = max(0, loc["start_row"] - 3)
        end   = min(len(lines), loc["end_row"] + 3)
        return "\n".join(lines[start:end]), 0


def extract_call_args(snippet, call_col_abs, snippet_col_start):
    """
    스니펫에서 함수 호출 인자 추출
    call_col_abs: 전체 라인 기준 호출 시작 col
    snippet_col_start: 스니펫이 잘린 시작 col
    """
    offset = call_col_abs - snippet_col_start
    if offset < 0 or offset >= len(snippet):
        return []
    sub = snippet[offset:]
    open_pos = sub.find("(")
    if open_pos < 0:
        return []

    args = []
    start = open_pos + 1
    stack = ["("]
    quote = None
    escaped = False
    pairs = {")": "(", "]": "[", "}": "{"}
    for pos in range(start, len(sub)):
        ch = sub[pos]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            continue
        if ch in "([{":
            stack.append(ch)
            continue
        if ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return []
            stack.pop()
            if not stack:
                tail = sub[start:pos].strip()
                if tail:
                    args.append(tail)
                return args
            continue
        if ch == "," and len(stack) == 1:
            args.append(sub[start:pos].strip())
            start = pos + 1
    return []


def trace_value(var_name, source, depth=5, decl_search=None):
    """
    source 내에서 var_name의 선언값을 재귀 추적.
    리터럴 도달 시 반환, 실패 시 "?" 반환.
    decl_search(pattern, name): 첫 패턴(const/let/var 선언)의 re.search 와 동일한 결과를
    선언 인덱스로 빠르게 돌려주는 선택적 가속기(성능 전용, 결과 불변).
    """
    if not var_name or depth <= 0:
        return "?"

    # 이미 숫자 리터럴
    if _re.fullmatch(r'[\d_e.]+', var_name):
        try:
            return str(int(float(var_name)))
        except:
            return var_name

    # 이미 문자열 리터럴
    if _re.fullmatch(r'["\'].*["\']', var_name):
        return var_name.strip("\"'")

    # 소스에서 선언 찾기
    patterns = [
        rf'(?:const|let|var)\s+{_re.escape(var_name)}\s*=\s*([^,;\n}}]+)',
        rf'{_re.escape(var_name)}\s*:\s*([^,;\n}}]+)',
        rf'{_re.escape(var_name)}\s*=\s*([^,;\n}}]+)',
    ]
    for i, pat in enumerate(patterns):
        if i == 0 and decl_search is not None:
            m = decl_search(_re.compile(pat), var_name)
        else:
            m = _re.search(pat, source)
        if m:
            val = m.group(1).strip()
            # 숫자
            if _re.fullmatch(r'[\d_e.]+', val):
                try:
                    return str(int(float(val)))
                except:
                    return val
            # 문자열
            if _re.fullmatch(r'["\'].*["\']', val):
                return val.strip("\"'")
            # 또 변수명 → 재귀
            if _re.fullmatch(r'[a-zA-Z_$][\w$]*', val):
                return trace_value(val, source, depth - 1, decl_search)
            return val

    return "?"


# ── 파라미터 출처(provenance) 태깅 ───────────────────────────────────────────
# literal : 암호 호출부에 직접 쓰인 리터럴(코드에 고정)
# runtime : 객체 속성으로 읽는 값(코드에 고정되지 않음). 표준 암호 파라미터 어휘로만 찾는다.
# (hash 는 보통 리터럴 알고리즘명이고 메서드 .hash() 와 겹치므로 runtime 어휘에서 뺀다.)
_PARAM_VOCAB = (
    "iterations", "iter", "rounds", "salt", "dklen", "keylen", "keylength",
    "n", "r", "p", "c", "iv", "nonce", "mac", "tag", "ciphertext",
    "cipherparams", "kdfparams",
)
# runtime: 파싱된 객체의 암호 파라미터 속성 읽기 (예: es.n, y.crypto.ciphertext)
_RUNTIME_PARAM_RE = _re.compile(
    r"\b[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(" + "|".join(_PARAM_VOCAB) + r")\b"
)

def _normalize_literal(value):
    v = (value or "").strip().strip("\"'")
    if _re.fullmatch(r"[0-9][0-9_.eE+]*", v):
        try:
            return str(int(float(v)))
        except Exception:
            return v
    return v


# ── 복호화 레시피 추출 (코드화용 핵심 증거) ──────────────────────────────────
# 목표: 패키지만 보고 LLM이 "어느 vault에서 어느 값을 꺼내 어떻게 복호화하는지"를
# 코드화할 수 있도록, cipher 이름 / KDF 이름 / vault 필드 접근경로 / iv·salt 길이 /
# MAC 방식을 노드 소스에서 구조적으로 뽑는다. minify·런타임 파라미터에도 견고하게.
_CIPHER_LITERAL_RE = _re.compile(r'["\'](aes-\d{3}-(?:gcm|ctr|cbc|ccm))["\']', _re.I)
_CIPHER_WEBCRYPTO_RE = _re.compile(r'name\s*:\s*["\'](aes-(?:gcm|ctr|cbc))["\']', _re.I)
_CIPHER_NODE_RE = _re.compile(r'createDecipher(?:iv)?\(\s*["\']([a-z0-9-]+)["\']', _re.I)
_KDF_NAME_RE = _re.compile(r'["\'](scrypt|pbkdf2|argon2(?:id|i|d)?)["\']', _re.I)
_SECRETBOX_RE = _re.compile(r'(secretbox(?:_open)?|xsalsa20poly1305|crypto_secretbox)', _re.I)
# vault 필드 접근경로: "crypto/cipherparams/iv", "crypto/kdfparams/n", "crypto/mac" 등.
# a/b 또는 a/b/c 형태(슬래시로 구분된 소문자 키 경로)만. URL·경로 오탐을 줄이려 2~4depth.
_VAULT_FIELD_RE = _re.compile(r'["\']([a-z][a-z0-9_]*(?:/[a-z0-9_]+){1,3})["\']')
# iv/salt/nonce 바이트 길이: getRandomValues(new Uint8Array(16)) / randomBytes(32)
_RANDLEN_RE = _re.compile(r'(?:Uint8Array|randomBytes)\(\s*(\d{1,3})\s*\)')
_MAC_RE = _re.compile(r'(keccak256|keccak_?256|sha3_?256|createHmac|hmac|timingSafeEqual|poly1305)', _re.I)


def extract_crypto_recipe(source):
    """노드 소스에서 복호화 레시피 조각을 (name, provenance, value) 리스트로 추출.

    provenance 로 성격을 구분한다:
      cipher      : 대칭암호 이름 (aes-128-ctr, AES-GCM, ...)
      kdf         : 키파생함수 이름 (scrypt / pbkdf2 / argon2)
      vault_field : 암호문 객체에서 읽는 필드 경로 (crypto/cipherparams/iv ...)
      byte_length : iv/salt/nonce 등 랜덤 바이트 길이
      mac         : 무결성/인증 방식
    LLM 은 이걸 그대로 '어느 값을 어디서 꺼내 어떤 알고리즘에 넣는지'로 코드화한다.
    """
    out = []
    seen = set()
    def put(name, prov, value):
        k = (prov, str(value).lower())
        if k in seen:
            return
        seen.add(k)
        out.append({"name": name, "provenance": prov, "value": value})

    for rx, nm, prov in (
        (_CIPHER_LITERAL_RE, "cipher", "cipher"),
        (_CIPHER_WEBCRYPTO_RE, "cipher", "cipher"),
        (_CIPHER_NODE_RE, "cipher", "cipher"),
    ):
        for m in rx.findall(source):
            put(nm, prov, m.lower() if isinstance(m, str) else m)
    for m in _KDF_NAME_RE.findall(source):
        put("kdf", "kdf", m.lower())
    if _SECRETBOX_RE.search(source):
        put("cipher", "cipher", "xsalsa20-poly1305(secretbox)")
    for m in _VAULT_FIELD_RE.findall(source):
        # 암호 관련 경로만: 흔한 라우팅/URL 경로 배제 위해 암호 키워드 포함 요구
        if any(h in m.lower() for h in (
            "crypto", "cipher", "kdf", "mac", "salt", "iv", "nonce",
            "ciphertext", "digest", "tag", "params",
        )):
            put("vault_field", "vault_field", m)
    for m in _RANDLEN_RE.findall(source):
        try:
            n = int(m)
        except ValueError:
            continue
        if 8 <= n <= 64:       # iv/salt/nonce/key 범위
            put("byte_length", "byte_length", n)
    for m in _MAC_RE.findall(source):
        put("mac", "mac", m.lower())
    return out


# ── 자유변수로 참조된 cipher/encoding 해결 (scope-const 연결) ──────────────────
# minify 번들에서 알고리즘명이 리터럴이 아니라 모듈 스코프 상수 변수로 들어가는 경우가
# 흔하다: crypto.subtle.decrypt({name:a,iv:i},...) 의 a, (...).toString(n) 의 n.
# 정규식은 소스에서 변수형 참조만 잡고, 실제 값은 렉시컬 스코프(scope-const)로 해결한다.
# 번들러 무관 + grep 불가(같은 이름의 다른 선언을 배제하려면 스코프 체인·섀도잉이 필요).
_FREEVAR_CIPHER_RE = _re.compile(r'(?:name|algorithm)\s*:\s*([A-Za-z_$][\w$]*)')
_FREEVAR_ENCODING_RE = _re.compile(
    r'(?:\.toString\(|TextDecoder\s*\(|TextEncoder\s*\()\s*([A-Za-z_$][\w$]*)\s*[),]'
)
_CIPHER_ALG_VALUES = {
    "aes-gcm", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-cbc", "aes-192-cbc", "aes-256-cbc",
    "chacha20-poly1305", "xchacha20-poly1305",
}
_ENCODING_VALUES = {"utf-8", "utf8", "hex", "base64", "latin1", "ascii", "binary"}

# 암호 파라미터를 추출할 소스의 최대 길이. 복호화·KDF·MAC 루틴은 수백~수천 자이고, 수십만 자인
# 모듈 래퍼에서는 한 글자 속성이 파라미터로 잘못 잡힌다.
_MAX_RECIPE_SOURCE_LEN = 8000


def resolve_freevar_recipe(fid, source, jelly, sources, range_index, cache):
    """자유변수로 참조된 cipher/encoding 알고리즘명을 scope-const 로 해결해
    (name, 'scope-const', value) 리스트로 돌려준다.

    예) crypto.subtle.decrypt({name:a,iv:i},o,r) 에서 a → "AES-GCM",
        t.from(x).toString(n) 에서 n → "utf-8".
    화이트리스트(실제 알고리즘·인코딩명)에 드는 값만 채택하므로, name:e 같은
    무관한 변수가 풀려도 걸러진다. scope-const 자체가 유일-해결·섀도잉 존중이라
    추측이 아니라 정직한 해결만 surface 한다.
    """
    out = []
    seen = set()

    def resolve(varname, kind):
        if not varname or (varname, kind) in seen:
            return
        seen.add((varname, kind))
        val = _scope_const(varname, fid, jelly, sources, range_index, cache)
        if val is None:
            return
        vl = _clean_lit(val)
        if not isinstance(vl, str):
            return
        low = vl.strip().lower()
        if kind == "cipher" and low in _CIPHER_ALG_VALUES:
            out.append(("cipher", "scope-const", low))
        elif kind == "encoding" and low in _ENCODING_VALUES:
            out.append(("encoding", "scope-const", low))

    for m in _FREEVAR_CIPHER_RE.finditer(source):
        resolve(m.group(1), "cipher")
    for m in _FREEVAR_ENCODING_RE.finditer(source):
        resolve(m.group(1), "encoding")
    return out


# KDF 파라미터 자리(표준 이름)의 자유변수도 같은 방식으로 푼다.
# 예) deriveKey({name:"PBKDF2",salt:t,iterations:r,…}) 에서 r 이 모듈 스코프의 const r=3e5 인 경우.
# 이름은 RFC 8018·RFC 7914·WebCrypto 의 표준 파라미터 이름만 쓰고, 값은 숫자만 받는다.
_FREEVAR_KDFPARAM_RE = _re.compile(
    r'(?<![\w$.])(iterations|N|r|p|c|dkLen|dklen|keylen)\s*:\s*([A-Za-z_$][\w$]*)(?![\w$]|\s*[.(\[])'
)
_KDFPARAM_KEY = {"iterations": "iterations", "c": "iterations", "N": "N", "r": "r_param",
                 "p": "p_param", "dkLen": "dklen", "dklen": "dklen", "keylen": "dklen"}


def resolve_freevar_kdf_params(fid, source, jelly, sources, range_index, cache):
    """KDF 파라미터 자리의 자유변수를 scope-const 로 해결해 (name, 'scope-const', 숫자) 리스트로."""
    out, seen = [], set()
    for m in _FREEVAR_KDFPARAM_RE.finditer(source):
        key, var = _KDFPARAM_KEY[m.group(1)], m.group(2)
        if (key, var) in seen:
            continue
        seen.add((key, var))
        val = _scope_const(var, fid, jelly, sources, range_index, cache)
        if val is None:
            continue
        vl = _clean_lit(_eval_pow_expr(str(val)))
        if not isinstance(vl, str) or not _re.fullmatch(r'\d+', vl) or _is_noise_crossproc_lit(vl):
            continue
        out.append((key, "scope-const", vl))
    return out


# ── [VERIFY PATCH] 정적 속성 상수로 넘긴 KDF 파라미터 ─────────────────────────────
# 예) hash(v,d){… hmacSha512(p, d, rX.DEFAULT_ITERATIONS, rX.DEFAULT_BIT_KEY_LEN)}  +  rX.DEFAULT_ITERATIONS=2e4
# 위치 인자로 넘긴 Obj.PROP 의 PROP 이름에 표준 파라미터 이름(iterations·dklen·keylen)이 들어 있고,
# 함수 근처(±_STATIC_PROP_WINDOW 자)에 Obj.PROP = <숫자> 대입(또는 static PROP = <숫자>)이 하나의 값으로만
# 있을 때 그 값을 scope-const 로 채택한다. 없거나 값이 갈리면 추측하지 않는다.
_STATIC_PROP_REF_RE = _re.compile(
    r'(?<![\w$.])([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)(?![\w$]|\s*\(|\s*=(?!=))')
_STATIC_PROP_KEYS = (("iterations", "iterations"), ("dklen", "dklen"), ("keylen", "dklen"))
_STATIC_PROP_WINDOW = 20000
_STATIC_PROP_NUM = r'([0-9][0-9_.eE+]*(?:\s*(?:\*\*|<<)\s*\d+)?)(?![\w$.])'
_static_prop_text_cache = {}


def _static_prop_param_key(prop):
    p = prop.lower().replace("_", "")
    for token, key in _STATIC_PROP_KEYS:
        if token in p:
            return key
    return None


def resolve_static_prop_kdf_params(fid, source, jelly, sources):
    """Obj.PROP 형태로 넘긴 KDF 파라미터를 근처의 정적 대입으로 해결해 (name, 'scope-const', 숫자) 리스트로."""
    loc = parse_func_location(jelly.get("functions", {}).get(str(fid), ""))
    if not loc or loc["file_idx"] not in sources:
        return []
    fidx = loc["file_idx"]
    if fidx not in _static_prop_text_cache:
        starts, acc = [], 0
        for ln in sources[fidx]["lines"]:
            starts.append(acc)
            acc += len(ln) + 1
        _static_prop_text_cache[fidx] = ("\n".join(sources[fidx]["lines"]), starts)
    text, starts = _static_prop_text_cache[fidx]
    at = starts[loc["start_row"] - 1] + loc["start_col"] - 1
    lo, hi = max(0, at - _STATIC_PROP_WINDOW), min(len(text), at + _STATIC_PROP_WINDOW)
    out, seen = [], set()
    for m in _STATIC_PROP_REF_RE.finditer(source):
        obj, prop = m.group(1), m.group(2)
        key = _static_prop_param_key(prop)
        if not key or (obj, prop) in seen:
            continue
        seen.add((obj, prop))
        pats = (r'(?<![\w$.])' + _re.escape(obj) + r'\s*\.\s*' + _re.escape(prop) + r'\s*=(?!=)\s*' + _STATIC_PROP_NUM,
                r'(?<![\w$.])static\s+' + _re.escape(prop) + r'\s*=\s*' + _STATIC_PROP_NUM)
        vals = set()
        for pat in pats:
            for a in _compile_cached(pat).finditer(text, lo, hi):
                vals.add(_clean_lit(_eval_pow_expr(a.group(1))))
        vals.discard(None)
        if len(vals) != 1:
            continue
        vl = vals.pop()
        if not _re.fullmatch(r'\d+', vl) or _is_noise_crossproc_lit(vl):
            continue
        out.append((key, "scope-const", vl))
    return out


# vault 출처 식: 복호화/KDF/MAC 노드의 traced 인자에서 "vault 컨테이너가 어디서 오는가".
# 플랫폼 API 와 직렬화 형식만 본다. 특정 지갑의 속성·함수 이름 목록은 두지 않는다.
#   browser-storage : 확장 저장소 API 조회(chrome.storage.local.get 등)
#   parsed-json     : 직렬화된 레코드의 파싱 — 자기기술 레코드(JSON keystore 등)의 입력 형태
_VAULT_SOURCE_PATS = [
    (_re.compile(r'storage\.(?:local|session|sync)\.(?:get|getItem)\([^)]{0,60}\)'), "browser-storage"),
    (_re.compile(r'JSON\.parse\([^)]{0,40}\)'), "parsed-json"),
]


def _cipher_mode(name):
    """cipher 이름을 운용 방식(모드) 하나로 정규화한다. 키 길이 차이(aes-128/256)는 같은 모드로 본다."""
    n = str(name).lower()
    if "xsalsa" in n or "secretbox" in n:
        return "xsalsa20-poly1305"
    if "chacha" in n:
        return "chacha20-poly1305"
    m = _re.search(r"(gcm|ctr|cbc|ccm|ocb|ofb|cfb|ecb)", n)
    return m.group(1) if m else n


# lowlevel_library: 한 후보에서 서로 다른 '모드'가 이 수 이상 확인되면 범용 라이브러리로 본다.
# 근거: 자기기술 vault 레코드는 cipher 를 하나로 확정한다(V3 keystore 의 crypto.cipher,
# browser-passworder 의 고정 AES-GCM). 둘 이상의 모드를 함께 다루는 코드는 특정 레코드의
# 복호화가 아니라 모드 디스패치 테이블이다.
CIPHER_CATALOG_MIN_MODES = 2

# 위임 대상 포함: 복호화 후보에서 호출 방향으로 따라가는 최대 홉 수(BFS 깊이 max_depth 와 같은 값).
DELEGATION_MAX_HOPS = 4

# Web3 Secret Storage(V3 keystore) 스키마의 필드 경로. 슬래시("crypto/cipherparams/iv")와
# 점("crypto.cipherparams.iv") 두 직렬화 표기를 함께 인식한다(JSON_wallet 표시).
_KS_FIELD_RE = _re.compile(r'(?:^|[^\w])crypto[/.](?:ciphertext|cipherparams|cipher|kdfparams|kdf|mac)')


def extract_vault_source(traced):
    """노드 traced({arg: [producer...]}) 에서 vault 컨테이너 출처 식을 뽑는다.

    '어디에 있는'(호출 지점 수준): vault 가 state 속성/저장소/인자(JSON.parse)/게터 중
    무엇에서 오는지. 저장소 키를 콜그래프로 못 이어도, 이 층위는 traced 로 자동 연결된다.
    """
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


# ── 인터프로시저 값 역추적 (파라미터 바인딩 + 모듈 상수) ─────────────────────────
# trace_value 는 호출자 함수 span 안의 `const name=리터럴` 까지만 본다. 거기서 끝나면 "?".
# 하지만 그 변수는 보통 (a) 상위 호출부에서 넘어온 인자이거나, (b) 모듈 스코프에 선언된
# 자유변수다. 둘 다 콜그래프/스코프 구조를 그대로 타면 실제 선언값까지 묶을 수 있다.
#   provenance:
#     literal      : 인자 자체가 숫자/문자열 리터럴
#     local        : 호출자 span 안의 지역 선언/리터럴 (기존 trace_value)
#     interproc    : name 이 호출자의 형식 파라미터 → 상위 호출부 인자[위치] 로 역추적
#     module-const : 자유변수가 같은 파일에서 '유일하게' 정의된 상수 (minify 오탐 방지)
#     ?            : 미해결 (추측 금지 — 그대로 둔다)

def _clean_lit(v):
    """값이 '깨끗한 리터럴'(숫자/해시·알고리즘명 등)이면 정규화해 반환, 아니면 None.
    코드조각('this.x.lineTo(t', '{', '$a($b(e')·순수식별자('password','t')는 거부한다.
    역추적 결과를 이 필터에 통과시켜, 리터럴이 아니면 '?' 로 남긴다(추측 금지)."""
    if v is None:
        return None
    s = str(v).strip().strip("\"'")
    if not s or s == "?":
        return None
    if _re.fullmatch(r'[0-9][0-9a-fx._eE+]*', s):
        return _normalize_literal(s)
    # 값스러운 문자열: 알고리즘명/인코딩/해시(SHA-256, aes-128-ctr, base64…).
    # 값임을 보이는 구분자([-./+= ] 또는 숫자)가 있어야 하고, 코드문자는 금지.
    if (_re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.\-/+=]{0,39}', s)
            and _re.search(r'[-./+= 0-9]', s)
            and not _re.search(r'[(){}\[\];]', s)):
        return s
    return None


def _is_noise_crossproc_lit(vl):
    """함수/스코프 경계를 '건너와' 회수한 값(interproc·scope-const·module-const)에만
    적용하는 노이즈 판별. minify 번들의 단문자 자유변수는 기본값·인덱스 0 으로 흔히
    해석돼(특히 vault 없는 보조 컨텍스트) 암호 파라미터로서 의미 없는 bare 0 을 뿜는다.
    호출부에 '리터럴로 직접' 쓰인 0(slice 인덱스 등, provenance=literal)은 건드리지 않고,
    역추적으로 끌어온 bare 0 만 노이즈로 버린다(지갑 무관, 보수적)."""
    return isinstance(vl, str) and _re.fullmatch(r'0+(?:\.0+)?', vl.strip()) is not None


def _split_commas_top(s):
    """중첩 괄호/대괄호/중괄호·따옴표를 보호하며 최상위 콤마로 분리."""
    parts, start, depth, quote, esc = [], 0, 0, None, False
    for i, ch in enumerate(s):
        if quote:
            if esc: esc = False
            elif ch == "\\": esc = True
            elif ch == quote: quote = None
            continue
        if ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(s[start:i]); start = i + 1
    parts.append(s[start:])
    return parts


def _extract_formal_params(source):
    """함수 소스 헤드에서 형식 파라미터 이름을 순서대로 뽑는다.
    지원: function name(a,b) / (a,b)=> / (a,b){...} / async 변형 / 단일인자 x=>.
    구조분해·기본값·rest 는 바깥 식별자만 best-effort (못 뽑으면 None 슬롯).
    """
    if not source:
        return []
    s = source.lstrip()
    m = _re.match(r'(?:async\s+)?function\s*[A-Za-z_$][\w$]*\s*\(([^)]*)\)', s) \
        or _re.match(r'(?:async\s+)?function\s*\(([^)]*)\)', s) \
        or _re.match(r'(?:async\s+)?\(([^()]*)\)\s*(?:=>|\{)', s) \
        or _re.match(r'(?:async\s+)?(?:static\s+)?(?:get\s+|set\s+)?\*?\s*#?[A-Za-z_$][\w$]*\s*\(([^)]*)\)\s*\{', s)
    if not m:
        m2 = _re.match(r'(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>', s)
        return [m2.group(1)] if m2 else []
    raw = m.group(1).strip()
    if not raw:
        return []
    params = []
    for part in _split_commas_top(raw):
        part = part.strip().lstrip(".")        # ...rest
        nm = _re.match(r'[A-Za-z_$][\w$]*', part)
        params.append(nm.group(0) if nm else None)
    return params


def _func_source_cached(fid, jelly, sources, cache):
    if fid in cache:
        return cache[fid]
    loc = jelly.get("functions", {}).get(str(fid))
    src = get_source(loc, sources) if loc else ""
    cache[fid] = src
    return src


# ── 선언 위치 인덱스 (성능 전용, 출력 불변) ─────────────────────────────────────
# `(?:const|let|var)\s+NAME\s*=\s*리터럴` 을 이름마다 파일 전체(수십 MB)에 findall/finditer
# 하던 것이 프로파일 1위 병목이었다(이름 수 × 파일 크기). 파일당 1회만 lookahead 로
# '키워드+공백+식별자' 가 시작하는 모든 위치를 식별자별로 모아 두고, 이름 조회 시엔 그
# 후보 위치에서만 원래 패턴을 pattern.match 로 검증한다.
# 정확성: 이름 패턴은 NAME 뒤에 \s*= 가 와야 하므로, 매칭 위치에서 키워드 뒤 식별자 런
# ([\w$]+ 최대 길이)은 정확히 NAME 이다 → 후보 집합은 실제 매칭 위치의 상위집합이다.
# finditer 의 '비중첩' 의미는 last_end 이후 후보만 보는 것으로 그대로 재현한다.
_DECL_HEAD_RE = _re.compile(r'(?=(?:const|let|var)\s+([\w$]+))')
_DECL_NAME_RE = _re.compile(r'[\w$]+')

# 쉼표로 이어진 선언 목록(`const a=n(1),i="jwk",s="AES-GCM"`)의 둘째 이후 선언자.
# minify 번들은 한 모듈의 상수를 한 선언문에 몰아 쓰므로, 첫 선언자만 보면 대부분을 놓친다.
# 앞 선언자의 초기값은 중첩 없는 단순 형태(리터럴·식별자·인자 하나짜리 호출)만 허용해
# 정규식으로 안전하게 건너뛴다. JS 선언 문법만 따르는 규칙이며 지갑과 무관하다.
_DECL_INIT = (r'(?:[\w$.]+\([^()]{0,40}\)|-?[0-9][\w.+-]*|"[^"\n]{0,80}"'
              r"|'[^'\n]{0,80}'|[\w$.]+)")
_DECL_ITEM = r'[\w$]+\s*=\s*' + _DECL_INIT
_DECL_LIST_RE = _re.compile(r'(?:const|let|var)\s+' + _DECL_ITEM + r'(?:\s*,\s*' + _DECL_ITEM + r')+')
_DECL_ITEM_NAME_RE = _re.compile(r'(?:^|,)\s*(?:(?:const|let|var)\s+)?([\w$]+)\s*=')


def _decl_pattern(name, litlen):
    """`const/let/var` 선언문에서 name 의 리터럴 초기값을 잡는 패턴(선언 목록 중간 포함)."""
    return _re.compile(
        r'(?:const|let|var)\s+(?:' + _DECL_ITEM + r'\s*,\s*){0,24}' + _re.escape(name) +
        r'\s*=\s*([0-9][0-9a-fx._eE+]*|["\'][^"\']{0,' + str(litlen) + r'}["\'])'
    )


def _file_decl_index(fidx, sources, cache):
    """fidx 파일의 ("\n".join(lines), 줄 시작 오프셋, {식별자: [시작위치...]}) — 캐시."""
    ikey = ("__decl_index__", fidx)
    entry = cache.get(ikey)
    if entry is None:
        tkey = f"__text__{fidx}"
        text = cache.get(tkey)
        if text is None:
            text = "\n".join(sources[fidx].get("lines", []))
            cache[tkey] = text
        line_starts = []
        off = 0
        for line in sources[fidx].get("lines", []):
            line_starts.append(off)
            off += len(line) + 1
        by_name = defaultdict(list)
        for m in _DECL_HEAD_RE.finditer(text):
            by_name[m.group(1)].append(m.start())
        # 선언 목록의 둘째 이후 선언자도 '그 선언문의 시작 위치'로 색인한다.
        for m in _DECL_LIST_RE.finditer(text):
            for nm in _DECL_ITEM_NAME_RE.findall(m.group(0))[1:]:
                by_name[nm].append(m.start())
        for k in by_name:
            by_name[k] = sorted(set(by_name[k]))
        entry = (text, line_starts, by_name)
        cache[ikey] = entry
    return entry


def _indexed_finditer(pat, text, positions, lo=0, hi=None, base=0):
    """pat.finditer(text) 와 동일한 매치 목록을, 후보 positions(오름차순, 파일 좌표) 중
    [lo, hi) 범위만 검증해 돌려준다. text 는 파일 좌표 base 에서 시작하는 문자열."""
    if hi is None:
        hi = base + len(text)
    out = []
    last_end = 0
    i = bisect.bisect_left(positions, lo)
    n = len(positions)
    while i < n:
        p = positions[i]
        if p >= hi:
            break
        rel = p - base
        if rel >= last_end:
            m = pat.match(text, rel)
            if m:
                out.append(m)
                last_end = m.end()
        i += 1
    return out


def _anc_span_bounds(loc_str, name, sources, cache):
    """get_source(loc_str) 가 파일 텍스트("\n".join(lines))의 [a, b) 구간임을 이용해
    (a, b, 그 구간 안의 'const/let/var name' 후보 위치들) 을 돌려준다.
    인덱스 전제를 벗어나면 None (호출부가 원래 전수 스캔으로 폴백)."""
    if not _DECL_NAME_RE.fullmatch(name or ""):
        return None
    loc = parse_func_location(loc_str)
    if not loc or loc["file_idx"] not in sources:
        return None
    sc, ec = loc["start_col"], loc["end_col"]
    if sc < 0 or ec < 0:
        return None
    _, line_starts, by_name = _file_decl_index(loc["file_idx"], sources, cache)
    lines = sources[loc["file_idx"]]["lines"]
    sr = loc["start_row"] - 1
    if sr < 0 or sr >= len(lines):
        return None
    x = max(0, sc - 1)
    if loc["start_row"] == loc["end_row"]:
        a = line_starts[sr] + min(x, len(lines[sr]))
        b = max(a, line_starts[sr] + min(len(lines[sr]), ec))
    else:
        er = min(len(lines), loc["end_row"])
        if er <= sr:
            return None
        a = line_starts[sr] + min(x, len(lines[sr]))
        if er - sr == 1:
            b = line_starts[sr] + len(lines[sr])
        else:
            b = line_starts[er - 1] + min(ec, len(lines[er - 1]))
    positions = by_name.get(name, ())
    i = bisect.bisect_left(positions, a)
    j = bisect.bisect_left(positions, b)
    return a, b, positions[i:j]


def _unique_file_const(name, func_id, jelly, sources, cache):
    """func_id 가 속한 파일에서 `const/let/var name = 리터럴` 정의가 '유일할 때만' 값 반환.
    단문자(minify 자유변수)는 중복 가능성이 커서 신뢰하지 않는다."""
    if not name or len(name) < 2:
        return None
    loc = parse_func_location(jelly.get("functions", {}).get(str(func_id), ""))
    if not loc:
        return None
    fidx = loc["file_idx"]
    fdata = sources.get(fidx)
    if not fdata:
        return None
    # 결과는 (name, 파일) 에만 의존 → 메모.
    memo = cache.setdefault("__ufc_memo__", {})
    mkey = (name, fidx)
    if mkey in memo:
        return memo[mkey]
    pat = _decl_pattern(name, 40)
    if _DECL_NAME_RE.fullmatch(name):
        text, _, by_name = _file_decl_index(fidx, sources, cache)
        raw = [m.group(1) for m in _indexed_finditer(pat, text, by_name.get(name, ()))]
    else:   # 인덱스 전제(식별자 문자만) 밖 → 원래 방식
        tkey = f"__text__{fidx}"
        text = cache.get(tkey)
        if text is None:
            text = "\n".join(fdata.get("lines", []))
            cache[tkey] = text
        raw = pat.findall(text)
    vals = {_normalize_literal(v) for v in raw}
    result = next(iter(vals)) if len(vals) == 1 else None
    memo[mkey] = result
    return result


# ── 렉시컬 스코프 상수 해결 (번들러 무관, Jelly 함수 범위 기반) ──────────────────
# _unique_file_const 는 "파일 전체 유일 정의"만 신뢰해서 minify 단문자 자유변수(e,t,N…)를
# 거의 못 푼다(같은 파일에 수천 개 재사용). 하지만 JS 이름해석은 '가장 가까운 렉시컬
# 스코프'를 따르므로, Jelly 가 준 함수 extent(각 함수의 정확한 char-span)로 실제 스코프
# 체인을 복원하면 단문자 상수도 안전하게 풀 수 있다. webpack 모듈 등록 문법(LavaMoat·
# ESM-hoist·webpack4/5마다 다름)을 파싱하지 않고 호출그래프 구조만 쓰므로 범용적이고,
# 평면 grep 으로는 불가능한 신호다.

def _containing_functions(target_loc_str, jelly, range_index, exclude_fid=None, cap=12):
    """target_loc_str 를 span 으로 '포함하는' 함수들의 fid 를 가장 타이트한(작은 span)
    순서로 돌려준다 = 렉시컬 스코프 체인(바깥으로). exclude_fid 는 제외(보통 자기 자신).
    _find_enclosing_function 과 같은 bisect+역방향 스캔을 쓰되 최솟값 하나가 아니라
    조상 여러 개를 모은다."""
    call = parse_func_location(target_loc_str)
    if not call:
        return []
    by_file_row, multiline_sorted = range_index
    cands = []  # (row_span, col_or_size, fid)
    row_entry = by_file_row.get((call["file_idx"], call["start_row"]))
    if row_entry and call["end_row"] <= call["start_row"]:
        cols, items = row_entry
        hi = bisect.bisect_right(cols, call["start_col"])
        i, scanned = hi - 1, 0
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sc, ec, fnum, fid = items[i]
            if ec >= call["end_col"] and str(fid) != str(exclude_fid):
                cands.append((0, ec - sc, str(fid)))
            i -= 1
            scanned += 1
    keys_funcs = multiline_sorted.get(call["file_idx"])
    if keys_funcs:
        keys, funcs = keys_funcs
        hi = bisect.bisect_right(keys, (call["start_row"], call["start_col"]))
        i, scanned = hi - 1, 0
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sr, sc, er, ec, fnum, fid = funcs[i]
            ends_after = (er > call["end_row"]) or (er == call["end_row"] and ec >= call["end_col"])
            if ends_after and str(fid) != str(exclude_fid):
                cands.append((er - sr, ec, str(fid)))
            i -= 1
            scanned += 1
    cands.sort()
    out, seen = [], set()
    for _, _, fid in cands:
        if fid not in seen:
            seen.add(fid)
            out.append(fid)
        if len(out) >= cap:
            break
    return out


def _span_offset_to_loc(aloc, span_text, offset, nl_positions=None):
    """함수 span 텍스트 내 char offset → 파일 기준 (row,col) zero-width loc_str.
    _extract_func_span 규약: 첫 줄은 start_col 부터, 이후 줄은 파일 줄 전체. col 은 1-indexed.

    [최적화] nl_positions(span_text 내 '\n' 위치 오름차순 리스트)가 주어지면, 매번
    span[:offset] 를 슬라이스해 count/rfind 하던 O(offset) 를 bisect O(log) 로 바꾼다.
    거대 span(수 MB)에서 호출이 많을 때 지배적 병목이었다(출력 불변, 속도만 개선)."""
    if nl_positions is None:
        before = span_text[:offset]
        nl = before.count("\n")
        last = before.rfind("\n")
    else:
        nl = bisect.bisect_left(nl_positions, offset)   # offset 이전 '\n' 개수
        last = nl_positions[nl - 1] if nl > 0 else -1
    if nl == 0:
        row = aloc["start_row"]
        col = aloc["start_col"] + offset
    else:
        row = aloc["start_row"] + nl
        col = offset - (last + 1) + 1
    return f"{aloc['file_idx']}:{row}:{col}:{row}:{col}"


def _scope_const_anc_result(name, anc, functions, sources, jelly, range_index, cache):
    """한 조상 함수 anc 안에서 name 의 '본문 직접 선언'을 해결한 결과를 돌려준다.
    반환: ('found', value) | ('ambiguous', None) | ('skip', None).

    결과는 오직 (name, anc) 에만 의존하므로 (jelly/sources/range_index 는 런 고정)
    cache['__anc_dv__'] 에 (name, anc) 로 메모한다. minify 메가라인 번들에서는
    수많은 함수가 '같은 거대 모듈 래퍼'를 조상으로 공유하므로, 이 메모가 21MB span
    재슬라이스·재스캔을 조상당 1회로 줄인다(출력 불변, 속도만 개선).
    """
    memo = cache.setdefault("__anc_dv__", {})
    key = (name, str(anc))
    cached = memo.get(key)
    if cached is not None:
        return cached
    res = ("skip", None)
    anc_loc = functions.get(str(anc))
    if anc_loc:
        # [최적화] 파일 선언 인덱스로 이 조상 span 안에 'const/let/var name' 후보가
        # 하나도 없으면 21MB span 추출·스캔 없이 곧장 skip (결과 동일: 매치 0 → skip).
        bounds = _anc_span_bounds(anc_loc, name, sources, cache)
        if bounds is not None and not bounds[2]:
            memo[key] = res
            return res
        span_cache = cache.setdefault("__anc_span__", {})
        sk = str(anc)
        span = span_cache.get(sk)
        if span is None:
            span = get_source(anc_loc, sources)
            span_cache[sk] = span          # 거대 조상 span 1회 추출 후 재사용
        if bounds is not None and len(span) != bounds[1] - bounds[0]:
            bounds = None                  # 좌표 가정 불일치 → 원래 전수 스캔으로 폴백
        if span and name in span:
            # 거대 조상 span 의 '\n' 위치를 1회만 인덱싱 → offset→loc 변환을 bisect 로.
            nl_cache = cache.setdefault("__anc_nl__", {})
            nlp = nl_cache.get(sk)
            if nlp is None:
                nlp = []
                i = span.find("\n")
                while i != -1:
                    nlp.append(i)
                    i = span.find("\n", i + 1)
                nl_cache[sk] = nlp
            pat = _decl_pattern(name, 48)
            if bounds is not None:
                a, b, positions = bounds
                matches = _indexed_finditer(pat, span, positions, lo=a, hi=b, base=a)
            else:
                matches = list(pat.finditer(span))
            if matches:
                aloc = parse_func_location(anc_loc)
                direct_vals = set()
                for m in matches:
                    mloc = _span_offset_to_loc(aloc, span, m.start(), nlp)
                    enc = _find_enclosing_function(mloc, jelly, range_index)
                    if str(enc) == str(anc):   # 이 스코프 본문에 직접 선언된 것만
                        direct_vals.add(_normalize_literal(m.group(1)))
                if len(direct_vals) == 1:
                    res = ("found", next(iter(direct_vals)))
                elif len(direct_vals) > 1:
                    res = ("ambiguous", None)  # 가장 가까운 선언 스코프에서 모호 → 포기(건전)
    memo[key] = res
    return res


def _scope_const(name, func_id, jelly, sources, range_index, cache, max_levels=8):
    """자유변수 name 을, func_id 를 감싸는 렉시컬 스코프(조상 함수) 중 '가장 가까운' 곳에서
    그 스코프 '본문에 직접' 유일하게 선언된 리터럴로 해결한다. 번들러 무관.

    건전성(soundness):
      (a) 조상 함수의 span 안에서만 선언을 찾으므로 그 조상이 F 의 스코프를 감싼다(= in-scope).
      (b) 각 선언 위치의 '최소 포함 함수'가 바로 그 조상일 때만 채택(= 그 스코프 본문에
          직접 선언; 더 깊은 형제 함수 내부 선언은 F 스코프가 아니므로 배제).
      (c) 가장 가까운 '선언이 있는' 스코프에서 값이 유일할 때만 반환, 2개 이상이면 포기(`?`).

    성능: 결과를 (name, func_id) 로, 조상별 해결을 (name, anc) 로 메모한다. 출력 불변.
    """
    if not name:
        return None
    memo = cache.setdefault("__scope_const_memo__", {})
    mkey = (name, str(func_id))
    if mkey in memo:
        return memo[mkey]
    result = None
    functions = jelly.get("functions", {})
    floc_str = functions.get(str(func_id))
    if floc_str:
        anc_cache = cache.setdefault("__anc_funcs__", {})
        ak = str(func_id)
        ancestors = anc_cache.get(ak)
        if ancestors is None:
            ancestors = _containing_functions(
                floc_str, jelly, range_index, exclude_fid=str(func_id)
            )
            anc_cache[ak] = ancestors
        for anc in ancestors[:max_levels]:
            kind, val = _scope_const_anc_result(
                name, anc, functions, sources, jelly, range_index, cache
            )
            if kind == "found":
                result = val
                break
            if kind == "ambiguous":
                result = None
                break
            # "skip" → 다음(더 바깥) 조상으로
    memo[mkey] = result
    return result


def _make_decl_search(func_id, src, jelly, sources, cache):
    """src(= func_id 의 get_source span)에서 선언 패턴의 re.search 를 인덱스로 대체하는
    함수를 만든다. 후보는 실제 매치 위치의 상위집합이고 오름차순으로 검증하므로, 처음
    검증된 매치가 곧 re.search 의 가장 왼쪽 매치다. 전제가 안 맞으면 원래 search 로 폴백."""
    loc_str = jelly.get("functions", {}).get(str(func_id))

    def search(pat, name):
        bounds = _anc_span_bounds(loc_str, name, sources, cache) if loc_str else None
        if bounds is None or bounds[1] - bounds[0] != len(src):
            return pat.search(src)
        a, _, positions = bounds
        for p in positions:
            m = pat.match(src, p - a)
            if m:
                return m
        return None
    return search


def trace_value_interproc(name, func_id, jelly, sources, call_site_map,
                          node_map, cache, depth=6, visited=None):
    """name 식별자의 실제 값을 로컬 → 파라미터 역추적 → 모듈상수 순으로 해결.
    반환: (value, provenance)."""
    if visited is None:
        visited = set()
    if not name or depth <= 0:
        return ("?", "?")
    key = (name, func_id)
    if key in visited:
        return ("?", "?")
    visited.add(key)

    src = (node_map.get(func_id, {}) or {}).get("source") if node_map else None
    if not src:
        src = _func_source_cached(func_id, jelly, sources, cache)

    # 1) 로컬 선언/리터럴 (교차검증된 베이스라인 동작 그대로 유지)
    local = trace_value(name, src, decl_search=_make_decl_search(func_id, src, jelly, sources, cache))
    if local != "?":
        return (local, "local")

    # 2) name 이 이 함수의 형식 파라미터면 → 호출부 인자[위치] 로 역추적
    params = _extract_formal_params(src)
    if name in params:
        k = params.index(name)
        for site in call_site_map.get("by_callee", {}).get(func_id, []):
            caller = site.get("caller")
            args = site.get("arguments", []) or []
            if not caller or k >= len(args):
                continue
            arg = (args[k] or "").strip()
            lit = _clean_lit(arg) if _re.fullmatch(r'[\d_e.]+|["\'].*["\']', arg) else None
            if lit is not None and not _is_noise_crossproc_lit(lit):
                return (lit, "interproc")
            if _re.fullmatch(r'[A-Za-z_$][\w$]*', arg):
                val, _ = trace_value_interproc(
                    arg, caller, jelly, sources, call_site_map,
                    node_map, cache, depth - 1, visited)
                vl = _clean_lit(val)
                if vl is not None and not _is_noise_crossproc_lit(vl):
                    return (vl, "interproc")
        # 파라미터인데 상위에서 못 풀면 여기서 종료 (모듈상수로 오인 금지)
        return ("?", "?")

    # 3) 자유변수 → 렉시컬 스코프 체인(조상 함수)에서 유일 정의된 상수 (단문자도 안전)
    range_index = cache.get("__range_index__")
    if range_index is None:
        range_index = _build_function_range_index(jelly)
        cache["__range_index__"] = range_index
    val = _scope_const(name, func_id, jelly, sources, range_index, cache)
    if val is not None:
        vl = _clean_lit(val)
        if vl is not None and not _is_noise_crossproc_lit(vl):
            return (vl, "scope-const")

    # 3b) 폴백 → 같은 파일에서 유일 정의된 상수만 (len>=2, 보수적)
    val = _unique_file_const(name, func_id, jelly, sources, cache)
    if val is not None:
        vl = _clean_lit(val)
        if vl is not None and not _is_noise_crossproc_lit(vl):
            return (vl, "module-const")

    return ("?", "?")


_FUNC_HEAD_NAME_RE = _re.compile(r'\s*(?:static\s+)?(?:async\s+)?(?:function\s*\*?\s*)?\*?\s*([A-Za-z_$][\w$]*)\s*\(')
_RETURN_EXPR_RE = _re.compile(r'\breturn\s+([^;}]{1,300})')


def _func_head_name(src):
    m = _FUNC_HEAD_NAME_RE.match(src or "")
    return m.group(1) if m and m.group(1) not in ("function", "async") else None


# ── 키 체인: 복호화 함수 안의 값이 다른 복호화의 출력인가 ───────────────────────────
# `x = await 이름(…)` 으로 받은 값의 반환 경로를 따라가 복호화 함수에 닿으면, x 는 앞 단계
# 복호화의 평문이다(다단계 vault: 비밀번호로 연 키로 다음 레코드를 연다). return 식의 호출과,
# return 된 식별자가 다시 호출 결과로 대입된 경우(`let e = await f(); return g(e)`)를 따라간다.
# 깊이: 저장소 읽기 쪽 위임(DELEGATION_MAX_HOPS)과 복호화 쪽 위임을 한 번씩 거칠 수 있게 그 두 배.
_KEY_CHAIN_DEPTH = 2 * DELEGATION_MAX_HOPS
_ASSIGN_CALL_RE = _re.compile(
    r'(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+|yield\s+)?(?:[\w$]+\.)*([A-Za-z_$][\w$]*)\s*\(')
# 화살표 함수의 식 본문(return 없이 값을 돌려줌): `(…) => 식` / `x => 식`
_ARROW_EXPR_BODY_RE = _re.compile(r'^\s*(?:async\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)(.{1,300})',
                                  _re.S)


def _returned_decrypt_path(fid, jelly, sources, callee_of, cache, depth, seen):
    """fid 가 돌려주는 값이 복호화의 출력이면 [fid, …, 복호화 함수] 경로, 아니면 None.

    복호화 프리미티브(DECRYPT_PRIMS)에 닿을 때까지 따라간다. 이름만 decrypt 인 래퍼에서 더
    따라갈 곳이 없으면 그 래퍼에서 멈춘다. 이름 없는 콜백(`r => f(…)`)도 실행된다고 보고
    따라가며, 화살표 함수의 식 본문은 return 식으로 본다.
    """
    if fid in seen:
        return None
    seen.add(fid)
    src = _func_source_cached(fid, jelly, sources, cache)
    if not src or len(src) > _MAX_RECIPE_SOURCE_LEN:
        return None
    if any(p in src for p in DECRYPT_PRIMS):
        return [fid]
    wrapper = "decrypt(" in src
    if depth > 0:
        assigned = {}
        for m in _ASSIGN_CALL_RE.finditer(src):
            assigned.setdefault(m.group(1), m.group(2))
        exprs = [rm.group(1) for rm in _RETURN_EXPR_RE.finditer(src)]
        am = _ARROW_EXPR_BODY_RE.match(src)
        if am:
            exprs.append(am.group(1))
        names = set()
        for expr in exprs:
            names.update(_re.findall(r'([A-Za-z_$][\w$]*)\s*\(', expr))
            names.update(assigned[i] for i in _re.findall(r'[A-Za-z_$][\w$]*', expr) if i in assigned)
        for callee in sorted(callee_of.get(fid, ()), key=int):
            head = _func_head_name(_func_source_cached(callee, jelly, sources, cache))
            if head in names or (head is None and exprs):   # 이름 없는 콜백도 따라간다
                sub = _returned_decrypt_path(callee, jelly, sources, callee_of, cache, depth - 1, seen)
                if sub:
                    return [fid] + sub
    return [fid] if wrapper else None


def trace_decrypted_inputs(fid, jelly, sources, callee_of, cache):
    """복호화 함수 fid 안에서 다른 복호화의 출력으로 대입된 값들: [(변수, 호출 이름, 경로)]."""
    src = _func_source_cached(fid, jelly, sources, cache)
    if not callee_of or not src or len(src) > _MAX_RECIPE_SOURCE_LEN:
        return []
    out = []
    for m in _ASSIGN_CALL_RE.finditer(src):
        var, name = m.group(1), m.group(2)
        for callee in sorted(callee_of.get(fid, ()), key=int):
            if _func_head_name(_func_source_cached(callee, jelly, sources, cache)) != name:
                continue
            path = _returned_decrypt_path(callee, jelly, sources, callee_of, cache,
                                          _KEY_CHAIN_DEPTH - 1, {fid})
            if path:
                out.append((var, name, path))
                break
    return out


def build_param_map(subgraph_nodes, jelly, sources, call_site_map=None):
    """
    서브그래프 노드별 알고리즘 식별 + 파라미터 추적.

    흐름:
    1. 노드 소스에서 직접 파라미터 추출
    2. 파라미터 중 변수명으로 보이는 것들은
       callsite 소스 → caller 소스 순으로 타고 올라가며 값 추적
    3. 결과: {node_id: {"params": {...}, "traced": {...}}}
    """
    node_map = {n["id"]: n for n in subgraph_nodes}
    result   = {}
    call_site_map = call_site_map or {"by_callee": {}, "by_edge": {}}
    src_cache = {}   # 인터-프로시저 역추적용 함수/파일 소스 캐시

    for node in subgraph_nodes:
        fid    = node["id"]
        source = node.get("source", "")

        params = extract_params_from_source(source)
        traced = {}   # arg_i → {name, value, provenance, from_caller}

        # 호출 지점마다 그것을 감싸는 가장 작은 함수가 호출자다(피호출자의 모든 호출자와 섞지 않는다).
        for site in call_site_map.get("by_callee", {}).get(fid, []):
            caller_id = site.get("caller")
            if not caller_id or caller_id not in node_map:
                continue
            for i, arg in enumerate(site.get("arguments", [])):
                value = arg
                prov = "literal"
                if _re.fullmatch(r'[\d_e.]+', arg):
                    try:
                        value = str(int(float(arg)))
                    except Exception:
                        pass
                elif _re.fullmatch(r'[a-zA-Z_$][\w$]*', arg):
                    # 인터-프로시저 역추적: 로컬 → 파라미터 상위 호출부 → 모듈상수
                    value, prov = trace_value_interproc(
                        arg, caller_id, jelly, sources, call_site_map,
                        node_map, src_cache)
                traced.setdefault(f"arg_{i}", []).append({
                    "name": arg,
                    "value": value,
                    "provenance": prov,
                    "from": caller_id,
                    "call_id": site.get("call_id"),
                    "location": site.get("location"),
                })

        result[fid] = {"params": params, "traced": traced}

    return result


# ── 모듈 간 호출 보완 (번들러 문법 해석) ──────────────────────────────────────────
#
# Jelly 는 번들의 모듈 레지스트리(숫자·경로 ID require)를 거치는 호출을 풀지 못해 fun2fun 에
# 그 간선이 없다. 여기서는 webpack 계열 번들의 표준 출력 문법을 '모듈 구간' 단위로 해석해
# 그 간선을 소스에서 복원한다. 번들마다 다른 축약 변수 이름(module·exports·require 자리의
# e,t,n 같은 이름)은 정규식에 고정하지 않고, 각 모듈 머리에 선언된 매개변수에서 읽는다.
#
#   모듈 머리   KEY:(m,e,r)=>{ · KEY:((m,e,r)=>{ · KEY:function(m,e,r){ · KEY:m=>{ · KEY(m,e,r){
#               KEY 는 숫자 ID 또는 경로 문자열("./src/a.js"). 구간은 머리에 이어지는 모듈
#               함수의 Jelly 범위(AST)로 잡는다. 모듈 밖(진입 청크 코드)은 따로 한 구간으로 본다.
#   내보내기   r.d(e,{name:()=>local}) · r.d(e,"name",function(){return local})        (ESM)
#               m.exports={name:local} · e.name=local · e.name=function(){…}
#               Object.defineProperty(e,"name",{…get:function(){return local}})     (CommonJS)
#               내보내는 값이 다른 모듈의 내보내기(alias.name)이면 그 모듈로 따라간다(재내보내기).
#   가져오기   alias=r(KEY) · w=r.n(alias) (상호운용 래퍼, w() 가 모듈)
#               모듈 밖에서는 webpack 런타임 require(__webpack_require__, 또는 .d/.n/.o/.r 헬퍼가
#               정의된 이름)를 쓴다.
#   호출       alias.name(…) · (0,alias.name)(…) · w().name(…)
#               g().name(…)  — g 가 모듈을 돌려주는 인자 없는 함수(return x||alias() 등)일 때
#               v=new alias.Cls … v.method(…)  (v 를 만든 함수 안에서)   → webpack_instance_method
#
# 별칭·호출은 자기 구간(안쪽 모듈 구간은 제외) 안에서만 해석한다. 한 줄짜리 메가라인 번들에서
# 같은 축약 이름이 모듈마다 다른 대상을 가리키는 문제를 이렇게 피한다. 같은 KEY 가 여러 번
# 정의되면 내보내기가 있는 정의 가운데 같은 파일의 것 하나, 없으면 전체에서 하나뿐일 때만 쓴다.
# 모호하면 연결하지 않는다(추측 금지).

from collections import defaultdict as _defaultdict

_JS_ID = r'[A-Za-z_$][\w$]*'
_MOD_KEY = r'\d{2,7}|"[^"\\\n]{0,200}[./][^"\\\n]{0,200}"'
_MOD_HEAD_RE = _re.compile(
    r'[{,]\s*(?P<key>' + _MOD_KEY + r')\s*(?:'
    r':\s*\(?\s*(?:function\s*)?\(\s*(?P<pa>(?:' + _JS_ID + r'\s*,\s*){0,3}' + _JS_ID + r')?\s*\)\s*(?:=>\s*)?\{'
    r'|:\s*(?P<pb>' + _JS_ID + r')\s*=>\s*\{'
    r'|\(\s*(?P<pc>(?:' + _JS_ID + r'\s*,\s*){0,3}' + _JS_ID + r')?\s*\)\s*\{'
    r')'
)
# 내보내기 값: 지역 이름(local) 또는 다른 모듈의 내보내기(alias.name)
_EXPORT_VALUE = r'(' + _JS_ID + r')(?:\.(' + _JS_ID + r'))?'
_ESM_PAIR_RE = _re.compile(
    r'(?:(' + _JS_ID + r')|"([^"]+)")\s*:\s*(?:\(\)\s*=>\s*' + _EXPORT_VALUE
    + r'|function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE + r'\s*;?\s*\})'
)
_FUNC_VALUE_RE = _re.compile(r'(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|' + _JS_ID + r'\s*=>)')
_CLASS_METHOD_HEAD_RE = _re.compile(r'(?:static\s+)?(?:async\s+)?\*?\s*(' + _JS_ID + r')\s*\(')
_GETTER_RE = _re.compile(r'(?:function\s+(' + _JS_ID + r')|(?<![\w$.])(' + _JS_ID + r'))\s*\(\s*\)\s*\{\s*'
                         r'return\s+([^;{}]{1,160}?)\s*;?\s*\}')
_RUNTIME_HELPER_RE = _re.compile(r'(?<![\w$.])(' + _JS_ID + r')\.([dnor])\s*=\s*(?:function|\(|' + _JS_ID + r'\s*=>)')
_WEBPACK_RUNTIME_REQUIRE = "__webpack_require__"   # webpack 런타임의 표준 이름(축약 전)
_FUNC_START_TOL = 7   # 선언 위치와 함수 시작 열의 허용 차("async " 접두 등)


def _norm_mod_key(raw):
    return raw[1:-1] if raw.startswith('"') else raw.lstrip("0") or "0"


def _balanced_body(text, open_idx, limit=20000):
    """text[open_idx] == '{' 인 객체 리터럴의 안쪽 문자열(따옴표 보호). 못 닫으면 None."""
    depth, quote, esc = 0, None, False
    end = min(len(text), open_idx + limit)
    for i in range(open_idx, end):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return None


def _split_top_level(body):
    """객체 리터럴 안쪽을 최상위 콤마로 나눈다. (조각, 시작 오프셋) 목록."""
    out, depth, quote, esc, start = [], 0, None, False, 0
    for i, ch in enumerate(body):
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((body[start:i], start))
            start = i + 1
    out.append((body[start:], start))
    return out


def _function_start_index(jelly):
    """파일별 함수 시작 위치 정렬 인덱스: fidx → (keys[(row,col)], items[(row,col,erow,ecol,fid)])."""
    per = _defaultdict(list)
    for fid, loc_str in jelly.get("functions", {}).items():
        loc = parse_func_location(loc_str)
        if loc:
            per[loc["file_idx"]].append((loc["start_row"], loc["start_col"],
                                         loc["end_row"], loc["end_col"], str(fid)))
    out = {}
    for fidx, items in per.items():
        items.sort()
        out[fidx] = ([(it[0], it[1]) for it in items], items)
    return out


def _subtract_spans(lo, hi, holes):
    """[lo,hi) 에서 holes(정렬된 (s,e))를 뺀 구간 목록."""
    segs, cur = [], lo
    for s, e in holes:
        if e <= cur or s >= hi:
            continue
        if s > cur:
            segs.append((cur, s))
        cur = max(cur, e)
    if cur < hi:
        segs.append((cur, hi))
    return segs


@functools.lru_cache(maxsize=None)
def _compile_cached(pattern):
    """같은 패턴을 모듈마다 다시 컴파일하지 않는다(re 내부 캐시 512개를 넘는 번들에서 효과)."""
    return _re.compile(pattern)


def build_cross_module_edges(jelly, sources):
    """번들러 모듈 간 호출을 소스 문법으로 복원해 Jelly fun2fun 에 없는 간선을 더한다.

    반환: (edge set, provenance records)
    """
    functions = jelly.get("functions", {})
    range_index = _build_function_range_index(jelly)
    fn_index = _function_start_index(jelly)

    # 파일별 텍스트와 줄 시작 오프셋 (sources 의 lines 와 같은 줄 번호 체계)
    texts = {}
    for fidx, src in sources.items():
        lines = src["lines"]
        starts, acc = [], 0
        for ln in lines:
            starts.append(acc)
            acc += len(ln) + 1
        starts.append(acc)  # [VERIFY PATCH] row after a trailing newline (Jelly may end a function there)
        texts[fidx] = ("\n".join(lines), starts)

    def rc(fidx, off):
        starts = texts[fidx][1]
        r = bisect.bisect_right(starts, off) - 1
        return r + 1, off - starts[r] + 1          # (1-based row, 1-based col)

    def off_of(fidx, row, col):
        return texts[fidx][1][row - 1] + col - 1

    def fid_starting_near(fidx, off):
        idx = fn_index.get(fidx)
        if not idx:
            return None
        row, col = rc(fidx, off)
        keys, items = idx
        i = bisect.bisect_left(keys, (row, col))
        if i < len(items) and items[i][0] == row and items[i][1] <= col + _FUNC_START_TOL:
            return items[i][4]
        return None

    def func_span(fid):
        loc = parse_func_location(functions.get(str(fid), ""))
        if not loc or loc["file_idx"] not in texts:
            return None
        return (off_of(loc["file_idx"], loc["start_row"], loc["start_col"]),
                off_of(loc["file_idx"], loc["end_row"], loc["end_col"]))

    def enclosing(fidx, off):
        row, col = rc(fidx, off)
        return _find_enclosing_function(f"{fidx}:{row}:{col}:{row}:{col}", jelly, range_index)

    def finditer(pattern, text, segs, need=None):
        """구간별 정규식 탐색. need 는 패턴이 반드시 그대로 담는 고정 문자열로, 그 문자열이 없는
        구간은 정규식을 돌리지 않고 건너뛴다(결과는 같고 속도만 다르다)."""
        rx = pattern if hasattr(pattern, "finditer") else _compile_cached(pattern)
        for s, e in segs:
            if need is not None and text.find(need, s, e) < 0:
                continue
            yield from rx.finditer(text, s, e)

    # 1. 구간: 모듈(머리에 이어지는 모듈 함수의 Jelly 범위) + 파일별 모듈 밖 구간
    scopes = []
    for fidx, (text, _) in texts.items():
        mods = []
        for m in _MOD_HEAD_RE.finditer(text):
            params = m.group("pa") or m.group("pb") or m.group("pc") or ""
            # 머리 안(키 ~ 본문 '{')에서 시작하는 함수 가운데 가장 바깥 것 = 모듈 함수
            best = None
            idx = fn_index.get(fidx)
            if idx:
                keys, items = idx
                r0, c0 = rc(fidx, m.start("key"))
                r1, c1 = rc(fidx, m.end())
                i = bisect.bisect_left(keys, (r0, c0))
                while i < len(items) and (items[i][0], items[i][1]) < (r1, c1):
                    sp = func_span(items[i][4])
                    if sp and (best is None or sp[1] > best[1]):
                        best = sp
                    i += 1
            if not best or best[1] <= m.end():
                continue
            mods.append({"fidx": fidx, "key": _norm_mod_key(m.group("key")),
                         "params": [p.strip() for p in params.split(",") if p.strip()],
                         "s": m.end(), "e": best[1]})
        mods.sort(key=lambda d: (d["s"], -d["e"]))
        # 안쪽 모듈(다른 모듈 구간에 들어 있는 모듈)은 바깥 모듈의 구간에서 뺀다
        for i, d in enumerate(mods):
            holes, j = [], i + 1
            while j < len(mods) and mods[j]["s"] < d["e"]:
                holes.append((mods[j]["s"], mods[j]["e"]))
                j += 1
            d["segs"] = _subtract_spans(d["s"], d["e"], holes)
        top = []
        for d in mods:
            if not top or d["s"] >= top[-1][1]:
                top.append((d["s"], d["e"]))
        outside = _subtract_spans(0, len(text), top)
        helpers = _defaultdict(set)
        for hm in _RUNTIME_HELPER_RE.finditer(text):
            helpers[hm.group(1)].add(hm.group(2))
        req_names = {_WEBPACK_RUNTIME_REQUIRE} | {n for n, hs in helpers.items() if len(hs) >= 3}
        scopes.extend(mods)
        scopes.append({"fidx": fidx, "key": None, "params": [], "s": 0, "e": len(text),
                       "segs": outside, "req": sorted(req_names)})
    modules = [sc for sc in scopes if sc["key"] is not None]

    # 2. 모듈별 내보내기 · 구간별 가져오기
    def resolve_local(mod, name):
        """모듈 구간 안의 선언으로 이름을 함수(또는 클래스) id 로. (fid, is_class)"""
        text = texts[mod["fidx"]][0]
        n = _re.escape(name)
        for pat, kind in (
            (r'(?:async\s+)?function\s*\*?\s*' + n + r'\s*\(', "func"),
            (r'(?<![\w$.])' + n + r'\s*=\s*(?=' + _FUNC_VALUE_RE.pattern + r')', "assign"),
            (r'\bclass\s+' + n + r'\b', "class"),
        ):
            for dm in finditer(pat, text, mod["segs"], need=name):
                at = dm.end() if kind == "assign" else dm.start()
                fid = fid_starting_near(mod["fidx"], at)
                if fid:
                    return fid, kind == "class"
        return None, False

    for sc in scopes:
        text = texts[sc["fidx"]][0]
        segs, params = sc["segs"], sc["params"]
        M = params[0] if len(params) > 0 else None
        E = params[1] if len(params) > 1 else None
        reqs = sc.get("req") or ([params[2]] if len(params) > 2 else [])
        raw = {}   # export name → ("local", name) | ("reexport", alias, name) | ("fid", fid)

        def put_value(name, local, prop):
            if prop:
                raw.setdefault(name, ("reexport", local, prop))
            else:
                raw.setdefault(name, ("local", local))

        if sc["key"] is not None and reqs and E:
            R = reqs[0]
            for dm in finditer(r'(?<![\w$.])' + _re.escape(R) + r'\.d\(\s*' + _re.escape(E) + r'\s*,\s*\{',
                               text, segs, need=R + ".d("):
                body = _balanced_body(text, dm.end() - 1)
                for pm in _ESM_PAIR_RE.finditer(body or ""):
                    put_value(pm.group(1) or pm.group(2), pm.group(3) or pm.group(5), pm.group(4) or pm.group(6))
            for dm in finditer(r'(?<![\w$.])' + _re.escape(R) + r'\.d\(\s*' + _re.escape(E)
                               + r'\s*,\s*"([^"]+)"\s*,\s*function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE,
                               text, segs, need=R + ".d("):
                put_value(dm.group(1), dm.group(2), dm.group(3))
        # webpack ESM 모듈(r.d 내보내기 표가 있는 모듈)은 CommonJS 내보내기를 쓰지 않는다. 안쪽 함수의
        # 같은 축약 이름(t.x=…)을 내보내기로 오인하지 않도록 ESM 모듈에서는 아래를 건너뛴다.
        is_esm = bool(raw)
        if sc["key"] is not None and M and not is_esm:
            for dm in finditer(r'(?<![\w$.])' + _re.escape(M) + r'\.exports\s*=\s*\{', text, segs,
                               need=M + ".exports"):
                ob = dm.end() - 1
                body = _balanced_body(text, ob)
                for piece, poff in _split_top_level(body or ""):
                    km = _re.match(r'\s*(?:(' + _JS_ID + r')|"([^"]+)")\s*(:)?\s*', piece)
                    if not km:
                        continue
                    name = km.group(1) or km.group(2)
                    if not km.group(3):                       # {a, b} 단축형
                        if km.group(1) and km.end() == len(piece.rstrip()):
                            raw.setdefault(name, ("local", name))
                        continue
                    vstart = ob + 1 + poff + km.end()
                    rest = piece[km.end():]
                    vm = _re.match(_EXPORT_VALUE + r'\s*$', rest.strip()) if rest.strip() else None
                    if vm:
                        put_value(name, vm.group(1), vm.group(2))
                    elif _FUNC_VALUE_RE.match(rest):
                        fid = fid_starting_near(sc["fidx"], vstart)
                        if fid:
                            raw.setdefault(name, ("fid", fid))
            for tgt in [x for x in (E, M + ".exports") if x]:
                for am in finditer(r'(?<![\w$.])' + _re.escape(tgt) + r'\.(' + _JS_ID + r')\s*=\s*', text, segs,
                                   need=tgt + "."):
                    vstart = am.end()
                    vm = _re.match(_EXPORT_VALUE + r'\s*(?=[,;)}\n]|$)', text[vstart:vstart + 200])
                    if vm and vm.group(1) not in ("void", "function", "async", "new", "typeof"):
                        put_value(am.group(1), vm.group(1), vm.group(2))
                    elif _FUNC_VALUE_RE.match(text, vstart):
                        fid = fid_starting_near(sc["fidx"], vstart)
                        if fid:
                            raw.setdefault(am.group(1), ("fid", fid))
            if E:
                for dm in finditer(r'Object\.defineProperty\(\s*' + _re.escape(E) + r'\s*,\s*"([^"]+)"\s*,\s*\{'
                                   r'[^{}]{0,120}?get\s*:\s*function\s*\(\)\s*\{\s*return\s+' + _EXPORT_VALUE,
                                   text, segs, need="Object.defineProperty("):
                    put_value(dm.group(1), dm.group(2), dm.group(3))
        sc["raw_exports"] = raw

        aliases, interop, getters = {}, {}, {}
        for R in reqs:
            for am in finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*' + _re.escape(R)
                               + r'\(\s*(' + _MOD_KEY + r')\s*\)', text, segs, need=R + "("):
                aliases.setdefault(am.group(1), _norm_mod_key(am.group(2)))
            for im in finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*' + _re.escape(R)
                               + r'\.n\(\s*(' + _JS_ID + r')\s*\)', text, segs, need=R + ".n("):
                if im.group(2) in aliases:
                    interop.setdefault(im.group(1), aliases[im.group(2)])
        if aliases:
            for gm in finditer(_GETTER_RE, text, segs):
                name = gm.group(1) or gm.group(2)
                if name in ("if", "for", "while", "switch", "catch", "function", "return"):
                    continue
                last = gm.group(3).split("||")[-1].strip()
                vm = _re.fullmatch(r'(' + _JS_ID + r')\s*(\(\s*\))?', last)
                if not vm:
                    continue
                if vm.group(2) and vm.group(1) in interop:
                    getters.setdefault(name, interop[vm.group(1)])
                elif not vm.group(2) and vm.group(1) in aliases:
                    getters.setdefault(name, aliases[vm.group(1)])
        sc["aliases"], sc["interop"], sc["getters"] = aliases, interop, getters

    by_key = _defaultdict(list)
    for mod in modules:
        if mod["raw_exports"]:
            by_key[mod["key"]].append(mod)

    _identical = {}

    def all_identical(defs):
        """정의들이 같은 모듈의 복사본인가(진입점마다 공유 청크를 다시 실은 번들). 본문이 같아야 한다."""
        k = tuple(id(d) for d in defs)
        if k not in _identical:
            first = texts[defs[0]["fidx"]][0][defs[0]["s"]:defs[0]["e"]]
            _identical[k] = all(texts[d["fidx"]][0][d["s"]:d["e"]] == first for d in defs[1:])
        return _identical[k]

    def pick(key, fidx, at=None):
        """KEY 의 정의 하나. 같은 파일 → 같은 줄(메가라인 번들에서는 한 줄이 청크 스크립트 하나)
        순으로 좁히고, 그래도 여럿이면 본문이 같은 복사본일 때만 첫 것을 쓴다."""
        defs = by_key.get(key) or []
        cands = [d for d in defs if d["fidx"] == fidx] or defs
        if len(cands) > 1 and at is not None:
            row = rc(fidx, at)[0]
            near = [d for d in cands if d["fidx"] == fidx and rc(fidx, d["s"])[0] == row]
            cands = near or cands
        if len(cands) == 1:
            return cands[0]
        if cands and all_identical(cands):
            return cands[0]
        return None

    _resolved = {}

    def resolve_export(mod, name, depth=0):
        """(fid, is_class) 또는 (None, False). 재내보내기는 최대 4단계 따라간다."""
        k = (id(mod), name)
        if k in _resolved:
            return _resolved[k]
        _resolved[k] = (None, False)
        ent = mod["raw_exports"].get(name)
        res = (None, False)
        if ent and ent[0] == "fid":
            res = (ent[1], False)
        elif ent and ent[0] == "local":
            res = resolve_local(mod, ent[1])
        elif ent and ent[0] == "reexport" and depth < 4:
            key = mod["aliases"].get(ent[1])
            tgt = pick(key, mod["fidx"], mod["s"]) if key else None
            if tgt:
                res = resolve_export(tgt, ent[2], depth + 1)
        _resolved[k] = res
        return res

    _class_methods = {}

    def class_methods(class_fid):
        if class_fid in _class_methods:
            return _class_methods[class_fid]
        methods = {}
        loc = parse_func_location(functions.get(str(class_fid), ""))
        if loc and loc["file_idx"] in texts:
            fidx = loc["file_idx"]
            text = texts[fidx][0]
            keys, items = fn_index[fidx]
            i = bisect.bisect_right(keys, (loc["start_row"], loc["start_col"]))
            while i < len(items) and (items[i][0], items[i][1]) <= (loc["end_row"], loc["end_col"]):
                at = off_of(fidx, items[i][0], items[i][1])
                mm = _CLASS_METHOD_HEAD_RE.match(text, at, min(len(text), at + 200))
                if mm and mm.group(1) not in ("function", "constructor") and mm.group(1) not in methods:
                    methods[mm.group(1)] = items[i][4]
                i += 1
        _class_methods[class_fid] = methods
        return methods

    # 3. 호출 지점
    edges, records = set(), []
    n_sites = _defaultdict(int)

    def add(caller, callee, method, fidx, dot_off, etype):
        if not caller or str(caller) == str(callee):
            return
        row, col1 = rc(fidx, dot_off)
        col0 = col1 - 1                      # 줄 안 0-based 위치(호출 지점 스니펫 추출 규약)
        edges.add((str(caller), str(callee)))
        records.append({
            "caller": str(caller), "callee": str(callee), "edge_type": etype, "method": method,
            "location": f"{fidx}:{row}:{col0}:{row}:{col0 + len(method) + 1}",
        })

    def alt_of(names):
        return "|".join(_re.escape(a) for a in sorted(names, key=len, reverse=True))

    for sc in scopes:
        fidx = sc["fidx"]
        text = texts[fidx][0]
        segs = sc["segs"]
        tgt = {}
        for kind, table in (("alias", sc["aliases"]), ("interop", sc["interop"]), ("getter", sc["getters"])):
            for name, key in table.items():
                mod = pick(key, fidx, sc["s"] if sc["key"] is not None else None)
                if mod is not None:
                    tgt[(kind, name)] = mod
        if not tgt:
            continue
        pats = []
        names = {k: [n for (kk, n) in tgt if kk == k] for k in ("alias", "interop", "getter")}
        if names["alias"]:
            a = alt_of(names["alias"])
            pats.append(("alias", r'\(\s*0\s*,\s*(' + a + r')\.(' + _JS_ID + r')\s*\)\s*\('))
            pats.append(("alias", r'(?<![\w$.])(' + a + r')\.(' + _JS_ID + r')\s*\('))
        if names["interop"]:
            a = alt_of(names["interop"])
            pats.append(("interop", r'(?<![\w$.])(' + a + r')\(\s*\)\.(' + _JS_ID + r')\s*\('))
            pats.append(("interop", r'\(\s*0\s*,\s*(' + a + r')\(\s*\)\.(' + _JS_ID + r')\s*\)\s*\('))
        if names["getter"]:
            a = alt_of(names["getter"])
            pats.append(("getter", r'(?<![\w$])(' + a + r')\(\s*\)\s*\.\s*(' + _JS_ID + r')\s*\('))
        for kind, pat in pats:
            for cm in finditer(pat, text, segs):
                mod = tgt[(kind, cm.group(1))]
                callee, is_class = resolve_export(mod, cm.group(2))
                if not callee or is_class:
                    continue
                n_sites[kind] += 1
                dot = text.index(".", cm.end(1), cm.end(2))
                add(enclosing(fidx, cm.start()), callee, cm.group(2), fidx, dot, "webpack_export_alias")
        if names["alias"]:
            new_re = _re.compile(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*new\s+(' + alt_of(names["alias"])
                                 + r')\.(' + _JS_ID + r')\b')
            for nm in finditer(new_re, text, segs):
                class_fid, is_class = resolve_export(tgt[("alias", nm.group(2))], nm.group(3))
                if not class_fid or not is_class:
                    continue
                methods = class_methods(class_fid)
                scope = enclosing(fidx, nm.start()) if methods else None
                span = func_span(scope) if scope else None
                if not span:
                    continue
                var_re = _re.compile(r'(?<![\w$.])' + _re.escape(nm.group(1)) + r'\.(' + _JS_ID + r')\s*\(')
                for vm in var_re.finditer(text, span[0], span[1]):
                    callee = methods.get(vm.group(1))
                    if not callee:
                        continue
                    n_sites["instance"] += 1
                    add(enclosing(fidx, vm.start()), callee, vm.group(1), fidx, vm.start() + len(nm.group(1)),
                        "webpack_instance_method")

    n_exports = sum(len(m["raw_exports"]) for m in modules)
    n_aliases = sum(len(sc["aliases"]) for sc in scopes)
    print(f"    [*] 모듈 {len(modules)}개, 내보내기 {n_exports}개, 가져오기 별칭 {n_aliases}개 "
          f"(상호운용 {sum(len(sc['interop']) for sc in scopes)}, 게터 {sum(len(sc['getters']) for sc in scopes)})")
    n_inst = len({(r["caller"], r["callee"]) for r in records if r["edge_type"] == "webpack_instance_method"})
    print(f"    [*] 모듈 간 호출 지점 {dict(n_sites)} → 간선 {len(edges)}개 (인스턴스 메서드 {n_inst}개)")
    return edges, records


# ── 이름 보존 래퍼·콜백 인자 간선 보완 ────────────────────────────────────────────
#
# 크로스 모듈 간선과 같은 방식으로, Jelly 가 잇지 못한 호출 두 가지를 소스 문법으로 복원한다.
#
#   이름 보존 래퍼  esbuild 등이 함수 이름을 남기려고 내는 헬퍼
#                     H = (a, b) => D(a, "name", {…})   (D = Object.defineProperty)
#                   는 첫 인자 함수를 그대로 돌려준다. 그래서 V = H(<함수 리터럴>, "…") 로 대입된 V 의
#                   호출 V(…) 은 그 함수 리터럴의 호출이다. Jelly 는 defineProperty 의 반환값을
#                   따라가지 않아 이 간선이 없다. V 가 파일 안에서 한 번만 대입되고 다른 곳에서
#                   매개변수·함수 선언으로 다시 묶이지 않을 때만 잇는다(모호하면 연결하지 않음).
#   콜백 인자      Jelly 가 호출자를 하나도 찾지 못한 함수 리터럴이 다른 호출의 인자로 넘겨지면
#                   (f(…, x => …)), 넘긴 함수가 그 콜백을 실행시키는 것으로 보고 간선을 더한다.
#                   받는 쪽 메서드를 정적으로 풀 수 없는 경우(인자 객체의 메서드 등)에 해당한다.
#
# 두 규칙 모두 Jelly fun2fun·크로스 모듈 간선에 이미 있는 간선은 더하지 않는다.

_NAME_HELPER_RE = _re.compile(
    r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*\(\s*(' + _JS_ID + r')\s*,\s*' + _JS_ID
    + r'\s*\)\s*=>\s*(' + _JS_ID + r')\(\s*\2\s*,\s*["\']name["\']')
_CALLBACK_HEAD_RE = _re.compile(
    r'(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|' + _JS_ID + r'\s*=>)')
_NOT_CALLEE = {"if", "for", "while", "switch", "catch", "function", "return", "typeof",
               "await", "yield", "new", "in", "of", "do", "else", "case", "void", "delete"}
_PARAM_LIST_RE = _re.compile(r'\(([^()]{0,300})\)\s*(?:=>|\{)')
_CALLBACK_BACKSCAN = 4000   # 콜백 앞쪽에서 여는 괄호를 찾는 최대 거리(문자)
_BRACKET_RE = _re.compile(r'[()\[\]{}]')


def build_helper_callback_edges(jelly, sources, caller_of, callee_of):
    """이름 보존 래퍼 호출과 콜백 인자로 빠진 간선을 복원한다. 반환: (edge set, records)."""
    functions = jelly.get("functions", {})
    range_index = _build_function_range_index(jelly)
    fn_index = _function_start_index(jelly)

    texts = {}
    for fidx, src in sources.items():
        starts, acc = [], 0
        for ln in src["lines"]:
            starts.append(acc)
            acc += len(ln) + 1
        texts[fidx] = ("\n".join(src["lines"]), starts)

    def rc(fidx, off):
        starts = texts[fidx][1]
        r = bisect.bisect_right(starts, off) - 1
        return r + 1, off - starts[r] + 1

    def off_of(fidx, row, col):
        return texts[fidx][1][row - 1] + col - 1

    def enclosing(fidx, off):
        row, col = rc(fidx, off)
        return _find_enclosing_function(f"{fidx}:{row}:{col}:{row}:{col}", jelly, range_index)

    def fid_starting_at(fidx, off):
        idx = fn_index.get(fidx)
        if not idx:
            return None
        row, col = rc(fidx, off)
        keys, items = idx
        i = bisect.bisect_left(keys, (row, col))
        if i < len(items) and items[i][0] == row and items[i][1] <= col + _FUNC_START_TOL:
            return items[i][4]
        return None

    edges, records = set(), []
    counts = _defaultdict(int)

    def add(caller, callee, name, fidx, off, etype):
        caller, callee = str(caller or ""), str(callee)
        if not caller or caller == callee or callee in callee_of.get(caller, ()) \
                or (caller, callee) in edges:
            return
        row, col1 = rc(fidx, off)
        col0 = col1 - 1
        edges.add((caller, callee))
        counts[etype] += 1
        records.append({"caller": caller, "callee": callee, "edge_type": etype, "method": name,
                        "location": f"{fidx}:{row}:{col0}:{row}:{col0 + len(name)}"})

    helpers_by_file = {}
    for fidx, (text, _) in texts.items():
        # 1. 이름 보존 래퍼 헬퍼: H = (a, b) => D(a, "name", …), D = Object.defineProperty
        helpers = set()
        for m in _NAME_HELPER_RE.finditer(text):
            if _re.search(r'(?<![\w$.])' + _re.escape(m.group(3)) + r'\s*=\s*Object\.defineProperty\b', text):
                helpers.add(m.group(1))
        helpers_by_file[fidx] = helpers
        if not helpers:
            continue
        # 2. V = H(<함수 리터럴>, …) 대입
        hx = "|".join(_re.escape(h) for h in sorted(helpers, key=len, reverse=True))
        bound = _defaultdict(set)
        for m in _re.finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*=\s*(?:' + hx + r')\(\s*', text):
            if _CALLBACK_HEAD_RE.match(text, m.end()):
                fid = fid_starting_at(fidx, m.end())
                if fid:
                    bound[m.group(1)].add(fid)
        bound = {n: f for n, f in bound.items() if len(f) == 1}
        if not bound:
            continue
        # 파일을 한 번만 훑어 각 이름의 대입·호출·함수 선언·매개변수 묶임을 센다.
        n_assign, calls, rebound = _defaultdict(int), _defaultdict(list), set()
        for m in _re.finditer(r'(?<![\w$.])(' + _JS_ID + r')\s*(=(?![=>])|\()', text):
            name = m.group(1)
            if name in bound:
                if m.group(2) == "(":
                    calls[name].append(m.start())
                else:
                    n_assign[name] += 1
        for m in _re.finditer(r'function\s*\*?\s*(' + _JS_ID + r')\s*\(', text):
            if m.group(1) in bound:
                rebound.add(m.group(1))
        for pm in _PARAM_LIST_RE.finditer(text):
            rebound.update(n for n in _re.findall(_JS_ID, pm.group(1)) if n in bound)
        for m in _re.finditer(r'(?<![\w$])(' + _JS_ID + r')\s*=>', text):
            if m.group(1) in bound:
                rebound.add(m.group(1))
        for name, fids in bound.items():
            if n_assign[name] != 1 or name in rebound:
                continue
            target = next(iter(fids))
            # 3. V(…) 호출 → 감싸는 함수에서 그 함수 리터럴로
            for pos in calls[name]:
                add(enclosing(fidx, pos), target, name, fidx, pos, "name_wrapper_call")

    # 4. 콜백 인자: Jelly 가 호출자를 찾지 못한 함수 리터럴이 호출의 인자 자리에 있는 경우
    for fid, loc_str in functions.items():
        fid = str(fid)
        if caller_of.get(fid):
            continue
        loc = parse_func_location(loc_str)
        if not loc or loc["file_idx"] not in texts:
            continue
        fidx = loc["file_idx"]
        text = texts[fidx][0]
        s = off_of(fidx, loc["start_row"], loc["start_col"])
        if not _CALLBACK_HEAD_RE.match(text, s):
            continue
        j = s - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0 or text[j] not in "(,":
            continue
        # 인자 목록을 여는 괄호 찾기(같은 깊이의 쉼표는 건너뜀). 괄호 위치만 정규식으로 뽑아
        # 거꾸로 본다(문자 단위 파이썬 루프는 대형 번들에서 수십 초가 걸렸다).
        if text[j] == "(":
            k = j
        else:
            depth, k = 0, -1
            lo = max(0, s - _CALLBACK_BACKSCAN)
            for pos in reversed([m.start() for m in _BRACKET_RE.finditer(text, lo, j)]):
                ch = text[pos]
                if ch in ")]}":
                    depth += 1
                elif depth == 0:
                    k = pos
                    break
                else:
                    depth -= 1
        if k < 0 or text[k] != "(":
            continue
        e = k - 1
        while e >= 0 and text[e].isspace():
            e -= 1
        if e < 0:
            continue
        if text[e] in ")]":
            name = text[e]
        else:
            nm = _re.search(_JS_ID + r'$', text[max(0, e - 80):e + 1])
            if not nm or nm.group(0) in _NOT_CALLEE or nm.group(0) in helpers_by_file.get(fidx, ()):
                continue
            name = nm.group(0)
            before = text[max(0, e - len(name) - 12):e - len(name) + 1]
            if _re.search(r'function\s*\*?\s*$', before):
                continue
        add(enclosing(fidx, k), fid, name, fidx, k if name in ")]" else e - len(name) + 1,
            "callback_argument")

    print(f"    [*] 이름 보존 래퍼·콜백 인자 간선 {dict(counts)} → 간선 {len(edges)}개")
    return edges, records


# ── [VERIFY PATCH] DI(의존성 주입) 속성 간선 ─────────────────────────────────────
# TypeScript/esbuild 데코레이터 헬퍼가 남기는 속성 주입 선언
#     H([inject(Svc)], Target.prototype, "prop", 2)      (__decorate / __decorateClass)
# 은 런타임에 Target 인스턴스의 this.prop 에 Svc 인스턴스를 넣는다. Jelly 는 이 값을 정적으로
# 잇지 못해 this.prop.m(…) 호출에서 Svc 의 메서드 m 으로 가는 간선이 없다. 선언과 클래스 본문을
# 소스 문법으로 읽어 그 간선을 복원한다. 주입 대상이 클래스로 풀리고 그 클래스에 같은 이름의
# 메서드가 있을 때만 잇는다(토큰·심볼 주입, 생성자 매개변수 주입은 다루지 않는다).
_DI_PROP_DECL_RE = _re.compile(
    r'\(\[([^\[\]]{1,300})\]\s*,\s*(' + _JS_ID + r')\.prototype\s*,\s*"(' + _JS_ID + r')"\s*,'
    r'\s*(?:\d+|void 0|null|undefined)\s*\)')
_DI_INJECT_ITEM_RE = _re.compile(r'(' + _JS_ID + r')\(\s*(' + _JS_ID + r')\s*\)')
_DI_CLASS_DEF_RE = _re.compile(
    r'(?:\bclass\s+(' + _JS_ID + r')|(?<![\w$.])(' + _JS_ID + r')\s*=\s*class\b(?:\s+' + _JS_ID + r')?)'
    r'(?:\s+extends\b[^{]{0,200})?\s*\{')
_DI_METHOD_NAME_RE = _re.compile(
    r'\s*(?:static\s+)?(?:async\s+)?(?:get\s+|set\s+)?\*?\s*(' + _JS_ID + r')\s*\(')
_DI_CLASS_BODY_LIMIT = 2_000_000


def _balanced_close(text, open_idx, limit):
    """text[open_idx] == '{' 의 짝 '}' 위치(따옴표 보호, _balanced_body 와 같은 규칙). 못 닫으면 None."""
    body = _balanced_body(text, open_idx, limit=limit)
    return None if body is None else open_idx + 1 + len(body)


def build_di_injection_edges(jelly, sources, caller_of, callee_of):
    """DI 속성 주입으로 빠진 this.prop.m(…) → Svc.m 간선을 복원한다. 반환: (edge set, records)."""
    range_index = _build_function_range_index(jelly)
    fn_index = _function_start_index(jelly)

    texts = {}
    for fidx, src in sources.items():
        starts, acc = [], 0
        for ln in src["lines"]:
            starts.append(acc)
            acc += len(ln) + 1
        starts.append(acc)
        texts[fidx] = ("\n".join(src["lines"]), starts)

    def rc(fidx, off):
        starts = texts[fidx][1]
        r = bisect.bisect_right(starts, off) - 1
        return r + 1, off - starts[r] + 1

    def off_of(fidx, row, col):
        return texts[fidx][1][row - 1] + col - 1

    def enclosing(fidx, off):
        row, col = rc(fidx, off)
        return _find_enclosing_function(f"{fidx}:{row}:{col}:{row}:{col}", jelly, range_index)

    edges, records = set(), []
    counts = _defaultdict(int)

    def add(caller, callee, name, fidx, off):
        caller, callee = str(caller or ""), str(callee)
        if not caller or caller == callee or callee in callee_of.get(caller, ()) \
                or (caller, callee) in edges:
            return
        row, col1 = rc(fidx, off)
        edges.add((caller, callee))
        counts["di_property_injection"] += 1
        records.append({"caller": caller, "callee": callee, "edge_type": "di_property_injection",
                        "method": name, "location": f"{fidx}:{row}:{col1 - 1}:{row}:{col1 - 1 + len(name)}"})

    for fidx, (text, _) in texts.items():
        decls = list(_DI_PROP_DECL_RE.finditer(text))
        if not decls:
            continue
        class_defs = _defaultdict(list)          # 이름 → [(여는 중괄호 위치)]
        for m in _DI_CLASS_DEF_RE.finditer(text):
            class_defs[m.group(1) or m.group(2)].append(m.end() - 1)
        span_cache, method_cache = {}, {}

        def class_span(open_idx):
            if open_idx not in span_cache:
                close = _balanced_close(text, open_idx, _DI_CLASS_BODY_LIMIT)
                span_cache[open_idx] = (open_idx, close) if close else None
            return span_cache[open_idx]

        def pick_def(name, at, preceding_only):
            opens = class_defs.get(name) or []
            before = [o for o in opens if o < at]
            if before:
                return before[-1]
            return None if preceding_only or not opens else min(opens, key=lambda o: abs(o - at))

        def class_methods(open_idx):
            """클래스 본문의 최상위 메서드 이름 → Jelly 함수 id (Jelly 함수 시작 위치 기준)."""
            if open_idx in method_cache:
                return method_cache[open_idx]
            out = {}
            span = class_span(open_idx)
            idx = fn_index.get(fidx)
            if span and idx:
                keys, items = idx
                lo = bisect.bisect_left(keys, rc(fidx, span[0]))
                hi = bisect.bisect_right(keys, rc(fidx, span[1]))
                top_end = -1
                for srow, scol, erow, ecol, fid in items[lo:hi]:
                    s_off, e_off = off_of(fidx, srow, scol), off_of(fidx, erow, ecol)
                    if s_off < top_end:          # Jelly 끝 열은 배타적: 붙어 있는 다음 메서드는 끝==시작
                        continue                 # 다른 메서드 안에 중첩된 함수
                    top_end = e_off
                    nm = _DI_METHOD_NAME_RE.match(text, s_off)
                    if nm and nm.group(1) not in ("function", "constructor"):
                        out.setdefault(nm.group(1), fid)
            method_cache[open_idx] = out
            return out

        for d in decls:
            target, prop = d.group(2), d.group(3)
            t_open = pick_def(target, d.start(), preceding_only=True)
            t_span = class_span(t_open) if t_open is not None else None
            if not t_span:
                continue
            call_re = _compile_cached(r'this\s*\.\s*' + _re.escape(prop) + r'\s*(?:\?\.|\.)\s*(' + _JS_ID + r')\s*\(')
            calls = [(cm.group(1), cm.start(1)) for cm in call_re.finditer(text, t_span[0], t_span[1])]
            if not calls:
                continue
            for item in _DI_INJECT_ITEM_RE.finditer(d.group(1)):
                svc = item.group(2)
                s_open = pick_def(svc, d.start(), preceding_only=False)
                methods = class_methods(s_open) if s_open is not None else {}
                for name, off in calls:
                    callee = methods.get(name)
                    if callee:
                        add(enclosing(fidx, off), callee, name, fidx, off)

    print(f"    [*] DI 속성 주입 간선 {dict(counts)} → 간선 {len(edges)}개")
    return edges, records


# 멀티라인 함수 역방향 스캔 상한. 함수 범위는 중첩 구조라 call 을 감싸는 가장
# 타이트한 함수는 "call 보다 앞서 시작하는 것들 중 start 가 가장 큰 container".
# 정렬 후 역방향으로 K 개만 보면 충분하다(모듈 wrapper 수만 개 선형 스캔 회피).
_ENCLOSING_SCAN_CAP = 600


def _build_function_range_index(jelly):
    by_file_row = defaultdict(list)
    multiline_by_file = defaultdict(list)
    for fid, func_loc in jelly.get("functions", {}).items():
        func = parse_func_location(func_loc)
        if not func:
            continue
        if func["start_row"] == func["end_row"]:
            # (start_col, end_col, fid_num, fid)
            by_file_row[(func["file_idx"], func["start_row"])].append(
                (func["start_col"], func["end_col"], int(fid), str(fid))
            )
        else:
            # (start_row, start_col, end_row, end_col, fid_num, fid)
            multiline_by_file[func["file_idx"]].append(
                (func["start_row"], func["start_col"],
                 func["end_row"], func["end_col"], int(fid), str(fid))
            )
    # 단일행: start_col 오름차순 정렬 + bisect 용 key 배열. 한 줄짜리 번들(22MB 한 줄)은
    # 모든 함수가 같은 row 버킷에 10만 개까지 몰리므로, 매 조회마다 선형 스캔하면 치명적.
    by_file_row_sorted = {}
    for key, items in by_file_row.items():
        items.sort(key=lambda it: it[0])
        by_file_row_sorted[key] = ([it[0] for it in items], items)
    # 멀티라인: (start_row,start_col) 오름차순 정렬 + bisect 용 key 배열.
    multiline_sorted = {}
    for fidx, funcs in multiline_by_file.items():
        funcs.sort(key=lambda f: (f[0], f[1]))
        keys = [(f[0], f[1]) for f in funcs]
        multiline_sorted[fidx] = (keys, funcs)
    return by_file_row_sorted, multiline_sorted


def _find_enclosing_function(call_loc, jelly, range_index=None):
    """Return the smallest function range containing a Jelly call location.

    단일행 함수는 행 인덱스(by_file_row)로 즉시 조회. 멀티라인 함수는 (start_row,
    start_col) 정렬 배열에서 call 시작점 이하를 bisect 로 찾아 역방향으로 최대
    _ENCLOSING_SCAN_CAP 개만 검사한다. 중첩 구조라 가장 타이트한 container 가 그 안에
    있다. 모듈 wrapper 수만 개를 매번 선형 스캔하던 비용(병목)을 제거.
    """
    call = parse_func_location(call_loc)
    if not call:
        return None
    if range_index is None:
        range_index = _build_function_range_index(jelly)
    by_file_row, multiline_sorted = range_index
    candidates = []

    # 단일행 container (call 과 같은 행에서 시작·종료). start_col 정렬 배열에서 call
    # 시작열 이하를 bisect 로 찾아 역방향 스캔(중첩 구조라 가장 타이트한 게 가까이 있음).
    row_entry = by_file_row.get((call["file_idx"], call["start_row"]))
    if row_entry:
        cols, items = row_entry
        # 단일행 함수(end_row==start_row)는 call 이 같은 행에서 끝날 때만 감쌀 수 있다.
        if call["end_row"] <= call["start_row"]:
            hi = bisect.bisect_right(cols, call["start_col"])
            scanned = 0
            i = hi - 1
            while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
                start_col, end_col, fid_num, fid = items[i]
                if end_col >= call["end_col"]:
                    candidates.append((0, end_col - start_col, fid_num, fid))
                i -= 1
                scanned += 1

    # 멀티라인 container: 정렬 배열에서 call 시작점 이하를 역방향 스캔
    keys_funcs = multiline_sorted.get(call["file_idx"])
    if keys_funcs:
        keys, funcs = keys_funcs
        hi = bisect.bisect_right(keys, (call["start_row"], call["start_col"]))
        scanned = 0
        i = hi - 1
        while i >= 0 and scanned < _ENCLOSING_SCAN_CAP:
            sr, sc, er, ec, fid_num, fid = funcs[i]
            ends_after = (er > call["end_row"]) or (er == call["end_row"] and ec >= call["end_col"])
            if ends_after:
                candidates.append((er - sr, ec, fid_num, fid))
            i -= 1
            scanned += 1

    return min(candidates)[3] if candidates else None


def _callsite_code_and_args(location, sources, method_hint=None):
    snippet, snippet_start = get_callsite_snippet(location, sources)
    if not snippet:
        return "", []
    loc = parse_func_location(location)
    if not loc:
        return "", []
    call_col = loc["start_col"]
    if method_hint:
        marker = f".{method_hint}("
        relative = snippet.find(marker, max(0, call_col - snippet_start - 20))
        if relative >= 0:
            call_col = snippet_start + relative + 1
    args = extract_call_args(snippet, call_col, snippet_start)
    compact = " ".join(snippet.split())
    return compact[:600], args


def build_call_site_map(jelly, sources, cross_records=None, relevant_fids=None):
    calls    = jelly.get("calls", {})
    call2fun = jelly.get("call2fun", [])
    cid2func = {str(p[0]): str(p[1]) for p in call2fun if len(p) >= 2}
    cid2loc  = {str(k): v for k, v in calls.items()}
    by_callee = defaultdict(list)
    by_edge = defaultdict(list)
    range_index = _build_function_range_index(jelly)
    relevant_fids = set(relevant_fids or [])
    # 출력은 callee/edge 당 [:20] 만 유지하므로, 인기 callee(번들에서 수만 번 호출)마다
    # _find_enclosing_function(비싼 멀티라인 스캔)을 다 돌 필요가 없다. callee 당 수집을
    # 일찍 캡해서 3만+ 호출 -> 수백 호출로 줄인다(결과 품질 동일, 증거 샘플은 충분).
    MAX_SITES_PER_CALLEE = 40
    for cid, loc in cid2loc.items():
        if cid in cid2func:
            callee = cid2func[cid]
            if relevant_fids and callee not in relevant_fids:
                continue
            if len(by_callee[callee]) >= MAX_SITES_PER_CALLEE:
                continue
            caller = _find_enclosing_function(loc, jelly, range_index)
            code, args = _callsite_code_and_args(loc, sources)
            record = {
                "call_id": cid,
                "caller": caller,
                "callee": callee,
                "edge_type": "jelly_resolved",
                "location": loc,
                "code": code,
                "arguments": args,
            }
            by_callee[callee].append(record)
            if caller:
                by_edge[f"{caller}->{callee}"].append(record)

    for raw in cross_records or []:
        record = dict(raw)
        if relevant_fids and record.get("callee") not in relevant_fids:
            continue
        code, args = _callsite_code_and_args(
            record.get("location", ""), sources, record.get("method")
        )
        record["code"] = code
        record["arguments"] = args
        by_callee[record["callee"]].append(record)
        by_edge[f'{record["caller"]}->{record["callee"]}'].append(record)

    return {"by_callee": dict(by_callee), "by_edge": dict(by_edge)}


# ── HTML 템플릿 ───────────────────────────────────────────────────────────────────

# HTML 템플릿은 src/subgraph_template.html 로 분리되어 있다(엔진 본문 경량화).
# 치환 토큰(__GRAPH_DATA__, __GROUP_COLORS__)만 .replace 로 채운다 — 포맷 처리 없음.
_TEMPLATE_PATH = _os.path.join(
    _os.path.dirname(_os.path.abspath(__file__)), "visualize", "subgraph_template.html")
_TEMPLATE_CACHE = None


def _html_template():
    """분리된 HTML 템플릿을 1회 읽어 캐시한다(엔진 파일 경로 기준, cwd 무관)."""
    global _TEMPLATE_CACHE
    if _TEMPLATE_CACHE is None:
        with open(_TEMPLATE_PATH, encoding="utf-8") as _f:
            _TEMPLATE_CACHE = _f.read()
    return _TEMPLATE_CACHE


# ── HTML / JSON 출력 ──────────────────────────────────────────────────────────────

HTML_SOURCE_LIMIT = 20000   # HTML 상세 패널에 싣는 노드 소스 최대 길이(문자)


def build_output(target_funcs, nodes, edges, roles, jelly, sources, edge_sites, param_map=None, make_html=True,
                 callee_of_full=None,
                 theme="dark"):
    file_list = jelly.get("files", [])
    functions = jelly.get("functions", {})
    param_map = param_map or {}

    node_list = []
    for fid in sorted(nodes, key=lambda x: int(x)):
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
        for fid in sorted(nodes, key=lambda x: int(x))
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

    # 개발 중 속도용: HTML 그래프 문자열 생성은 가장 비싼 단계(대형 그래프는 100MB+).
    # make_html=False 면 graph_data 만 돌려주고 html 은 건너뛴다(json/llm 은 그대로 생성).
    if not make_html:
        return None, graph_data

    # HTML 에는 노드 소스를 상한까지만 싣는다(번들 전체를 감싼 래퍼 노드는 수 MB 라 브라우저가
    # 멈춘다). JSON·LLM 패키지는 원본 그대로다.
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
    """Return generic keyword evidence observed in a source snippet."""
    source = source or ""
    evidence = {}
    lower_source = source.lower()
    for group, keywords in LLM_EVIDENCE_PATTERNS.items():
        hits = []
        for keyword in keywords:
            haystack = lower_source if keyword.islower() else source
            needle = keyword if keyword.islower() else keyword
            if needle in haystack:
                hits.append(keyword)
        if hits:
            evidence[group] = hits[:max_hits_per_group]
    return evidence


def build_flow_story(storage_nodes, key_nodes, decrypt_nodes, roles):
    """Build high-level hints from detected roles, without asserting node-specific facts."""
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


# [VERIFY PATCH] 경계 래퍼: 본문이 `return a.b.c(받은 인자 그대로)` 한 줄뿐인 전달 함수.
# 콜그래프에 피호출자가 없으면(구현이 번들 JS 밖 — WASM·네이티브·런타임 API) 이 함수가 그 API 를
# 부르는 마지막 JS 프레임이라, 호출자 쪽 소스에는 보이지 않는 실제 API 이름이 여기에만 있다.
_FWD_WRAPPER_RE = _re.compile(
    r'\s*(?:static\s+)?(?:async\s+)?(?:function\b\s*\*?\s*)?(?:' + r'[A-Za-z_$][\w$]*' + r')?\s*'
    r'\(([^()]*)\)\s*\{\s*return\s+'
    r'((?:this\.)?[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\(([^()]*)\)\s*;?\s*\}')
_FWD_IDENT_RE = _re.compile(r'[A-Za-z_$][\w$]*')
_FWD_TRAIL_TOL = 2   # get_source 가 함수 끝 뒤 글자를 하나 더 붙여 줄 때가 있어 허용하는 꼬리 길이


def forwarding_wrapper_target(src):
    """src 가 경계 래퍼 형태(인자를 순서 그대로 넘기는 return 한 줄)면 호출 대상 식, 아니면 None."""
    m = _FWD_WRAPPER_RE.match(src or "")
    if not m or len((src or "").rstrip()) - m.end() > _FWD_TRAIL_TOL:
        return None
    params = [p.strip() for p in m.group(1).split(",") if p.strip()]
    args = [a.strip() for a in m.group(3).split(",") if a.strip()]
    if params != args or not all(_FWD_IDENT_RE.fullmatch(p) for p in params):
        return None
    return m.group(2)


def build_flow_summary(target_funcs, nodes, edges, roles, jelly, sources, param_map=None, callee_of_full=None):
    """Build multiple decrypt hypotheses and report their missing evidence.

    The graph is deliberately not collapsed to one presumed "main" pipeline.
    Every retained decrypt operation becomes a candidate.  Candidates are
    evaluated by generic data-flow roles (input, credential/KDF, integrity,
    decrypt, and plaintext consumer), never by a wallet or expected algorithm.
    """
    param_map = param_map or {}
    node_set = set(nodes)
    adjacency = defaultdict(list)
    directed_edges = set(edges)
    # 간선 집합의 순회 순서는 실행마다(문자열 해시) 달라, 같은 길이의 경로가 여럿일 때 고르는
    # 경로가 흔들렸다. id 순으로 정렬해 인접 목록을 만들어 결과를 결정적으로 한다.
    for caller, callee in sorted(edges, key=lambda e: (int(e[0]), int(e[1]))):
        adjacency[caller].append(callee)
        adjacency[callee].append(caller)

    _src_cache = {}
    def source_of(fid):
        if fid not in _src_cache:
            _src_cache[fid] = get_source(jelly.get("functions", {}).get(fid, ""), sources)
        return _src_cache[fid]

    _node_info_cache = {}
    def node_info(fid):
        if fid in _node_info_cache:
            return _node_info_cache[fid]
        loc_str = jelly.get("functions", {}).get(fid, "")
        source = source_of(fid)
        pinfo = param_map.get(fid, {})
        info = {
            "id": fid,
            "file": format_location(loc_str, jelly.get("files", [])),
            "role": roles.get(fid, "key_derivation" if fid in target_funcs else ""),
            "params": pinfo.get("params", {}),
            "traced": pinfo.get("traced", {}),
            "evidence": collect_evidence(source),
            "source_preview": source[:500],
        }
        _node_info_cache[fid] = info
        return info

    # 함수 소스 길이(span). 동률일 때 더 작은 함수를 먼저 제시하는 데만 쓴다.
    def func_span(fid):
        return len(source_of(fid))

    _op_features_cache = {}
    def operation_features(fid):
        """Language/API-level behavior features; no wallet-specific identifiers."""
        if fid in _op_features_cache:
            return _op_features_cache[fid]
        src = source_of(fid)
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
        res = {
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
        _op_features_cache[fid] = res
        return res

    def path_edges(path):
        out = []
        for a, b in zip(path, path[1:]):
            if (a, b) in directed_edges:
                out.append((a, b))
            elif (b, a) in directed_edges:
                out.append((b, a))
        return out

    def nearest_path(starts, target, max_len=7):
        """Return a caller->callee path from any start to target, if local.

        Undirected proximity is intentionally insufficient here: it can merge
        sibling crypto formats through a shared wrapper and fabricate a complete
        pipeline from unrelated evidence.
        """
        def directed_path(start):
            if start == target:
                return [start]
            queue = deque([start])
            prev = {start: None}
            while queue:
                current = queue.popleft()
                for nxt in adjacency.get(current, []):
                    if (current, nxt) not in directed_edges or nxt in prev:
                        continue
                    prev[nxt] = current
                    if nxt == target:
                        path = [nxt]
                        while prev[path[-1]] is not None:
                            path.append(prev[path[-1]])
                        return list(reversed(path))
                    queue.append(nxt)
            return []

        best = []
        for start in starts:
            candidate = directed_path(start)
            if candidate and len(candidate) <= max_len and (
                not best or len(candidate) < len(best)
            ):
                best = candidate
        return best

    def candidate_roles(candidate_nodes):
        features = [operation_features(fid) for fid in candidate_nodes]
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

    def crypto_feature(fid):
        f = operation_features(fid)
        return f["kdf"] or f["decrypt"] or f["encrypt"] or f["integrity"]

    def delegation_paths(start):
        """start 에서 호출 방향으로 DELEGATION_MAX_HOPS 홉 안에 닿는 저장소·KDF·복호화 노드까지의
        가장 짧은 경로들. 위임형 복호화(콜백·래퍼로 복호화를 맡김)의 증거를 후보에 싣는다."""
        prev = {start: None}
        frontier = [start]
        out = []
        for _ in range(DELEGATION_MAX_HOPS):
            nxt = []
            for cur in frontier:
                for nb in sorted(adjacency.get(cur, []), key=int):
                    if (cur, nb) not in directed_edges or nb in prev:
                        continue
                    prev[nb] = cur
                    nxt.append(nb)
                    role = roles.get(nb)
                    if nb in target_funcs or role in ("storage", "decrypt") \
                            or operation_features(nb)["read"] \
                            or operation_features(nb)["kdf"] or operation_features(nb)["decrypt"]:
                        path = [nb]
                        while prev[path[-1]] is not None:
                            path.append(prev[path[-1]])
                        out.append(list(reversed(path)))
            frontier = nxt
        return out

    def dataflow_closure(base_nodes, max_rounds=2):
        """Grow a candidate along key-material data flow, bounded and generic.

        Two expansion rules, both data-flow (not name/algorithm) based:
          * traced producers  -- functions that produce an argument value of a
            node already in the candidate (backward key/ciphertext/salt flow);
          * crypto siblings    -- when a node is invoked by an orchestrator, the
            orchestrator's OTHER crypto callees (the KDF/MAC feeding the same
            recipe) are pulled in.
        Expansion stays inside the extracted subgraph (node_set) and only adds
        crypto-relevant siblings, so it cannot inflate into the whole graph.
        """
        closure = set(base_nodes)
        for _ in range(max_rounds):
            added = set()
            for fid in list(closure):
                traced = (param_map.get(fid, {}) or {}).get("traced", {}) or {}
                for records in traced.values():
                    for rec in records:
                        producer = rec.get("from")
                        if producer and producer in node_set and producer not in closure:
                            added.add(producer)
                for orchestrator in adjacency.get(fid, []):
                    if (orchestrator, fid) not in directed_edges:
                        continue
                    for sibling in adjacency.get(orchestrator, []):
                        if (orchestrator, sibling) in directed_edges and sibling in node_set \
                                and sibling not in closure and crypto_feature(sibling):
                            added.add(sibling)
            if not added:
                break
            closure |= added
        return closure

    # 자유변수 cipher/encoding 을 렉시컬 스코프로 해결하기 위한 1회 인덱스 + 캐시.
    _freevar_range_index = _build_function_range_index(jelly)
    _freevar_cache = {}

    # 노드별 암호 파라미터 1회 추출 캐시: 동일 fid 가 여러 candidate_nodes 에 반복 등장 시
    # 정규식 5회 및 스코프 체인 조회를 단 1회로 줄인다 (출력 불변, 대폭 가속).
    _node_params_cache = {}
    _chain_cache = {}   # 키 체인 추적용 함수 소스 캐시
    _all_chains = {}
    _all_chains_done = []
    _full_callees = callee_of_full or {}

    def all_chains():
        """서브그래프의 복호화 노드마다 (변수, 호출 이름, 출처 경로) 목록(한 번만 계산)."""
        if not _all_chains_done:
            _all_chains_done.append(True)
            for f in sorted((x for x, r in roles.items() if r == "decrypt" and x in node_set), key=int):
                lst = trace_decrypted_inputs(f, jelly, sources, _full_callees, _chain_cache)
                if lst:
                    _all_chains[f] = lst
        return _all_chains

    def extract_node_crypto_params(fid):
        cached = _node_params_cache.get(fid)
        if cached is not None:
            return cached
        src = source_of(fid)
        huge = len(src) > _MAX_RECIPE_SOURCE_LEN
        items = []
        # (1) literal: 호출부에 직접 쓰인 파라미터 (huge 모듈은 노이즈라 생략)
        if not huge:
            for name, value in extract_params_from_source(src).items():
                items.append((name, "literal", value, fid))
        # (1b) 복호화 레시피 조각: cipher 이름 / KDF / vault 필드경로 / iv·salt 길이 / MAC.
        for item in extract_crypto_recipe(src):
            if huge and item["name"] == "byte_length":
                continue
            items.append((item["name"], item["provenance"], item["value"], fid))
        # (1c) 자유변수형 cipher/encoding: 알고리즘명이 리터럴이 아니라 모듈 스코프 상수
        if "subtle.decrypt" in src or any(p in src for p in DECRYPT_PRIMS):
            for name, prov, value in resolve_freevar_recipe(
                fid, src, jelly, sources, _freevar_range_index, _freevar_cache
            ):
                items.append((name, prov, value, fid))
        # (1d) 자유변수형 KDF 파라미터: 반복 횟수 등이 모듈 스코프 상수로 들어가는 경우
        if not huge and (_KDF_NAME_RE.search(src) or "deriveKey" in src or "deriveBits" in src):
            for name, prov, value in resolve_freevar_kdf_params(
                fid, src, jelly, sources, _freevar_range_index, _freevar_cache
            ):
                items.append((name, prov, value, fid))
        # (1e) [VERIFY PATCH] 정적 속성 상수형 KDF 파라미터: Obj.DEFAULT_ITERATIONS 처럼 위치 인자로 넘긴 상수
        if not huge:
            for name, prov, value in resolve_static_prop_kdf_params(fid, src, jelly, sources):
                items.append((name, prov, value, fid))
        # (2) runtime: 파라미터 이름을 속성으로 읽는 접근(값이 코드에 고정되지 않음).
        #     읽는 대상이 저장 레코드인지 인스턴스 상태인지는 구분하지 않는다.
        if not huge:
            for m in _RUNTIME_PARAM_RE.finditer(src):
                items.append((m.group(1), "runtime", m.group(0), fid))
        _node_params_cache[fid] = items
        return items

    def boundary_wrappers(base_nodes):
        """[VERIFY PATCH] base_nodes 가 (서브그래프 간선으로) 부르는 경계 래퍼. 전체 콜그래프에서
        피호출자가 없는 함수만 — 구현이 번들 밖이라 Jelly·간선 보완이 더 따라갈 곳이 없는 경우다."""
        out = set()
        for fid in sorted(base_nodes, key=int):
            for callee in adjacency.get(fid, []):
                if callee in base_nodes or callee in out or callee not in node_set \
                        or (fid, callee) not in directed_edges or _full_callees.get(callee):
                    continue
                if forwarding_wrapper_target(source_of(callee)):
                    out.add(callee)
        return out

    def recipe_parameters(candidate_nodes):
        """후보 노드 집합의 암호 파라미터를 출처별로 모은다(literal/runtime/cipher·kdf·mac 등)."""
        found = {}

        def add(name, provenance, value, fid):
            # 값까지 키에 포함: cipher/vault_field/mac 처럼 같은 (name,provenance)로
            # 여러 서로 다른 값이 나오는 경우를 모두 보존한다.
            key = (name, provenance, str(value))
            if key not in found:
                found[key] = {"name": name, "provenance": provenance,
                              "value": value, "from_func": fid}

        # candidate_nodes 는 set 이라 순회 순서가 해시 시드에 따라 바뀐다. 첫 등장 노드가
        # from_func 로 귀속되므로 id 순으로 순회해 출력 순서·귀속을 결정적으로 만든다.
        for fid in sorted(candidate_nodes, key=int):
            for name, prov, val, ff in extract_node_crypto_params(fid):
                add(name, prov, val, ff)

        return sorted(found.values(), key=lambda p: (p["provenance"], p["name"]))

    def build_decrypt_candidate(decrypt_fid, index):
        """Collect local producers/consumers around one decrypt operation."""
        candidate_nodes = {decrypt_fid}
        paths = []

        # 직접 호출자: 범용 암호 함수에 넘기는 실제 인자를 가진다.
        direct_callers = sorted(
            [fid for fid in adjacency.get(decrypt_fid, []) if (fid, decrypt_fid) in directed_edges],
            key=lambda fid: int(fid),
        )
        for caller in direct_callers:
            candidate_nodes.add(caller)
            paths.append([caller, decrypt_fid])

        storage_path = nearest_path(storage_nodes, decrypt_fid)
        if storage_path:
            paths.append(storage_path)
            candidate_nodes.update(storage_path)

        # 위임 대상: 복호화 함수가 호출 방향으로 이어지는 저장소 읽기·KDF·복호화를
        # (콜백·래퍼를 거쳐) 맡기는 경우, 그 경로를 후보에 넣는다. 각 대상까지의 가장
        # 짧은 호출 경로만, DELEGATION_MAX_HOPS 홉 안에서.
        for path in delegation_paths(decrypt_fid):
            paths.append(path)
            candidate_nodes.update(path)

        # 키 체인: 이 복호화 함수가 쓰는 값이 다른 복호화의 출력이면(다단계 vault) 그 경로를 싣는다.
        # 비밀번호로 연 앞 단계 평문을 다음 단계 키로 쓰는 흐름의 증거다.
        chain_recs = [(f, var, name, path) for f, lst in all_chains().items()
                      for var, name, path in lst if f == decrypt_fid]
        for f, var, name, path in chain_recs:
            p = [f] + path
            paths.append(p)
            candidate_nodes.update(x for x in p if x in node_set)

        # 데이터 흐름 확장: KDF·MAC 단계는 복호화 호출의 형제(같은 오케스트레이터가 부름)이거나
        # 키 재료를 만드는 쪽이어서, 그 형제와 인자 생산자를 후보에 넣는다.
        candidate_nodes = dataflow_closure(candidate_nodes)

        # [VERIFY PATCH] 경계 래퍼: 후보 노드가 부르는 경계 래퍼(번들 밖 API 를 부르는 마지막 JS 프레임)는
        # 증거(노드·간선·소스)로만 싣는다. 역할 충족·제시 순서·파라미터는 래퍼를 넣기 전 집합으로 계산해
        # 후보 구성과 순위는 바꾸지 않는다.
        core_nodes = set(candidate_nodes)
        candidate_nodes = core_nodes | boundary_wrappers(core_nodes)

        candidate_edge_set = set()
        for path in paths:
            candidate_edge_set.update(path_edges(path))
        for caller, callee in directed_edges:
            if caller in candidate_nodes and callee in candidate_nodes:
                candidate_edge_set.add((caller, callee))

        coverage = candidate_roles(core_nodes)
        missing = [name for name, present in coverage.items() if not present]
        # 역할 충족 수(가중치 없음). 제시 순서에만 쓰고 판정에는 쓰지 않는다.
        evidence_score = sum(1 for present in coverage.values() if present)
        crypto_parameters = recipe_parameters(core_nodes)
        # vault 출처 식(호출 지점 수준의 '어디에'): 후보 노드들의 traced 인자에서 추출.
        vs_seen = set()
        for fid in sorted(core_nodes, key=int):   # 결정적 순회(위와 같은 이유)
            traced = (param_map.get(fid, {}) or {}).get("traced", {})
            for label, expr in extract_vault_source(traced):
                if (label, expr) in vs_seen:
                    continue
                vs_seen.add((label, expr))
                crypto_parameters.append({
                    "name": "vault_source", "provenance": "vault_source",
                    "value": expr, "detail": label, "from_func": fid,
                })
        for f, var, name, path in chain_recs:
            _tail = (f" (value {var} is the decryption output of {path[-1]})" if _DV_EN
                     else f" (값 {var} 는 {path[-1]} 의 복호화 출력)")
            crypto_parameters.append({
                "name": var, "provenance": "decrypt_output",
                "value": f"{f}: {var} = {name}() → " + " → ".join(path) + _tail,
                "from_func": path[-1],
            })
        status = "COMPLETE" if not missing else ("PARTIAL" if coverage["decryption"] else "INSUFFICIENT")

        # --- JSON 지갑 가져오기(JSON_wallet) 표시 -----------------------------------
        # Web3 Secret Storage(V3 keystore) 스키마의 필드 경로를 읽는 코드는 사용자가 넣는 외부
        # keystore 파일의 가져오기·내보내기 코덱이다. 설치 vault 의 복호화가 아니므로 표시만 하고
        # 후보는 버리지 않으며 제시 순서도 바꾸지 않는다. 같은 코덱이라도 번들에 따라 필드 접근을
        # 슬래시("crypto/cipherparams/iv") 또는 점("crypto.cipherparams.iv") 표기로 직렬화하므로,
        # 후보 자신의 증거(crypto_parameters)에서 두 표기 모두 표준 스키마 필드를 인식한다.
        json_wallet = any(
            _KS_FIELD_RE.search(str(cp.get("value", ""))) for cp in crypto_parameters
        )
        cipher_vals = {
            str(cp.get("value")).lower() for cp in crypto_parameters
            if cp.get("provenance") == "cipher"
        }
        # 범용 암호 라이브러리의 모드 디스패치 테이블: 한 후보가 둘 이상의 서로 다른 운용
        # 방식(gcm/ctr/cbc/secretbox …)을 함께 다루면 특정 레코드의 복호화가 아니다.
        # 근거와 기준값은 모듈 상단 CIPHER_CATALOG_MIN_MODES 주석 참조.
        lowlevel_library = len({_cipher_mode(c) for c in cipher_vals}) >= CIPHER_CATALOG_MIN_MODES
        # 라이브러리 표시 = 특정 vault 가 아니라 번들에 실린 범용 암호 코드. 표시만 하고 후보는 둔다.
        library_codec = json_wallet or lowlevel_library

        ordered_nodes = sorted(candidate_nodes, key=lambda fid: int(fid))
        return {
            "candidate_id": f"decrypt_candidate_{index}",
            "decrypt_function_id": decrypt_fid,
            "decrypt_span": func_span(decrypt_fid),
            "status": status,
            # 논문 3장의 코드 특징 표시 이름: JSON 지갑 가져오기 / 저수준 암호 라이브러리.
            "JSON_wallet": json_wallet,
            "lowlevel_library": lowlevel_library,
            "library_codec": library_codec,
            "evidence_score": evidence_score,
            "crypto_parameters": crypto_parameters,
            "role_coverage": coverage,
            "missing_roles": missing,
            "node_ids": ordered_nodes,
            "nodes": [node_info(fid) for fid in ordered_nodes],
            "edges": [
                {"caller": caller, "callee": callee}
                for caller, callee in sorted(candidate_edge_set, key=lambda e: (int(e[0]), int(e[1])))
            ],
            "paths": paths,
        }

    storage_nodes = sorted(
        [fid for fid, role in roles.items() if role == "storage" and fid in node_set],
        key=lambda x: int(x),
    )
    decrypt_nodes = sorted(
        [fid for fid, role in roles.items() if role == "decrypt" and fid in node_set],
        key=lambda x: int(x),
    )
    key_nodes = sorted(
        [fid for fid in target_funcs if fid in node_set],
        key=lambda x: int(x),
    )

    decrypt_candidates = [
        build_decrypt_candidate(fid, index)
        for index, fid in enumerate(decrypt_nodes, 1)
    ]

    # rank 는 제시 순서일 뿐 판정이 아니다: 역할 충족 수 순, 같으면 짧은 함수, 마지막에 id.
    # 라이브러리 표시는 정렬에 쓰지 않는다. 어느 후보가 vault 인지는 LLM 이 증거로 정한다.
    decrypt_candidates.sort(
        key=lambda candidate: (
            -candidate["evidence_score"],
            func_span(candidate["decrypt_function_id"]),
            int(candidate["decrypt_function_id"]),
        )
    )
    for index, candidate in enumerate(decrypt_candidates, 1):
        candidate["rank"] = index

    # main_nodes = seed·decrypt·후보 노드.
    main_nodes = set(key_nodes + decrypt_nodes)
    main_edges = set()

    candidate_nodes = {
        fid
        for candidate in decrypt_candidates
        for fid in candidate["node_ids"]
    }
    candidate_edges = {
        (edge["caller"], edge["callee"])
        for candidate in decrypt_candidates
        for edge in candidate["edges"]
    }
    main_nodes.update(candidate_nodes)
    main_edges.update(candidate_edges)

    return {
        "story": build_flow_story(storage_nodes, key_nodes, decrypt_nodes, roles),
        "storage_entrypoints": [node_info(fid) for fid in storage_nodes],
        "decrypt_candidates": decrypt_candidates,
        "main_node_ids": sorted(main_nodes, key=lambda x: int(x)),
        "main_edges": [
            {"caller": c, "callee": e}
            for c, e in sorted(main_edges, key=lambda item: (int(item[0]), int(item[1])))
        ],
        "key_derivation": [node_info(fid) for fid in key_nodes],
        "decrypt": [node_info(fid) for fid in decrypt_nodes],
        "edge_count": len(edges),
        "node_count": len(nodes),
    }


def compact_source(src, limit=1200):
    src = " ".join((src or "").split())
    if len(src) <= limit:
        return src
    return src[:limit] + " ...[truncated]"


def build_llm_payload(target_funcs, graph_data):
    """Build an LLM payload that preserves competing decrypt hypotheses."""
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
    # main_edges 는 위상만({caller, callee}), 호출 지점 세부는 main_call_sites["caller->callee"] 에 한 번만.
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
    decrypt_candidates = []
    for candidate in flow.get("decrypt_candidates", []):
        # 파생 가능한 필드(candidate_id·decrypt_span·library_codec·missing_roles·paths·edges)는 싣지 않는다.
        decrypt_candidates.append({
            "rank": candidate.get("rank"),
            "decrypt_function_id": candidate.get("decrypt_function_id"),
            "status": candidate.get("status"),
            "JSON_wallet": candidate.get("JSON_wallet", False),
            "lowlevel_library": candidate.get("lowlevel_library", False),
            "evidence_score": candidate.get("evidence_score"),
            "crypto_parameters": candidate.get("crypto_parameters", []),
            "role_coverage": candidate.get("role_coverage", {}),
            "node_ids": candidate.get("node_ids", []),
        })

    return {
        "schema_version": "llm-decrypt-flow-v3",
        "task": "Analyze and explain the browser extension vault decryption logic from this compact call graph.",
        "graph_meta": graph_data.get("meta", {}),
        "decrypt_candidates": decrypt_candidates,
        "main_nodes": compact_nodes,
        "main_edges": compact_edges,
        "main_call_sites": compact_call_sites,
    }


def print_report(target_funcs, nodes, edges, roles, jelly):
    file_list = jelly.get("files", [])
    print("\n" + "="*60)
    print("  식별된 시드 함수 (key_derivation)")
    print("="*60)
    for fid, info in sorted(target_funcs.items(), key=lambda x: int(x[0])):
        print(f"  [func {fid:>6}]  {format_location(info['loc_str'], file_list)}")

    role_summary = {}
    for r in roles.values():
        role_summary[r] = role_summary.get(r, 0) + 1
    print(f"\n  역할 노드: {role_summary}")
    print(f"  서브그래프: {len(nodes)} nodes, {len(edges)} edges")


# ── main ──────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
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

    args = parser.parse_args()

    jelly     = load_jelly(args.jelly)
    file_list = jelly.get("files", [])

    print(f"\n[*] 소스 파일 로딩: {args.src_dir}")
    sources = load_sources(args.src_dir, file_list)
    if not sources:
        print("[!] 소스 파일 없음. --src-dir 경로 확인하세요.")
        sys.exit(1)

    print("\n[*] 키워드 매칭 중...")
    detected_funcs = identify_target_functions(jelly, sources)
    # seed = KDF 계열 그룹(key_derivation*)에 매칭된 함수.
    target_funcs = {
        fid: info
        for fid, info in detected_funcs.items()
        if any(g.startswith("key_derivation") for g in info.get("matched", {}))
    }
    print(f"    시드 함수 {len(target_funcs)}개 식별")
    if not target_funcs:
        print("[!] 시드 함수 없음.")
        sys.exit(0)

    print("\n[*] 콜그래프 구성 중...")
    callee_of, caller_of = build_graph(jelly)

    # 간선 보완: Jelly 가 잇지 못한 호출을 소스 문법으로 복원한다(앞 단계 결과를 다음 단계가 본다).
    cross_records = []
    for label, step in (
        ("cross-module", lambda: build_cross_module_edges(jelly, sources)),
        ("이름 보존 래퍼·콜백 인자", lambda: build_helper_callback_edges(jelly, sources, caller_of, callee_of)),
        ("DI 속성 주입", lambda: build_di_injection_edges(jelly, sources, caller_of, callee_of)),  # [VERIFY PATCH]
    ):
        print(f"[*] {label} 엣지 보완 중...")
        step_edges, step_records = step()
        for caller, callee in step_edges:
            callee_of[caller].add(callee)
            caller_of[callee].add(caller)
        cross_records += step_records

    seeds = set(target_funcs.keys())
    print(f"[*] BFS 탐색 중 (max_neighbors={args.max_neighbors}, max_depth={args.max_depth})...")
    analysis_nodes, analysis_edges, analysis_roles = bfs_subgraph(
        seeds, callee_of, caller_of, jelly, sources,
        max_neighbors=args.max_neighbors,
        max_depth=args.max_depth,
    )

    # 시드와 연결된 성분만 남긴다 (고립 노드 제거, 시드는 유지)
    raw_node_count = len(analysis_nodes)
    raw_edge_count = len(analysis_edges)
    display_nodes, display_edges, display_roles = select_display_graph(
        seeds,
        analysis_nodes,
        analysis_edges,
        analysis_roles,
    )
    print(
        f"    [*] 표시용 그래프 seed-forward 필터: "
        f"{raw_node_count}->{len(display_nodes)} nodes, "
        f"{raw_edge_count}->{len(display_edges)} edges"
    )

    edge_sites = build_call_site_map(
        jelly,
        sources,
        cross_records,
        relevant_fids=display_nodes,
    )

    print("[*] 파라미터 추적 중...")
    node_list_tmp = [
        {"id": fid, "source": get_source(jelly.get("functions", {}).get(fid, ""), sources)}
        for fid in display_nodes
    ]
    param_map = build_param_map(node_list_tmp, jelly, sources,
                                call_site_map=edge_sites)

    print("\n[*] 파라미터 추출 결과:")
    for fid, info in sorted(param_map.items(), key=lambda x: int(x[0])):
        if info["params"]:
            print(f"  func {fid}: params={info['params']}")

    print_report(target_funcs, display_nodes, display_edges, display_roles, jelly)

    # HTML 저장
    html, graph_data = build_output(
        target_funcs,
        display_nodes,
        display_edges,
        display_roles,
        jelly,
        sources,
        edge_sites,
        param_map,
        make_html=not args.no_html,
        theme=args.theme,
        callee_of_full=callee_of,
    )
    if html is not None:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"\n[*] HTML 저장: {args.output}")
    else:
        print("\n[*] HTML 생략 (--no-html)")

    # JSON 저장
    json_out = {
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
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(json_out, f, indent=2, ensure_ascii=False)
    print(f"[*] JSON 저장: {args.json}")


    llm_out = build_llm_payload(target_funcs, graph_data)
    # 뒤 단계(재구성·export)가 같은 입력을 다시 받지 않도록 패키지에 입력 경로를 남긴다.
    llm_out["inputs"] = {"jelly": _os.path.abspath(args.jelly), "src_dir": _os.path.abspath(args.src_dir)}
    with open(args.llm_json, "w", encoding="utf-8") as f:
        json.dump(llm_out, f, indent=2, ensure_ascii=False)
    print(f"[*] LLM JSON 저장: {args.llm_json}")


if __name__ == "__main__":
    main()
