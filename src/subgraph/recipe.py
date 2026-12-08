"""노드 소스에서 암호 레시피 조각(KDF 파라미터, cipher, vault 필드)을 뽑고 키 체인을 따라간다."""

import re

from .roles import DECRYPT_PRIMS
from .sources import (
    _compile_cached,
    _func_source_cached,
    _line_starts,
    parse_func_location,
)
from .trace import (
    _IDENT_RE,
    _clean_lit,
    _int_str,
    _is_noise_crossproc_lit,
    _scope_const,
    trace_value_interproc,
)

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
        r'\.slice\((\d{2,}),\s*(\d+)\)',   # 오프셋 10 이상만
        r'\.subarray\((\d{2,}),\s*(\d+)\)',
    ],
}


_POW_EXPR_RE = re.compile(r'(\d+)\s*(\*\*|<<)\s*(\d+)')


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
    result = {}
    for param, patterns in PARAM_PATTERNS.items():
        for pat in patterns:
            m = re.search(pat, source)
            if m:
                groups = m.groups()
                result[param] = groups if len(groups) > 1 else _eval_pow_expr(groups[0])
                break
    return result


# runtime 출처: 객체 속성으로 읽는 암호 파라미터(예: es.n, y.crypto.ciphertext).
# hash 는 메서드 .hash() 와 겹쳐서 뺀다.
_PARAM_VOCAB = (
    "iterations", "iter", "rounds", "salt", "dklen", "keylen", "keylength",
    "n", "r", "p", "c", "iv", "nonce", "mac", "tag", "ciphertext",
    "cipherparams", "kdfparams",
)
_RUNTIME_PARAM_RE = re.compile(
    r"\b[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\.(" + "|".join(_PARAM_VOCAB) + r")\b"
)


# 복호화 레시피 조각: cipher, KDF 이름, vault 필드 경로, iv, salt 길이, MAC 방식.
_CIPHER_LITERAL_RE = re.compile(r'["\'](aes-\d{3}-(?:gcm|ctr|cbc|ccm))["\']', re.I)
_CIPHER_WEBCRYPTO_RE = re.compile(r'name\s*:\s*["\'](aes-(?:gcm|ctr|cbc))["\']', re.I)
_CIPHER_NODE_RE = re.compile(r'createDecipher(?:iv)?\(\s*["\']([a-z0-9-]+)["\']', re.I)
_KDF_NAME_RE = re.compile(r'["\'](scrypt|pbkdf2|argon2(?:id|i|d)?)["\']', re.I)
_SECRETBOX_RE = re.compile(r'(secretbox(?:_open)?|xsalsa20poly1305|crypto_secretbox)', re.I)
# "crypto/cipherparams/iv" 같은 슬래시 키 경로. URL 오탐을 줄이려 2~4단계만.
_VAULT_FIELD_RE = re.compile(r'["\']([a-z][a-z0-9_]*(?:/[a-z0-9_]+){1,3})["\']')
# getRandomValues(new Uint8Array(16)) / randomBytes(32)
_RANDLEN_RE = re.compile(r'(?:Uint8Array|randomBytes)\(\s*(\d{1,3})\s*\)')
_MAC_RE = re.compile(r'(keccak256|keccak_?256|sha3_?256|createHmac|hmac|timingSafeEqual|poly1305)', re.I)


def extract_crypto_recipe(source):
    """노드 소스의 복호화 레시피 조각을 {name, provenance, value} 목록으로 뽑는다.
    provenance: cipher / kdf / vault_field / byte_length(iv, salt, nonce 길이) / mac."""
    out = []
    seen = set()

    def put(name, prov, value):
        k = (prov, str(value).lower())
        if k in seen:
            return
        seen.add(k)
        out.append({"name": name, "provenance": prov, "value": value})

    for rx in (_CIPHER_LITERAL_RE, _CIPHER_WEBCRYPTO_RE, _CIPHER_NODE_RE):
        for m in rx.findall(source):
            put("cipher", "cipher", m.lower())
    for m in _KDF_NAME_RE.findall(source):
        put("kdf", "kdf", m.lower())
    if _SECRETBOX_RE.search(source):
        put("cipher", "cipher", "xsalsa20-poly1305(secretbox)")
    for m in _VAULT_FIELD_RE.findall(source):
        # 라우팅, URL 경로를 거르려고 암호 키워드가 든 경로만 받는다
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
        if 8 <= n <= 64:
            put("byte_length", "byte_length", n)
    for m in _MAC_RE.findall(source):
        put("mac", "mac", m.lower())
    return out


# minify 번들은 알고리즘명을 모듈 스코프 상수로 넘기는 일이 흔하다({name:a,iv:i}, .toString(n)).
# 정규식은 변수 참조만 잡고 값은 렉시컬 스코프(_scope_const)로 푼다.
_FREEVAR_CIPHER_RE = re.compile(r'(?:name|algorithm)\s*:\s*([A-Za-z_$][\w$]*)')
_FREEVAR_ENCODING_RE = re.compile(
    r'(?:\.toString\(|TextDecoder\s*\(|TextEncoder\s*\()\s*([A-Za-z_$][\w$]*)\s*[),]'
)
_CIPHER_ALG_VALUES = {
    "aes-gcm", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-cbc", "aes-192-cbc", "aes-256-cbc",
    "chacha20-poly1305", "xchacha20-poly1305",
}
_ENCODING_VALUES = {"utf-8", "utf8", "hex", "base64", "latin1", "ascii", "binary"}

# 암호 파라미터를 추출할 소스의 최대 길이. 복호화, KDF, MAC 루틴은 수백~수천 자이고, 수십만 자인
# 모듈 래퍼에서는 한 글자 속성이 파라미터로 잘못 잡힌다.
_MAX_RECIPE_SOURCE_LEN = 8000


def resolve_freevar_recipe(fid, source, jelly, sources, range_index, cache):
    """자유변수로 넘긴 cipher/encoding 이름을 scope-const 로 풀어 (name, 'scope-const', value) 목록으로.
    알려진 알고리즘, 인코딩 이름으로 풀린 값만 받는다."""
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


# KDF 파라미터 자리의 자유변수(iterations:r 에서 const r=3e5 등)도 같은 방식으로 푼다.
# 이름은 RFC 8018, RFC 7914, WebCrypto 의 표준 파라미터 이름만, 값은 숫자만 받는다.
_FREEVAR_KDFPARAM_RE = re.compile(
    r'(?<![\w$.])(iterations|N|r|p|c|dkLen|dklen|keylen)\s*:\s*([A-Za-z_$][\w$]*)(?![\w$]|\s*[.(\[])'
)
_KDFPARAM_KEY = {"iterations": "iterations", "c": "iterations", "N": "N", "r": "r_param",
                 "p": "p_param", "dkLen": "dklen", "dklen": "dklen", "keylen": "dklen"}


def resolve_freevar_kdf_params(fid, source, jelly, sources, range_index, cache):
    """KDF 파라미터 자리의 자유변수를 scope-const 로 풀어 (name, 'scope-const', 숫자) 목록으로."""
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
        if not isinstance(vl, str) or not re.fullmatch(r'\d+', vl) or _is_noise_crossproc_lit(vl):
            continue
        out.append((key, "scope-const", vl))
    return out


# 정적 속성 상수로 넘긴 KDF 파라미터(hmacSha512(p, d, X.DEFAULT_ITERATIONS) + X.DEFAULT_ITERATIONS=2e4).
# PROP 이름에 표준 파라미터 이름이 들어 있고, 함수 근처(±_STATIC_PROP_WINDOW 자)의 대입이 한 값뿐일 때만 받는다.
_STATIC_PROP_REF_RE = re.compile(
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
    """Obj.PROP 로 넘긴 KDF 파라미터를 근처의 정적 대입으로 풀어 (name, 'scope-const', 숫자) 목록으로."""
    loc = parse_func_location(jelly.get("functions", {}).get(str(fid), ""))
    if not loc or loc["file_idx"] not in sources:
        return []
    fidx = loc["file_idx"]
    if fidx not in _static_prop_text_cache:
        lines = sources[fidx]["lines"]
        _static_prop_text_cache[fidx] = ("\n".join(lines), _line_starts(lines))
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
        pats = (r'(?<![\w$.])' + re.escape(obj) + r'\s*\.\s*' + re.escape(prop) + r'\s*=(?!=)\s*' + _STATIC_PROP_NUM,
                r'(?<![\w$.])static\s+' + re.escape(prop) + r'\s*=\s*' + _STATIC_PROP_NUM)
        vals = set()
        for pat in pats:
            for a in _compile_cached(pat).finditer(text, lo, hi):
                vals.add(_clean_lit(_eval_pow_expr(a.group(1))))
        vals.discard(None)
        if len(vals) != 1:
            continue
        vl = vals.pop()
        if not re.fullmatch(r'\d+', vl) or _is_noise_crossproc_lit(vl):
            continue
        out.append((key, "scope-const", vl))
    return out


# 복호화 후보에서 호출 방향으로 위임 대상을 따라가는 최대 홉 수(BFS max_depth 와 같은 값).
DELEGATION_MAX_HOPS = 4


_CALL_NAME_RE = re.compile(r'([A-Za-z_$][\w$]*)\s*\(')
_FUNC_HEAD_NAME_RE = re.compile(r'\s*(?:static\s+)?(?:async\s+)?(?:function\s*\*?\s*)?\*?\s*([A-Za-z_$][\w$]*)\s*\(')
_RETURN_EXPR_RE = re.compile(r'\breturn\s+([^;}]{1,300})')


def _func_head_name(src):
    m = _FUNC_HEAD_NAME_RE.match(src or "")
    return m.group(1) if m and m.group(1) not in ("function", "async") else None


# 키 체인: `x = await f(…)` 의 반환 경로가 복호화 함수에 닿으면 x 는 앞 단계 복호화의 평문이다
# (다단계 vault). 깊이는 저장소 쪽과 복호화 쪽 위임을 한 번씩 거칠 수 있게 위임 홉의 두 배.
_KEY_CHAIN_DEPTH = 2 * DELEGATION_MAX_HOPS
_ASSIGN_CALL_RE = re.compile(
    r'(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+|yield\s+)?(?:[\w$]+\.)*([A-Za-z_$][\w$]*)\s*\(')
# 화살표 함수의 식 본문: `(…) => 식` / `x => 식`
_ARROW_EXPR_BODY_RE = re.compile(r'^\s*(?:async\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?!\{)(.{1,300})',
                                  re.S)


def _returned_decrypt_path(fid, jelly, sources, callee_of, cache, depth, seen):
    """fid 의 반환값이 복호화 출력이면 [fid, …, 복호화 함수] 경로, 아니면 None.
    DECRYPT_PRIMS 에 닿을 때까지 return 식의 호출과 이름 없는 콜백을 따라간다."""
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
            names.update(_CALL_NAME_RE.findall(expr))
            names.update(assigned[i] for i in _IDENT_RE.findall(expr) if i in assigned)
        for callee in sorted(callee_of.get(fid, ()), key=int):
            head = _func_head_name(_func_source_cached(callee, jelly, sources, cache))
            if head in names or (head is None and exprs):
                sub = _returned_decrypt_path(callee, jelly, sources, callee_of, cache, depth - 1, seen)
                if sub:
                    return [fid] + sub
    return [fid] if wrapper else None


def trace_decrypted_inputs(fid, jelly, sources, callee_of, cache):
    """복호화 함수 fid 안에서 다른 복호화의 출력을 받은 변수들: [(변수, 호출 이름, 경로)]."""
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
    """노드별 {"params": 소스의 리터럴 파라미터, "traced": 호출 지점 인자의 역추적 값}."""
    node_map = {n["id"]: n for n in subgraph_nodes}
    result   = {}
    call_site_map = call_site_map or {"by_callee": {}, "by_edge": {}}
    src_cache = {}

    for node in subgraph_nodes:
        fid    = node["id"]
        source = node.get("source", "")

        params = extract_params_from_source(source)
        traced = {}

        for site in call_site_map.get("by_callee", {}).get(fid, []):
            caller_id = site.get("caller")
            if not caller_id or caller_id not in node_map:
                continue
            for i, arg in enumerate(site.get("arguments", [])):
                value = arg
                prov = "literal"
                if re.fullmatch(r'[\d_e.]+', arg):
                    value = _int_str(arg)
                elif re.fullmatch(r'[a-zA-Z_$][\w$]*', arg):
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
