"""
공통 지갑 vault 파서 (Chrome 확장 storage 에서 암호화 vault 추출)

leveldb_reader 로 확장의 storage.local / IndexedDB 를 읽어 저장소 전체를 {저장 키: 값} 으로
돌려준다(storage_record). 지갑별 추출 규칙은 없다 — vault 레코드는 생성 복호화기가 저장소
사전에서 찾는다. EXT_IDS 는 지갑 이름 → 확장 ID(논문 표 3)일 뿐이다.

사용:
    import wallet_parser as W
    store = W.storage_record("rabby")           # 또는 확장 ID
필요: pip install cramjam base58
"""

import os
import re
import json
import glob
import base64

import leveldb_reader as L

# Chrome 확장 ID
EXT_IDS = {
    "metamask": "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "rabby":    "acmacodkjbdgmoleebolmdjonilkdbch",
    "phantom":  "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "trust":    "egjidjbpglichdcondbcbdnbeeppgdph",
    "coinbase": "hnfanknocfeofbddgcijnmhnfnkdnaad",
}

def _chrome_user_data():
    la = os.environ.get("LOCALAPPDATA", os.path.expanduser(r"~\AppData\Local"))
    return os.path.join(la, "Google", "Chrome", "User Data")


# repo 루트(= jelly_mcp.py 가 있는 폴더). 이 파일은 <repo>/src/wallet_access/ 에 있다.
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _bundled_user_data_roots():
    """repo 경로에 함께 전달된 vault 폴더(확장 미설치 PC 용). 우선순위는
    환경변수 JELLY_VAULT_DIR → <repo>/vault_transfer → <repo>/vault.
    각 폴더는 Chrome 'User Data' 트리를 그대로 담았거나(.../Google/Chrome/User Data),
    그 User Data 디렉터리 자체(Default/Profile* 포함)일 수 있다."""
    roots = []
    cands = []
    env = os.environ.get("JELLY_VAULT_DIR", "").strip()
    if env:
        cands.append(env)
    cands += [os.path.join(_REPO, "vault_transfer"), os.path.join(_REPO, "vault")]
    for base in cands:
        if not base or not os.path.isdir(base):
            continue
        ud = os.path.join(base, "Google", "Chrome", "User Data")
        if os.path.isdir(ud):
            roots.append(ud)
        elif os.path.isdir(os.path.join(base, "Default")) or glob.glob(os.path.join(base, "Profile*")):
            roots.append(base)   # base 자체가 User Data 디렉터리
    return roots


def _profiles(user_data=None):
    ud = user_data or _chrome_user_data()
    profs = []
    for name in ["Default"] + [os.path.basename(p) for p in glob.glob(os.path.join(ud, "Profile*"))]:
        p = os.path.join(ud, name)
        if os.path.isdir(p):
            profs.append(p)
    return profs


def _resolve_ext_id(wallet_or_id):
    """지갑명이면 EXT_IDS 로, 아니면 그 자체를 확장 ID 로 본다(임의 확장 범용)."""
    w = (wallet_or_id or "").lower()
    return EXT_IDS.get(w, wallet_or_id)


def _dir_candidates(ext_id, prof):
    """한 프로필에서 확장이 쓸 수 있는 두 LevelDB 백엔드 경로(존재 여부 무관)."""
    return [
        ("storage.local",
         os.path.join(prof, "Local Extension Settings", ext_id)),
        ("indexeddb",
         os.path.join(prof, "IndexedDB", f"chrome-extension_{ext_id}_0.indexeddb.leveldb")),
    ]


def storage_dirs(wallet_or_id, user_data=None):
    """확장이 실제로 storage 를 둔 모든 LevelDB 디렉터리 [(kind, path)].
    두 백엔드(storage.local·IndexedDB)와 모든 프로필을 자동 탐지한다.
    기본 Chrome 프로필에서 못 찾고 user_data 를 명시하지 않았으면, repo 에 함께 전달된
    vault 폴더(_bundled_user_data_roots)로 폴백한다 — 확장 미설치 PC 에서도 읽히게."""
    ext_id = _resolve_ext_id(wallet_or_id)

    def _scan(user_datas):
        out = []
        for ud in user_datas:
            for prof in _profiles(ud):
                for kind, d in _dir_candidates(ext_id, prof):
                    if os.path.isdir(d):
                        out.append((kind, d))
        return out

    found = _scan([user_data or _chrome_user_data()])
    if not found and user_data is None:
        found = _scan(_bundled_user_data_roots())
    return found


def storage_dir(wallet_or_id, user_data=None):
    """존재하는 첫 LevelDB 디렉터리(탐지 순서 storage.local → IndexedDB)."""
    dirs = storage_dirs(wallet_or_id, user_data)
    return dirs[0][1] if dirs else None


def read_records(wallet_or_id, user_data=None):
    """확장의 모든 LevelDB (key,value) 레코드 — 두 백엔드·모든 프로필 병합(지갑 무관).
    범용 추출기(extract_generic)의 입력. leveldb_reader 는 이미 범용이므로, 여기에 지갑
    지식은 없다 — ext_id 만 있으면 어떤 확장이든 레코드가 나온다."""
    recs = []
    for _kind, d in storage_dirs(wallet_or_id, user_data):
        recs.extend(L.read_leveldb(d))
    if not recs:
        raise FileNotFoundError(f"{wallet_or_id} storage 를 찾지 못함 "
                                "(미설치이거나 다른 프로필/브라우저)")
    return recs


def extract_generic(wallet_or_id, extractor_path, user_data=None):
    """LLM 이 토대(extractorlib)로 짠 등록 추출기로 저장 레코드에서 원하는 모양의 record 를 만든다."""
    import sys as _sys
    _dec = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                        "..", "decryptors"))
    if _dec not in _sys.path:
        _sys.path.insert(0, _dec)
    from generated_runner import EXTRACTOR, load_path  # type: ignore
    return load_path(extractor_path, EXTRACTOR)(read_records(wallet_or_id, user_data),
                                                _resolve_ext_id(wallet_or_id))


# ── 범용 저장소 레코드 ──────────────────────────────────────────────────────────
# 지갑별 추출 정규식을 두지 않는다. 확장 저장소 전체를 {저장 키: 값} 으로 읽고, 값은 JSON 이면
# 깊이와 관계없이 풀어 둔다(JSON 문자열 안의 JSON 까지). IndexedDB 처럼 값이 JSON 이 아니면
# 그 안에 직렬화된 JSON 객체들을 모두 꺼낸다. vault 레코드는 이 사전에서 '형식'으로 찾는다
# (find_records) — 자기기술 레코드의 필드 이름은 스킴 표준이 정한다.

_JSON_DEC = json.JSONDecoder()
_EMBED_SCAN_LIMIT = 2000      # 한 값에서 꺼낼 내장 JSON 객체 최대 수


def _unwrap(v, depth=0):
    """JSON 문자열을 끝까지 풀고, 사전·목록 안의 JSON 문자열도 재귀로 푼다."""
    if depth > 8:
        return v
    if isinstance(v, str):
        t = v.strip()
        if t[:1] in ("{", "[", '"'):
            try:
                return _unwrap(json.loads(t), depth + 1)
            except Exception:
                return v
        return v
    if isinstance(v, dict):
        return {k: _unwrap(x, depth + 1) for k, x in v.items()}
    if isinstance(v, list):
        return [_unwrap(x, depth + 1) for x in v]
    return v


def _embedded_json(text):
    """JSON 이 아닌 값(예: IndexedDB 직렬화)에서 '{' 로 시작하는 JSON 객체들을 꺼낸다."""
    out, i, n = [], 0, 0
    while n < _EMBED_SCAN_LIMIT:
        i = text.find("{", i)
        if i < 0:
            break
        try:
            obj, end = _JSON_DEC.raw_decode(text, i)
            if isinstance(obj, dict) and obj:
                out.append(_unwrap(obj))
                n += 1
                i = end
                continue
        except Exception:
            pass
        i += 1
    return out


def storage_record(wallet_or_id, user_data=None):
    """확장 저장소 전체 → {저장 키: 값}. 지갑 이름이 아니라 확장 ID 와 저장 형식만 쓴다."""
    out = {}
    for k, v in read_records(wallet_or_id, user_data):
        if not v:
            continue
        key = k.decode("latin-1", "replace")
        if not key.isprintable():
            key = "".join(ch for ch in key if ch.isprintable())   # IndexedDB UTF-16 키 등
        text = v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
        try:
            val = _unwrap(json.loads(text))
        except Exception:
            found = _embedded_json(text)
            if not found:
                continue
            val = found[0] if len(found) == 1 else found
        if key in out:                               # 같은 키의 다른 판(LevelDB 로그·테이블)
            if val in [out[k] for k in out if k == key or k.startswith(key + "#")]:
                continue
            n = 2
            while f"{key}#{n}" in out:
                n += 1
            key = f"{key}#{n}"
        out[key] = val
    return out


# ── 값 형식 판정(값 비노출) ────────────────────────────────────────────────────
# 문자열 값이 문법상 어떤 인코딩일 수 있는지만 로컬에서 판정한다. 값·디코드 결과는 내보내지 않고
# 길이와 형식 이름만 낸다. 둘 이상이 문법상 맞으면(예: 길이가 4의 배수인 base58 은 base64 로도
# 읽힌다) 모두 적는다 — 하나로 정해지지 않는 것을 고르지 않는다. 짧은 값은 낱말(예: "scrypt")과
# 구분되지 않아 판정하지 않는다.
_FORMAT_MIN_LEN = 16
_B58_ALPHABET = frozenset("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_HEX_RE = re.compile(r"(?:0x)?[0-9a-fA-F]+")
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")
_NUM_RE = re.compile(r"-?\d+(?:\.\d+)?")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_LETTERS_RE = re.compile(r"[A-Za-z]+")
_B64_NOPAD_RE = re.compile(r"[A-Za-z0-9+/]+")


def value_format(s):
    """문자열 s 가 문법상 맞는 형식 이름들('|' 로 연결, 문자 집합이 좁은 순). 짧으면 None.

    digits(숫자 문자열) · uuid · hex / 0x-hex(짝수 자리) · base58(비트코인 알파벳) ·
    base64(패딩 포함 4의 배수, 엄격 디코드 성공) · base64url(- 또는 _ 포함, 패딩 없이도 디코드 가능한
    길이) · base64-nopad(base64 글자뿐이고 앞의 어느 형식도 아닐 때만) · text(글자로만 된 값은 낱말일 수도
    있어 함께, 어느 인코딩도 아니면 단독).
    """
    if len(s) < _FORMAT_MIN_LEN:
        return None
    if _NUM_RE.fullmatch(s):
        return "digits"
    if _UUID_RE.fullmatch(s):
        return "uuid"
    fmts = []
    if _HEX_RE.fullmatch(s):
        body = s[2:] if s.startswith("0x") else s
        if body and len(body) % 2 == 0:
            fmts.append("0x-hex" if s.startswith("0x") else "hex")
    if all(c in _B58_ALPHABET for c in s):
        fmts.append("base58")
    if len(s) % 4 == 0 and _B64_RE.fullmatch(s):
        try:
            base64.b64decode(s, validate=True)
            fmts.append("base64")
        except Exception:
            pass
    elif ("-" in s or "_" in s) and _B64URL_RE.fullmatch(s) and len(s.rstrip("=")) % 4 != 1:
        try:
            base64.urlsafe_b64decode(s.rstrip("=") + "=" * (-len(s.rstrip("=")) % 4))
            fmts.append("base64url")
        except Exception:
            pass
    elif not fmts and _B64_NOPAD_RE.fullmatch(s) and len(s) % 4 != 1:
        # 패딩 없는 base64: 영숫자 문자열은 거의 모두 문법상 맞으므로, 위의 어느 형식으로도 읽히지
        # 않을 때만(예: + / 가 있거나 base58 알파벳 밖 글자 0·O·I·l 포함) 후보로 적는다.
        fmts.append("base64-nopad")
    if fmts and _LETTERS_RE.fullmatch(s):
        fmts.append("text")
    return "|".join(fmts) or "text"


def shape(o, depth=0):
    """값 없이 구조만(키와 형식). 복호화기 작성 입력·보고용 — 비밀 값은 담지 않는다.
    문자열은 str(길이) 또는 str(길이,형식) — 형식은 value_format 의 문법 판정."""
    if isinstance(o, dict):
        if depth >= 4:
            return "{…}"
        return {k: shape(v, depth + 1) for k, v in list(o.items())[:60]}
    if isinstance(o, list):
        return [shape(o[0], depth + 1), f"×{len(o)}"] if o else []
    if isinstance(o, str):
        fmt = value_format(o)
        return f"str({len(o)},{fmt})" if fmt else f"str({len(o)})"
    return type(o).__name__


def available(user_data=None):
    """설치되어 vault 를 찾을 수 있는 지갑 목록."""
    out = []
    for w in EXT_IDS:
        try:
            if storage_dir(w, user_data):
                out.append(w)
        except Exception:
            pass
    return out


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        w = sys.argv[1]
        print(json.dumps(shape(storage_record(w)), ensure_ascii=False, indent=2))
    else:
        print("설치된 지갑:", available())
        for w in available():
            d = storage_dir(w)
            print(f"  {w:10s} {d}")
