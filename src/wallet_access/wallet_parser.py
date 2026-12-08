"""Chrome 확장 저장소(storage.local / IndexedDB)를 {저장 키: 값} 으로 읽는다.

지갑별 추출 규칙은 두지 않는다. vault 레코드는 생성 복호화기가 storage_record() 결과에서 찾는다.
"""

import base64
import contextlib
import glob
import json
import os
import re
import sys

from . import leveldb_reader as L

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


_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _bundled_user_data_roots():
    """확장 미설치 PC 용으로 repo 에 함께 둔 User Data 폴더들.

    JELLY_VAULT_DIR → <repo>/vault_transfer → <repo>/vault 순. 각 폴더는 .../Google/Chrome/User Data
    트리를 담았거나 User Data 디렉터리 자체일 수 있다."""
    roots = []
    env = os.environ.get("JELLY_VAULT_DIR", "").strip()
    cands = ([env] if env else []) + [os.path.join(_REPO, "vault_transfer"), os.path.join(_REPO, "vault")]
    for base in cands:
        if not os.path.isdir(base):
            continue
        ud = os.path.join(base, "Google", "Chrome", "User Data")
        if os.path.isdir(ud):
            roots.append(ud)
        elif os.path.isdir(os.path.join(base, "Default")) or glob.glob(os.path.join(base, "Profile*")):
            roots.append(base)   # base 자체가 User Data 디렉터리
    return roots


def _profiles(user_data=None):
    ud = user_data or _chrome_user_data()
    names = ["Default"] + [os.path.basename(p) for p in glob.glob(os.path.join(ud, "Profile*"))]
    return [p for p in (os.path.join(ud, n) for n in names) if os.path.isdir(p)]


def _resolve_ext_id(wallet_or_id):
    """지갑명이면 EXT_IDS 로, 아니면 그 자체를 확장 ID 로 본다(임의 확장 범용)."""
    w = (wallet_or_id or "").lower()
    return EXT_IDS.get(w, wallet_or_id)


def _dir_candidates(ext_id, prof):
    return [
        ("storage.local",
         os.path.join(prof, "Local Extension Settings", ext_id)),
        ("indexeddb",
         os.path.join(prof, "IndexedDB", f"chrome-extension_{ext_id}_0.indexeddb.leveldb")),
    ]


def storage_dirs(wallet_or_id, user_data=None):
    """확장이 storage 를 둔 모든 LevelDB 디렉터리 [(kind, path)] (두 백엔드 × 모든 프로필).

    user_data 를 주지 않았고 로컬 Chrome 에서 못 찾으면 repo 에 함께 둔 vault 폴더로 폴백한다."""
    ext_id = _resolve_ext_id(wallet_or_id)

    def _scan(user_datas):
        return [(kind, d) for ud in user_datas for prof in _profiles(ud)
                for kind, d in _dir_candidates(ext_id, prof) if os.path.isdir(d)]

    found = _scan([user_data or _chrome_user_data()])
    if not found and user_data is None:
        found = _scan(_bundled_user_data_roots())
    return found


def storage_dir(wallet_or_id, user_data=None):
    """storage_dirs 의 첫 디렉터리(storage.local 이 IndexedDB 보다 앞)."""
    dirs = storage_dirs(wallet_or_id, user_data)
    return dirs[0][1] if dirs else None


def read_records(wallet_or_id, user_data=None):
    """확장의 모든 LevelDB (key, value) 레코드(두 백엔드·모든 프로필 병합)."""
    recs = [r for _kind, d in storage_dirs(wallet_or_id, user_data) for r in L.read_leveldb(d)]
    if not recs:
        raise FileNotFoundError(f"{wallet_or_id} storage 를 찾지 못함 "
                                "(미설치이거나 다른 프로필/브라우저)")
    return recs


def extract_generic(wallet_or_id, extractor_path, user_data=None):
    """등록된 생성 추출기(extractorlib 기반)로 저장 레코드에서 vault record 를 만든다."""
    from decryptors.generated_runner import EXTRACTOR, load_path
    return load_path(extractor_path, EXTRACTOR)(read_records(wallet_or_id, user_data),
                                                _resolve_ext_id(wallet_or_id))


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
            if val in [x for k2, x in out.items() if k2 == key or k2.startswith(key + "#")]:
                continue
            n = 2
            while f"{key}#{n}" in out:
                n += 1
            key = f"{key}#{n}"
        out[key] = val
    return out


# 값은 밖으로 내보내지 않고 길이와 형식 이름만 낸다. 짧은 값은 낱말("scrypt" 등)과 구분되지 않아
# 판정하지 않고, 문법상 여러 형식이 맞으면 하나를 고르지 않고 모두 적는다.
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
    """s 가 문법상 맞는 형식 이름들을 '|' 로 이어 돌려준다(문자 집합이 좁은 순). 짧으면 None."""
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
        with contextlib.suppress(Exception):
            base64.b64decode(s, validate=True)
            fmts.append("base64")
    elif ("-" in s or "_" in s) and _B64URL_RE.fullmatch(s) and len(s.rstrip("=")) % 4 != 1:
        unpadded = s.rstrip("=")
        with contextlib.suppress(Exception):
            base64.urlsafe_b64decode(unpadded + "=" * (-len(unpadded) % 4))
            fmts.append("base64url")
    elif not fmts and _B64_NOPAD_RE.fullmatch(s) and len(s) % 4 != 1:
        # 패딩 없는 base64: 영숫자 문자열은 거의 모두 문법상 맞으므로, 위의 어느 형식으로도 읽히지
        # 않을 때만(예: + / 가 있거나 base58 알파벳 밖 글자 0·O·I·l 포함) 후보로 적는다.
        fmts.append("base64-nopad")
    if fmts and _LETTERS_RE.fullmatch(s):
        fmts.append("text")
    return "|".join(fmts) or "text"


def shape(o, depth=0):
    """비밀 값 없이 구조만 남긴다. 문자열은 str(길이) 또는 str(길이,형식)."""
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
        with contextlib.suppress(Exception):
            if storage_dir(w, user_data):
                out.append(w)
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(json.dumps(shape(storage_record(sys.argv[1])), ensure_ascii=False, indent=2))
    else:
        wallets = available()
        print("설치된 지갑:", wallets)
        for w in wallets:
            print(f"  {w:10s} {storage_dir(w)}")
