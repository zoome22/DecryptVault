"""Read Chrome extension storage (storage.local, IndexedDB) as {storage key: value}.

Picking the vault record out of it is the generated decryptor's job."""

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
    """User Data folders bundled with the repo, for machines without the extension installed.

    Checked in order: JELLY_VAULT_DIR, <repo>/vault_transfer, <repo>/vault. Each one either holds a
    .../Google/Chrome/User Data tree or is a User Data directory itself."""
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
            roots.append(base)   # base is the User Data directory itself
    return roots


def _profiles(user_data=None):
    ud = user_data or _chrome_user_data()
    names = ["Default"] + [os.path.basename(p) for p in glob.glob(os.path.join(ud, "Profile*"))]
    return [p for p in (os.path.join(ud, n) for n in names) if os.path.isdir(p)]


def _resolve_ext_id(wallet_or_id):
    """Map a wallet name through EXT_IDS. Anything else is taken as an extension ID."""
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
    """Every LevelDB directory holding the extension's storage, as [(kind, path)].

    Covers both backends and all profiles. Without user_data, falls back to the vault folders bundled
    with the repo when local Chrome has nothing."""
    ext_id = _resolve_ext_id(wallet_or_id)

    def _scan(user_datas):
        return [(kind, d) for ud in user_datas for prof in _profiles(ud)
                for kind, d in _dir_candidates(ext_id, prof) if os.path.isdir(d)]

    found = _scan([user_data or _chrome_user_data()])
    if not found and user_data is None:
        found = _scan(_bundled_user_data_roots())
    return found


def storage_dir(wallet_or_id, user_data=None):
    """First of storage_dirs. storage.local comes before IndexedDB."""
    dirs = storage_dirs(wallet_or_id, user_data)
    return dirs[0][1] if dirs else None


def read_records(wallet_or_id, user_data=None):
    """All LevelDB (key, value) records for the extension, merged across both backends and all profiles."""
    recs = [r for _kind, d in storage_dirs(wallet_or_id, user_data) for r in L.read_leveldb(d)]
    if not recs:
        raise FileNotFoundError(f"{wallet_or_id} storage not found "
                                "(not installed, or another profile/browser)")
    return recs


def extract_generic(wallet_or_id, extractor_path, user_data=None):
    """Build the vault record from stored records with a registered generated extractor."""
    from decryptors.generated_runner import EXTRACTOR, load_path
    return load_path(extractor_path, EXTRACTOR)(read_records(wallet_or_id, user_data),
                                                _resolve_ext_id(wallet_or_id))


_JSON_DEC = json.JSONDecoder()
_EMBED_SCAN_LIMIT = 2000      # max embedded JSON objects pulled from one value


def _unwrap(v, depth=0):
    """Decode nested JSON strings fully, recursing into dicts and lists."""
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
    """Pull JSON objects starting at '{' out of a non-JSON value, such as IndexedDB serialization."""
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
    """Whole extension storage as {storage key: value}."""
    out = {}
    for k, v in read_records(wallet_or_id, user_data):
        if not v:
            continue
        key = k.decode("latin-1", "replace")
        if not key.isprintable():
            key = "".join(ch for ch in key if ch.isprintable())   # e.g. IndexedDB UTF-16 keys
        text = v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
        try:
            val = _unwrap(json.loads(text))
        except Exception:
            found = _embedded_json(text)
            if not found:
                continue
            val = found[0] if len(found) == 1 else found
        if key in out:                               # another version of the same key (LevelDB log vs table)
            if val in [x for k2, x in out.items() if k2 == key or k2.startswith(key + "#")]:
                continue
            n = 2
            while f"{key}#{n}" in out:
                n += 1
            key = f"{key}#{n}"
        out[key] = val
    return out


# Values never leave; only length and format names do. Short values can't be told apart from words
# like "scrypt", so they get no format. If several formats match syntactically, list them all.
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
    """'|'-joined names of the formats s matches, narrowest charset first. None if s is too short."""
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
        # Almost any alphanumeric string is valid unpadded base64, so only list it when nothing above
        # matched (e.g. it has + or /, or 0, O, I, l from outside the base58 alphabet).
        fmts.append("base64-nopad")
    if fmts and _LETTERS_RE.fullmatch(s):
        fmts.append("text")
    return "|".join(fmts) or "text"


def shape(o, depth=0):
    """Structure only, no secret values. Strings become str(len) or str(len,format)."""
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
    """Wallets that are installed and have a findable vault."""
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
        print("installed wallets:", wallets)
        for w in wallets:
            print(f"  {w:10s} {storage_dir(w)}")
