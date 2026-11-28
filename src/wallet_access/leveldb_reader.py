"""
공통 LevelDB 리더 (Chrome 확장 storage.local / IndexedDB 추출용)

- .ldb (SSTable) : 블록 파싱 + 압축 해제(snappy/zstd/zlib via cramjam)
- .log           : 32KB 블록 디프레이밍 + WriteBatch 파싱
- read_leveldb(dir) : 디렉터리의 모든 .ldb/.log 를 읽어 (key, value) bytes 목록 반환
                      (로그가 sstable 보다 최신이므로 key 중복 시 로그 우선)

필요: pip install cramjam
"""

import os
import glob
import struct

try:
    import cramjam
except ImportError:
    cramjam = None


def _varint(b, i):
    result = 0
    shift = 0
    while True:
        c = b[i]
        i += 1
        result |= (c & 0x7F) << shift
        if not (c & 0x80):
            break
        shift += 7
    return result, i


def _decompress(data: bytes, comp: int) -> bytes:
    if comp == 0:
        return data
    if comp == 1:  # snappy (raw block format)
        return bytes(cramjam.snappy.decompress_raw(data))
    if comp == 2:  # zstd
        return bytes(cramjam.zstd.decompress(data))
    if comp == 4:  # zlib
        import zlib
        return zlib.decompress(data)
    raise ValueError(f"unknown compression type {comp}")


def _parse_block(block: bytes):
    """SSTable 데이터/인덱스 블록 → [(key, value)] (prefix 압축 복원)."""
    n = len(block)
    if n < 4:
        return []
    num_restarts = struct.unpack("<I", block[n - 4:n])[0]
    restart_start = n - 4 - 4 * num_restarts
    if restart_start < 0:
        restart_start = n - 4
    data = block[:restart_start]
    i = 0
    key = b""
    out = []
    while i < len(data):
        try:
            shared, i = _varint(data, i)
            nonshared, i = _varint(data, i)
            vlen, i = _varint(data, i)
        except IndexError:
            break
        key = key[:shared] + data[i:i + nonshared]
        i += nonshared
        val = data[i:i + vlen]
        i += vlen
        out.append((key, val))
    return out


def read_sstable(path):
    out = []
    with open(path, "rb") as f:
        f.seek(0, 2)
        fsize = f.tell()
        if fsize < 48:
            return out
        f.seek(fsize - 48)
        footer = f.read(48)

        def read_block(off, sz):
            f.seek(off)
            data = f.read(sz)
            comp = f.read(1)[0]  # trailer: 1-byte type + 4-byte crc
            return _decompress(data, comp)

        i = 0
        _mo, i = _varint(footer, i)
        _ms, i = _varint(footer, i)
        io, i = _varint(footer, i)
        isz, i = _varint(footer, i)
        try:
            index = _parse_block(read_block(io, isz))
        except Exception:
            return out
        for _k, v in index:
            try:
                off, j = _varint(v, 0)
                sz, j = _varint(v, j)
                out.extend(_parse_block(read_block(off, sz)))
            except Exception:
                continue
    # internal key: user_key(8바이트 seq/type 트레일러 제거)
    cleaned = []
    for k, v in out:
        uk = k[:-8] if len(k) > 8 else k
        cleaned.append((uk, v))
    return cleaned


def read_log(path):
    b = open(path, "rb").read()
    BS = 32768
    results = []
    frag = b""
    pos = 0
    while pos < len(b):
        block = b[pos:pos + BS]
        pos += BS
        p = 0
        while p + 7 <= len(block):
            length = block[p + 4] | (block[p + 5] << 8)
            rtype = block[p + 6]
            p += 7
            if length == 0 and rtype == 0:
                break
            chunk = block[p:p + length]
            p += length
            if rtype == 1:      # FULL
                results.append(chunk)
            elif rtype == 2:    # FIRST
                frag = chunk
            elif rtype == 3:    # MIDDLE
                frag += chunk
            elif rtype == 4:    # LAST
                frag += chunk
                results.append(frag)
                frag = b""
    kvs = []
    for batch in results:
        if len(batch) < 12:
            continue
        count = struct.unpack("<I", batch[8:12])[0]
        i = 12
        for _ in range(count):
            if i >= len(batch):
                break
            t = batch[i]
            i += 1
            try:
                if t == 1:  # PUT
                    klen, i = _varint(batch, i)
                    key = batch[i:i + klen]; i += klen
                    vlen, i = _varint(batch, i)
                    val = batch[i:i + vlen]; i += vlen
                    kvs.append((key, val))
                elif t == 0:  # DELETE
                    klen, i = _varint(batch, i)
                    key = batch[i:i + klen]; i += klen
                    kvs.append((key, None))
                else:
                    break
            except IndexError:
                break
    return kvs


def read_leveldb(directory):
    """디렉터리의 모든 .ldb/.log 레코드를 합쳐 반환. 로그(최신) 우선."""
    recs = []
    for p in sorted(glob.glob(os.path.join(directory, "*.ldb"))):
        recs.extend(read_sstable(p))
    for p in sorted(glob.glob(os.path.join(directory, "*.log"))):
        recs.extend(read_log(p))
    return recs


if __name__ == "__main__":
    import sys
    d = sys.argv[1]
    recs = read_leveldb(d)
    print(f"{len(recs)} records from {d}")
    for k, v in recs[:20]:
        print(repr(k[:60]), "=>", repr((v or b"")[:80]))
