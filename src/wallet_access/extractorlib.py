#!/usr/bin/env python3
"""생성 추출기 extract(records, ext_id) 가 쓰는 LevelDB 레코드 헬퍼.

records 는 leveldb_reader 가 준 [(key_bytes, value_bytes), ...] 그대로다. generated_runner 의
allowlist 가 이 모듈과 re 등 몇 개뿐이라, 여기에는 지갑과 무관한 일반 연산만 둔다.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Iterator


def _as_text(b) -> str:
    if isinstance(b, (bytes, bytearray)):
        return bytes(b).decode("latin-1", "replace")
    return str(b)


def records_blob(records: Iterable) -> str:
    """모든 레코드의 key, value 를 \\x00 로 이어붙인 latin-1 텍스트(regex 추출용)."""
    return "\x00".join(_as_text(x) for k, v in records for x in (k, v) if x)


def iter_records(records: Iterable) -> Iterator[tuple[str, str]]:
    """(key, value) 를 latin-1 문자열로 하나씩. 삭제 레코드(value None)는 건너뛴다."""
    for k, v in records:
        if v is None:
            continue
        yield _as_text(k), _as_text(v)


def find_by_key(records: Iterable, needle: str) -> list[str]:
    """키명에 needle 이 들어간 레코드들의 value 문자열 목록."""
    return [v for k, v in iter_records(records) if needle in k]


def unescape_json(s: str) -> Any:
    """이스케이프된 JSON 문자열(확장이 storage 에 넣은 `"{\\"a\\":..}"` 형태)을 파싱."""
    return json.loads(s.encode("latin-1", "replace").decode("unicode_escape"))


def loads(s: str) -> Any:
    return json.loads(s)


def to_int_array(s: str) -> list[int]:
    """'12,34,56' → [12,34,56] (IndexedDB 가 바이트를 정수 배열로 저장한 경우)."""
    return [int(x) for x in s.replace(" ", "").split(",") if x != ""]


__all__ = [
    "records_blob", "iter_records", "find_by_key",
    "unescape_json", "loads", "to_int_array",
]
