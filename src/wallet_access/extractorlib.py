#!/usr/bin/env python3
"""LevelDB record helpers for generated extractors, extract(records, ext_id).

records is the [(key_bytes, value_bytes), ...] list from leveldb_reader, unchanged. The generated_runner
allowlist is just this module, re and a few others, so keep only wallet-agnostic helpers here.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Iterator


def _as_text(b) -> str:
    if isinstance(b, (bytes, bytearray)):
        return bytes(b).decode("latin-1", "replace")
    return str(b)


def records_blob(records: Iterable) -> str:
    """All keys and values joined with \\x00 as latin-1 text, for regex extraction."""
    return "\x00".join(_as_text(x) for k, v in records for x in (k, v) if x)


def iter_records(records: Iterable) -> Iterator[tuple[str, str]]:
    """Yield (key, value) as latin-1 strings. Skips deletions, whose value is None."""
    for k, v in records:
        if v is None:
            continue
        yield _as_text(k), _as_text(v)


def find_by_key(records: Iterable, needle: str) -> list[str]:
    """Values of records whose key contains needle."""
    return [v for k, v in iter_records(records) if needle in k]


def unescape_json(s: str) -> Any:
    """Parse escaped JSON, the `"{\\"a\\":..}"` form extensions write to storage."""
    return json.loads(s.encode("latin-1", "replace").decode("unicode_escape"))


def loads(s: str) -> Any:
    return json.loads(s)


def to_int_array(s: str) -> list[int]:
    """'12,34,56' to [12,34,56], for bytes IndexedDB stored as an int array."""
    return [int(x) for x in s.replace(" ", "").split(",") if x != ""]


__all__ = [
    "records_blob", "iter_records", "find_by_key",
    "unescape_json", "loads", "to_int_array",
]
