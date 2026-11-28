#!/usr/bin/env python3
"""
extractorlib.py — vault 추출기의 "토대"(primitive 라이브러리)
=============================================================
범용 저장소 리더의 설계 전제: **지갑마다 추출 regex 를 손으로 쓰지 않는다.** 연구자는
LevelDB 레코드를 다루는 표준 헬퍼만 한곳에 모아 두고(= 이 파일, '토대'), 해석
레이어(LLM)가 그 헬퍼 + re 로 조립해 `extract(records, ext_id)` 한 함수로 추출 코드를
직접 짠다. LLM 은 이미 확장 소스를 읽어 vault 가 어느 storage key 의 어떤 JSON 모양으로
저장되는지 아므로, 그 지식을 추출기로 내보내면 저장소 리더가 특정 지갑에 묶이지 않는다.

입력 계약:
  records = [(key_bytes, value_bytes), ...]   # 범용 LevelDB 리더(leveldb_reader)가 준 그대로
  ext_id  = 확장 ID 문자열(참고용; 추출에 꼭 쓸 필요는 없음)
출력:
  정규화된 vault 레코드(dict/bytes/list). 복호화기(decrypt)가 받는 그 입력.

이 라이브러리 + `re` 가 LLM 추출기가 쓸 수 있는 전부다(generated_runner 의 allowlist).
지갑 하드코딩 0 — 전부 LevelDB/JSON/인코딩 일반 연산이다.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Iterator


def _as_text(b) -> str:
    if isinstance(b, (bytes, bytearray)):
        return bytes(b).decode("latin-1", "replace")
    return str(b)


def records_blob(records: Iterable) -> str:
    """모든 레코드의 key·value 를 \\x00 로 이어붙인 하나의 latin-1 텍스트.
    압축 해제까지 끝난 상태라 regex 추출이 안정적(기존 _blob 과 동일 규약)."""
    parts = []
    for k, v in records:
        if k:
            parts.append(_as_text(k))
        if v:
            parts.append(_as_text(v))
    return "\x00".join(parts)


def iter_records(records: Iterable) -> Iterator[tuple[str, str]]:
    """(key_str, value_str) 를 latin-1 로 디코드해 하나씩. 키명으로 레코드를 가를 때 쓴다
    (예: 'encryption.encryptionKey' 레코드 vs 'vault.seed.*' 레코드)."""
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
