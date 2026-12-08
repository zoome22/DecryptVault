"""Refactoring regression test: current output must match the hashes in tests/golden.

Regenerate goldens, only after an intended output change:
    DV_LANG=ko python tests/snapshot.py prompts > tests/golden/prompts_ko.json
    python tests/snapshot.py prompts > tests/golden/prompts_en.json
    python tests/snapshot.py render > tests/golden/render.json
    python tests/snapshot.py engine > tests/golden/engine.json
The engine test runs only trust by default. Set DV_FULL_ENGINE=1 for all wallets.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "tests" / "golden"
needs_jelly = pytest.mark.skipif(not (ROOT / "jelly" / "trust").is_dir(), reason="needs jelly/ (jelly.7z)")


def _snapshot(*args: str, lang: str | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k != "DV_LANG"}
    if lang:
        env["DV_LANG"] = lang
    proc = subprocess.run([sys.executable, str(ROOT / "tests" / "snapshot.py"), *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, proc.stderr[-3000:]
    return json.loads(proc.stdout)


def _compare(actual: dict, golden_file: str, only: set[str] | None = None) -> None:
    expected = json.loads((GOLDEN / golden_file).read_text(encoding="utf-8"))
    if only is not None:
        expected = {k: v for k, v in expected.items() if k.split(":")[0] in only}
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    changed = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    assert not (missing or extra or changed), f"missing={missing} extra={extra} changed={changed}"


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_prompts(lang):
    _compare(_snapshot("prompts", lang=lang), f"prompts_{lang}.json")


@needs_jelly
def test_render():
    _compare(_snapshot("render"), "render.json")


@needs_jelly
def test_engine():
    if os.environ.get("DV_FULL_ENGINE"):
        _compare(_snapshot("engine"), "engine.json")
    else:
        _compare(_snapshot("engine", "trust"), "engine.json", only={"trust"})
