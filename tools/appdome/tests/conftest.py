"""pytest setup: import path, synthetic fixtures, and the opt-in --samples integration run."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))


def pytest_addoption(parser):
    parser.addoption("--samples", action="store_true",
                     help="run integration tests on real samples (manifest JSON in $AD_SAMPLES)")


def pytest_configure(config):
    config.addinivalue_line("markers", "samples: integration test on real files (needs --samples and AD_SAMPLES)")


def pytest_collection_modifyitems(config, items):
    if config.getoption("--samples") and os.environ.get("AD_SAMPLES"):
        return
    skip = pytest.mark.skip(reason="needs --samples and AD_SAMPLES=<manifest.json>")
    for item in items:
        if "samples" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def manifest() -> dict:
    p = os.environ.get("AD_SAMPLES")
    if not p or not Path(p).is_file():
        pytest.skip("AD_SAMPLES does not point to a manifest file")
    return json.loads(Path(p).read_text())


_ROWS: list[tuple[str, str, int, int, str]] = []


@pytest.fixture(scope="session")
def record():
    """record(sample, check, matched, total, note=''): row for the end-of-run match-rate table."""
    def add(sample: str, check: str, matched: int, total: int, note: str = "") -> None:
        _ROWS.append((sample, check, matched, total, note))
    return add


def pytest_terminal_summary(terminalreporter):
    if not _ROWS:
        return
    tr = terminalreporter
    tr.section("sample match rates")
    tr.write_line(f"{'sample':<12} {'check':<22} {'matched':>9} {'total':>9} {'rate':>8}  note")
    for s, c, m, t, n in sorted(_ROWS):
        rate = f"{100.0 * m / t:.2f}%" if t else "-"
        tr.write_line(f"{s:<12} {c:<22} {m:>9} {t:>9} {rate:>8}  {n}")
