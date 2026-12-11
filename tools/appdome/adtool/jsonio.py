"""Deterministic JSON output."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def _default(o: Any) -> Any:
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, Path):
        return str(o)
    raise TypeError(f"not JSON serialisable: {type(o).__name__}")


def dumps(obj: Any, indent: int | None = 1) -> str:
    """JSON text with a stable layout (insertion order kept, UTF-8, trailing newline)."""
    return json.dumps(obj, indent=indent, ensure_ascii=False, default=_default) + "\n"


def emit(obj: Any, out: str | None = None) -> None:
    """Write `obj` as JSON to `out` (file path) or to stdout."""
    text = dumps(obj)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def load(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))
