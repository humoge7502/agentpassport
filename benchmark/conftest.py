"""Bridge fixtures from tests/conftest.py so `pytest benchmark` works from repo root."""
from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parents[1] / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from conftest import (  # noqa: E402,F401
    Helper,
    Ids,
    app,
    client,
    future_iso,
    h,
    now_iso,
    platform,
)
