"""CI runs `ruff check .` before the tests; run the same check here (review M-02).

A lint error stops CI before any test runs, so a local `uv run pytest` must
catch it too.
"""

from __future__ import annotations

import subprocess
import sys

from conftest import ROOT


def test_ruff_check_passes():
    r = subprocess.run([sys.executable, "-m", "ruff", "check", "."], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
