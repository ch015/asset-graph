from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from asset_graph.signals import SnapshotStore

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples" / "fixture"
T0 = datetime(2025, 4, 1, tzinfo=UTC)


@pytest.fixture
def store() -> SnapshotStore:
    return SnapshotStore(FIXTURE / "manifest.yaml", FIXTURE)
