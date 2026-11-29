"""Point-in-time signal access (DESIGN.md §6.3, §10.1)."""

from asset_graph.signals.build import build
from asset_graph.signals.leakage import LeakageError
from asset_graph.signals.store import SnapshotStore

__all__ = ["LeakageError", "SnapshotStore", "build"]
