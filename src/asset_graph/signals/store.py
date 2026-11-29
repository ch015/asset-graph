"""Dated access to snapshots listed in a manifest.

Every read names an `as_of` time. The store returns the latest snapshot
whose data existed at or before `as_of`, and refuses anything later.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from asset_graph.ingest.cve5 import CveRecord, load_records
from asset_graph.ingest.epss import EpssSnapshot, load_epss
from asset_graph.ingest.kev import KevSnapshot, load_kev
from asset_graph.ingest.manifest import Manifest, SnapshotEntry, load_manifest, verify
from asset_graph.signals.leakage import LeakageError, check_snapshot_time


class SnapshotStore:
    def __init__(self, manifest: Manifest | Path, data_dir: Path, cache_dir: Path | None = None):
        self.manifest = manifest if isinstance(manifest, Manifest) else load_manifest(manifest)
        self.data_dir = Path(data_dir)
        self.cache_dir = cache_dir
        self._cache: dict[str, object] = {}
        self.used: dict[str, SnapshotEntry] = {}  # snapshot id -> entry, for run manifests

    def entry(self, kind: str, as_of: datetime) -> SnapshotEntry:
        candidates = [s for s in self.manifest.of_kind(kind) if s.taken_at <= as_of]
        if not candidates:
            later = self.manifest.of_kind(kind)
            hint = f" (earliest is {later[0].taken_at})" if later else ""
            raise LeakageError(f"no {kind} snapshot at or before {as_of}{hint}")
        return candidates[-1]

    def _load(self, entry: SnapshotEntry, as_of: datetime):
        check_snapshot_time(entry.id, entry.taken_at, as_of)
        if entry.id not in self._cache:
            path = verify(entry, self.data_dir)
            if entry.kind == "kev":
                obj = load_kev(path)
            elif entry.kind == "epss":
                if entry.file_date is None:
                    raise ValueError(f"{entry.id}: epss entries need file_date")
                obj = load_epss(path, entry.file_date)
                if obj.score_date != entry.taken_at:
                    raise LeakageError(
                        f"{entry.id}: file score_date {obj.score_date} != manifest taken_at "
                        f"{entry.taken_at}"
                    )
            else:
                obj = load_records(path, self.cache_dir, entry.sha256)
            self._cache[entry.id] = obj
        self.used[entry.id] = entry
        return self._cache[entry.id]

    def kev(self, as_of: datetime) -> KevSnapshot:
        return self._load(self.entry("kev", as_of), as_of)

    def epss(self, as_of: datetime) -> EpssSnapshot:
        return self._load(self.entry("epss", as_of), as_of)

    def cve_records(self, as_of: datetime) -> list[CveRecord]:
        return self._load(self.entry("cve5", as_of), as_of)

    def load_exact(self, snapshot_id: str, as_of: datetime):
        """Load a named snapshot; raises LeakageError if it is later than as_of."""
        for s in self.manifest.snapshots:
            if s.id == snapshot_id:
                return self._load(s, as_of)
        raise KeyError(snapshot_id)
