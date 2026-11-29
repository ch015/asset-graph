"""Outcome variable y_v from two KEV snapshots (DESIGN.md §6.3).

y_v = 1 iff v is not in KEV(t0) and v is in KEV(t0 + delta). This reads a
future snapshot on purpose: it is truth-side data and never reaches the
observed signals.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from asset_graph.signals.store import SnapshotStore


@dataclass(frozen=True)
class Outcomes:
    t0: datetime
    t1: datetime
    positives: frozenset[str]  # y_v = 1
    deleted: frozenset[str]  # in KEV(t0) but not in KEV(t0+delta): rule (a)
    kev_t0_snapshot: str
    kev_t1_snapshot: str


def outcomes(store: SnapshotStore, t0: datetime, delta_days: int) -> Outcomes:
    t1 = t0 + timedelta(days=delta_days)
    e0 = store.entry("kev", t0)
    e1 = store.entry("kev", t1)
    if e1.taken_at <= t0:
        raise ValueError(f"no KEV snapshot after t0 within the outcome window (latest {e1.id})")
    k0 = store.kev(t0)
    k1 = store.kev(t1)
    return Outcomes(
        t0=t0,
        t1=t1,
        positives=frozenset(k1.cve_ids - k0.cve_ids),
        deleted=frozenset(k0.cve_ids - k1.cve_ids),
        kev_t0_snapshot=e0.id,
        kev_t1_snapshot=e1.id,
    )
