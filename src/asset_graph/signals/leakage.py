"""Leakage checks: nothing later than t0 may reach the observed signals."""

from __future__ import annotations

from datetime import datetime

from asset_graph.ingest.cve5 import CveRecord
from asset_graph.ingest.manifest import parse_time


class LeakageError(RuntimeError):
    """Raised when data from after the as-of time would be used."""


def check_snapshot_time(snapshot_id: str, taken_at: datetime, as_of: datetime) -> None:
    if taken_at > as_of:
        raise LeakageError(f"snapshot {snapshot_id} taken at {taken_at} is after as_of {as_of}")


def check_record(rec: CveRecord, as_of: datetime) -> None:
    """A record inside a t0 snapshot must not carry timestamps after t0."""
    for label, value in (("dateUpdated", rec.date_updated), ("datePublished", rec.date_published)):
        if value and parse_time(utc_iso(value)) > as_of:
            raise LeakageError(f"{rec.cve_id}: {label} {value} is after as_of {as_of}")
    for value in rec.adp_dates:
        if parse_time(utc_iso(value)) > as_of:
            raise LeakageError(f"{rec.cve_id}: ADP dateUpdated {value} is after as_of {as_of}")


def utc_iso(value: str) -> str:
    """Normalize a CVE JSON 5 timestamp; values without a zone are UTC per the schema."""
    v = value.strip().replace("Z", "+00:00")
    if len(v) == 10:
        v += "T00:00:00"
    if "+" not in v[10:] and "-" not in v[10:]:
        v += "+00:00"
    return v
