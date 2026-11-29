"""Build observed signals as of t0 (DESIGN.md §6.3, §10.1)."""

from __future__ import annotations

from datetime import datetime

from asset_graph.attack.impact import classify
from asset_graph.ingest.manifest import parse_time
from asset_graph.model.vuln import Signal
from asset_graph.signals.leakage import check_record, utc_iso
from asset_graph.signals.store import SnapshotStore


def build(store: SnapshotStore, as_of: datetime) -> dict[str, Signal]:
    """Signals for every CVE that is observable at `as_of`.

    Pool eligibility: state PUBLISHED and datePublished strictly before as_of.
    Every record used passes the leakage check; a violation raises.
    """
    kev = store.kev(as_of)
    epss = store.epss(as_of)
    out: dict[str, Signal] = {}
    for rec in store.cve_records(as_of):
        if rec.state != "PUBLISHED" or not rec.date_published:
            continue
        if parse_time(utc_iso(rec.date_published)) >= as_of:
            continue
        check_record(rec, as_of)
        e = epss.scores.get(rec.cve_id)
        out[rec.cve_id] = Signal(
            cve_id=rec.cve_id,
            published=rec.date_published[:10],
            cvss_score=rec.cvss_score,
            cvss_version=rec.cvss_version,
            cvss_vector=rec.cvss_vector,
            cvss_source=rec.cvss_source,
            cwes=rec.cwes,
            epss=e[0] if e else None,
            epss_percentile=e[1] if e else None,
            kev=rec.cve_id in kev.cve_ids,
            impact=classify(rec.cvss_vector, rec.cwes),
        )
    return out
