"""Build observed signals as of t0 (DESIGN.md §6.3, §10.1)."""

from __future__ import annotations

from datetime import datetime

from asset_graph.attack.impact import classify
from asset_graph.ingest.manifest import parse_time
from asset_graph.model.vuln import Signal
from asset_graph.signals.leakage import check_record, utc_iso
from asset_graph.signals.store import SnapshotStore


def build(store: SnapshotStore, as_of: datetime, stats: dict | None = None) -> dict[str, Signal]:
    """Signals for every CVE that is observable at `as_of`.

    Pool eligibility: state PUBLISHED and datePublished strictly before as_of.
    Every record used passes the leakage check; a violation raises. If `stats`
    is given it receives the check counts for the run manifest.
    """
    kev = store.kev(as_of)
    epss = store.epss(as_of)
    out: dict[str, Signal] = {}
    n = {"records_read": 0, "records_skipped_not_published": 0,
         "records_skipped_not_yet_published": 0, "records_checked": 0, "adp_dates_checked": 0}
    for rec in store.cve_records(as_of):
        n["records_read"] += 1
        if rec.state != "PUBLISHED" or not rec.date_published:
            n["records_skipped_not_published"] += 1
            continue
        if parse_time(utc_iso(rec.date_published)) >= as_of:
            n["records_skipped_not_yet_published"] += 1
            continue
        check_record(rec, as_of)
        n["records_checked"] += 1
        n["adp_dates_checked"] += len(rec.adp_dates)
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
    if stats is not None:
        stats.update(n)
        stats["as_of"] = as_of.isoformat()
    return out
