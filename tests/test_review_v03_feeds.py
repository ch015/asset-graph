"""CVE ids and record caches (v0.3 implementation review m-03, m-11)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from asset_graph.triage import feeds, scans

QUIET = {"log": lambda *a: None}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p

# ----------------------------------------------------------------------------- m-03

def test_cve_id_check_is_strict():
    assert scans.CVE_RE.match("CVE-2021-1234")
    for bad in ("CVE-2021-1234\n", "CVE-2021-１２３４", "CVE-2021-1234/../x"):
        assert not scans.Finding(bad, bad, "p", "1", "", "", (), "").is_cve, repr(bad)


def test_record_fetch_skips_malformed_ids(tmp_path):
    recs, status = feeds.fetch_records(tmp_path, {"cve5": {"commit": "abc"}},
                                       ["CVE-2021-1234\n"], offline=False, log=lambda *a: None)
    assert recs == {} and status["status"] == {"invalid_id": 1}


# ----------------------------------------------------------------------------- m-11

def test_cve_commit_is_reused_within_a_day(tmp_path):
    now = datetime(2026, 12, 3, 12, tzinfo=UTC)
    prev = {"cve5": {"commit": "old", "commit_date": "2026-12-03T00:00:00Z", "pinned": True,
                     "pinned_at": (now - timedelta(hours=3)).isoformat()}}
    assert feeds.choose_cve_commit(prev, ("new", "d"), now) == ("old", "2026-12-03T00:00:00Z")
    prev["cve5"]["pinned_at"] = (now - timedelta(hours=30)).isoformat()
    assert feeds.choose_cve_commit(prev, ("new", "d"), now) == ("new", "d")
    assert feeds.choose_cve_commit(None, ("new", "d"), now) == ("new", "d")


def test_old_record_caches_are_removed(tmp_path):
    for c in ("old1", "old2", "keep"):
        (tmp_path / "cve5-records" / c).mkdir(parents=True)
    (tmp_path / "cve5-records" / "keep" / "lock.json").write_text("{}", encoding="utf-8")
    removed = feeds.prune_record_caches(tmp_path, "keep")
    assert sorted(removed) == ["old1", "old2"]
    assert [p.name for p in (tmp_path / "cve5-records").iterdir()] == ["keep"]
