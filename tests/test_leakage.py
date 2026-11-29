"""Leakage tests (DESIGN.md §10.1): nothing after t0 may reach observed signals."""

from __future__ import annotations

import json
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from asset_graph.ingest.cve5 import CveRecord
from asset_graph.ingest.manifest import sha256_file
from asset_graph.signals import LeakageError, SnapshotStore, build
from asset_graph.signals.leakage import check_record
from conftest import FIXTURE, T0


def test_store_picks_latest_snapshot_not_after_t0(store):
    assert store.entry("kev", T0).id == "kev@2025-03-31"
    assert store.entry("kev", datetime(2025, 7, 1, tzinfo=UTC)).id == "kev@2025-06-01"
    # the EPSS file dated t0 is scored at 12:55Z on t0, i.e. after t0 00:00Z
    assert store.entry("epss", T0).id == "epss@2025-03-31"
    assert store.entry("cve5", T0).id == "cve5@2025-04-01"


def test_store_refuses_future_snapshot(store):
    with pytest.raises(LeakageError):
        store.load_exact("epss@2025-04-01", T0)
    with pytest.raises(LeakageError):
        store.load_exact("kev@2025-09-25", T0)
    with pytest.raises(LeakageError):
        store.entry("kev", datetime(2024, 1, 1, tzinfo=UTC))


def test_signals_use_only_t0_data(store):
    sig = build(store, T0)
    assert {e for e in store.used} == {"kev@2025-03-31", "epss@2025-03-31", "cve5@2025-04-01"}
    # pool eligibility: published strictly before t0, PUBLISHED only
    assert all(datetime.fromisoformat(s.published).date() < T0.date() for s in sig.values())
    kev0 = store.kev(T0).cve_ids
    assert {c for c, s in sig.items() if s.kev} <= kev0
    # EPSS values come from the t0-1 file, not the (shifted) t0-dated file
    epss_prev = store.load_exact("epss@2025-03-31", T0).scores
    for c, s in sig.items():
        if s.epss is not None:
            assert s.epss == epss_prev[c][0]


def test_record_timestamps_after_t0_fail():
    rec = CveRecord("SYN-2024-10001", "PUBLISHED", "2024-01-01T00:00:00Z",
                    "2025-04-02T00:00:00Z", (), None, None, None, None, ())
    with pytest.raises(LeakageError):
        check_record(rec, T0)
    rec_adp = CveRecord("SYN-2024-10001", "PUBLISHED", "2024-01-01T00:00:00Z",
                        "2025-03-01T00:00:00", ("2025-04-01T00:00:01Z",), None, None, None, None,
                        ())
    with pytest.raises(LeakageError):
        check_record(rec_adp, T0)
    ok = CveRecord("SYN-2024-10001", "PUBLISHED", "2024-01-01", "2025-03-31T23:59:59", (),
                   None, None, None, None, ())
    check_record(ok, T0)


def test_build_fails_on_corrupt_t0_snapshot(tmp_path):
    """A t0 archive containing an update stamped after t0 must stop the run."""
    rec = {"cveMetadata": {"cveId": "SYN-2024-10001", "state": "PUBLISHED",
                           "datePublished": "2024-05-01T00:00:00Z",
                           "dateUpdated": (T0 + timedelta(hours=1)).isoformat()},
           "containers": {"cna": {}}}
    archive = tmp_path / "cve.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("cves/2024/10xxx/SYN-2024-10001.json", json.dumps(rec))
    man = yaml.safe_load((FIXTURE / "manifest.yaml").read_text(encoding="utf-8"))
    for s in man["snapshots"]:
        src = FIXTURE / s["path"]
        dst = tmp_path / s["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        if s["id"] == "cve5@2025-04-01":
            dst.write_bytes(archive.read_bytes())
            s["sha256"] = sha256_file(dst)
    (tmp_path / "manifest.yaml").write_text(yaml.safe_dump(man), encoding="utf-8")
    st = SnapshotStore(tmp_path / "manifest.yaml", tmp_path)
    with pytest.raises(LeakageError):
        build(st, T0)


def test_epss_manifest_time_must_match_file(tmp_path):
    man = yaml.safe_load((FIXTURE / "manifest.yaml").read_text(encoding="utf-8"))
    for s in man["snapshots"]:
        if s["id"] == "epss@2025-04-01":
            s["taken_at"] = "2025-03-31T23:00:00Z"  # claims to be earlier than the file says
    (tmp_path / "manifest.yaml").write_text(yaml.safe_dump(man), encoding="utf-8")
    st = SnapshotStore(tmp_path / "manifest.yaml", FIXTURE)
    with pytest.raises(LeakageError):
        st.epss(T0)
