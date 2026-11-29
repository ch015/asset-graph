from __future__ import annotations

import gzip
from datetime import UTC, date, datetime

import pytest

from asset_graph.ingest.cve5 import iter_records, summarize
from asset_graph.ingest.cvss import normalized_impact_metrics, parse_vector
from asset_graph.ingest.epss import load_epss, model_generation
from asset_graph.ingest.kev import load_kev
from asset_graph.ingest.manifest import ChecksumError, load_manifest, verify
from asset_graph.model.ids import id_sort_key, parse_vuln_id
from conftest import FIXTURE, ROOT


def test_ids_numeric_order():
    assert parse_vuln_id("CVE-2021-44228") == ("CVE", 2021, 44228)
    assert id_sort_key("SYN-2020-9999") < id_sort_key("SYN-2020-10000")  # not string order
    with pytest.raises(ValueError):
        parse_vuln_id("CVE-21-1")


def test_cvss_vectors():
    v, m = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v == "3.1" and m["AV"] == "N"
    n4 = normalized_impact_metrics("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")
    assert n4 == {"AV": "L", "PR": "L", "UI": "N", "C": "H", "I": "H", "A": "N"}
    v2, _ = parse_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P")
    assert v2 == "2.0"


def test_kev_fixture():
    k = load_kev(FIXTURE / "kev" / "kev-2025-03-31.json")
    assert k.catalog_version == "SYN.2025.03.31"
    assert len(k.cve_ids) == 30
    assert all(c.startswith("SYN-") for c in k.cve_ids)


def test_epss_comment_and_generation(tmp_path):
    e = load_epss(FIXTURE / "epss" / "epss_scores-2025-03-31.csv.gz", date(2025, 3, 31))
    assert e.model_version == "v2025.03.14" and e.generation == "v4"
    assert e.score_date == datetime(2025, 3, 31, 12, 55, tzinfo=UTC)
    assert model_generation(date(2021, 5, 1)) == "v1"
    assert model_generation(date(2026, 6, 15)) == "v5"
    # v1 files have no comment: version comes from the date table
    p = tmp_path / "v1.csv.gz"
    p.write_bytes(gzip.compress(b"cve,epss,percentile\nSYN-2020-10001,0.1,0.5\n"))
    e1 = load_epss(p, date(2021, 5, 1))
    assert e1.generation == "v1" and e1.scores["SYN-2020-10001"] == (0.1, 0.5)
    # a comment that contradicts the date is an error
    bad = tmp_path / "bad.csv.gz"
    bad.write_bytes(gzip.compress(
        b"#model_version:v2025.03.14,score_date:2023-05-01T12:00:00Z\ncve,epss,percentile\n"))
    with pytest.raises(ValueError):
        load_epss(bad, date(2023, 5, 1))


def test_cve5_nested_zip_and_best_cvss():
    recs = list(iter_records(FIXTURE / "cve5" / "2025-03-31_all_CVEs_at_midnight.zip.zip"))
    assert len(recs) > 500
    assert all(r.cve_id.startswith("SYN-") for r in recs)
    rec = summarize({
        "cveMetadata": {"cveId": "SYN-2024-10001", "state": "PUBLISHED",
                        "datePublished": "2024-01-01T00:00:00", "dateUpdated": "2024-02-01"},
        "containers": {
            "cna": {"metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}}]},
            "adp": [{"providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": "2024-03-01T00:00:00Z"},
                     "metrics": [{"cvssV4_0": {"vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore": 9.3}}]}],
        },
    })
    # newest version wins even when it comes from an ADP container; the source is recorded
    assert (rec.cvss_version, rec.cvss_score, rec.cvss_source) == ("4.0", 9.3, "CISA-ADP")
    assert rec.adp_dates == ("2024-03-01T00:00:00Z",)


def test_manifest_checksum_mismatch(tmp_path):
    m = load_manifest(FIXTURE / "manifest.yaml")
    entry = m.of_kind("kev")[0]
    (tmp_path / "kev").mkdir()
    (tmp_path / entry.path).write_text("{}", encoding="utf-8")
    with pytest.raises(ChecksumError):
        verify(entry, tmp_path)
    with pytest.raises(FileNotFoundError):
        verify(m.of_kind("epss")[0], tmp_path)


def test_real_manifest_is_well_formed():
    from conftest import ROOT

    m = load_manifest(ROOT / "data" / "manifest.yaml")
    kinds = {s.kind for s in m.snapshots}
    assert kinds == {"kev", "epss", "cve5"}
    for s in m.snapshots:
        assert len(s.sha256) == 64 and s.url.startswith("https://")


def _nested_cve_zip(path, ids):
    import io
    import json
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as inner:
        for cid in ids:  # written in the given order, not name order
            rec = {"cveMetadata": {"cveId": cid, "state": "PUBLISHED"}, "containers": {"cna": {}}}
            inner.writestr(f"cves/{cid[4:8]}/{cid}.json", json.dumps(rec))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as outer:
        # the real release asset deflates cves.zip, so its stream is forward-only
        outer.writestr(zipfile.ZipInfo("cves.zip"), buf.getvalue(), zipfile.ZIP_DEFLATED)


def test_cve5_reads_deflated_inner_zip_forward_only(tmp_path, monkeypatch):
    """Regression: name-order reads rewound the deflated stream once per record."""
    import random
    import zipfile

    from asset_graph.ingest.cve5 import load_records

    ids = [f"SYN-2020-{n:04d}" for n in range(1, 61)] + ["SYN-2020-10000"]
    random.Random(0).shuffle(ids)
    archive = tmp_path / "a.zip.zip"
    _nested_cve_zip(archive, ids)
    backward = []
    orig = zipfile.ZipExtFile.seek

    def seek(self, offset, whence=0):
        if whence == 0 and offset < self.tell():
            backward.append(offset)
        return orig(self, offset, whence)

    monkeypatch.setattr(zipfile.ZipExtFile, "seek", seek)
    recs = load_records(archive)
    # only the central-directory lookups rewind (a constant); name order gave ~1 per record
    assert len(backward) <= 5
    assert [r.cve_id for r in recs] == sorted(ids, key=id_sort_key)


def test_real_manifest_urls_are_pinned():
    """Review m-09: every real snapshot URL names an immutable commit or release tag."""
    import re

    man = load_manifest(ROOT / "data" / "manifest.yaml")
    for s in man.snapshots:
        if "raw.githubusercontent.com" in s.url:
            assert re.search(r"raw\.githubusercontent\.com/[^/]+/[^/]+/[0-9a-f]{40}/", s.url), s.url
            assert s.source.get("commit") and s.source["commit"] in s.url, s.id
        else:
            assert "/releases/download/" in s.url, s.url
