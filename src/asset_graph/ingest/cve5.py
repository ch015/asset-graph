"""CVE JSON 5.x reader for cvelistV5 daily snapshot archives.

The release asset `YYYY-MM-DD_all_CVEs_at_midnight.zip.zip` is a zip that
contains a single `cves.zip`, which holds one JSON file per record
(DESIGN.md §4.1). A flat zip of JSON files is also accepted (fixtures).
"""

from __future__ import annotations

import gzip
import json
import zipfile
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

from asset_graph.model.ids import id_sort_key, parse_vuln_id

_VERSION_KEYS = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}
_VERSION_RANK = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    state: str
    date_published: str | None  # ISO timestamp as in the record
    date_updated: str | None
    adp_dates: tuple[str, ...]  # providerMetadata.dateUpdated of each ADP container
    cvss_version: str | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_source: str | None
    cwes: tuple[str, ...]


def _metrics_of(container: dict, source: str) -> Iterator[tuple[str, float, str, str]]:
    for m in container.get("metrics", []) or []:
        for key, ver in _VERSION_KEYS.items():
            body = m.get(key)
            if body and "baseScore" in body and "vectorString" in body:
                yield ver, float(body["baseScore"]), str(body["vectorString"]), source


def summarize(record: dict) -> CveRecord:
    meta = record.get("cveMetadata", {})
    cve_id = meta["cveId"]
    parse_vuln_id(cve_id)
    containers = record.get("containers", {})
    cna = containers.get("cna", {}) or {}
    adps = containers.get("adp", []) or []
    candidates = list(_metrics_of(cna, "cna"))
    adp_dates = []
    for adp in adps:
        pm = adp.get("providerMetadata", {}) or {}
        if pm.get("dateUpdated"):
            adp_dates.append(pm["dateUpdated"])
        candidates.extend(_metrics_of(adp, pm.get("shortName", "adp")))
    best = None
    if candidates:
        # newest CVSS version wins; at equal version the CNA wins, then ADP order
        best = max(
            enumerate(candidates),
            key=lambda t: (_VERSION_RANK[t[1][0]], t[1][3] == "cna", -t[0]),
        )[1]
    cwes: set[str] = set()
    for c in [cna, *adps]:
        for pt in c.get("problemTypes", []) or []:
            for d in pt.get("descriptions", []) or []:
                if d.get("cweId"):
                    cwes.add(d["cweId"])
    return CveRecord(
        cve_id=cve_id,
        state=meta.get("state", ""),
        date_published=meta.get("datePublished"),
        date_updated=meta.get("dateUpdated"),
        adp_dates=tuple(sorted(adp_dates)),
        cvss_version=best[0] if best else None,
        cvss_score=best[1] if best else None,
        cvss_vector=best[2] if best else None,
        cvss_source=best[3] if best else None,
        cwes=tuple(sorted(cwes)),
    )


def _iter_json_members(zf: zipfile.ZipFile) -> Iterator[bytes]:
    # Physical (header offset) order, not name order. The inner cves.zip of the
    # real archive is deflate-compressed, so the outer member stream can only be
    # read forward; a backward seek restarts decompression from the beginning.
    # Name order caused one rewind per record (O(n^2), hours for ~288k records).
    for info in sorted(zf.infolist(), key=lambda i: i.header_offset):
        name = info.filename.rsplit("/", 1)[-1]
        if name.endswith(".json") and (name.startswith("CVE-") or name.startswith("SYN-")):
            yield zf.read(info)


def iter_records(archive: Path) -> Iterator[CveRecord]:
    """Yield records in archive order. Use load_records for a sorted list."""
    with zipfile.ZipFile(archive) as outer:
        names = outer.namelist()
        if "cves.zip" in names:
            # read the (possibly deflated) inner zip as one forward stream
            with outer.open("cves.zip") as fh, zipfile.ZipFile(fh) as inner:
                for raw in _iter_json_members(inner):
                    yield summarize(json.loads(raw))
        else:
            for raw in _iter_json_members(outer):
                yield summarize(json.loads(raw))


def load_records(archive: Path, cache_dir: Path | None = None, sha256: str = "") -> list[CveRecord]:
    """Read all records; optionally cache the compact summary next to the data."""
    cache = None
    if cache_dir is not None and sha256:
        cache = Path(cache_dir) / f"cve5-summary-{sha256[:16]}.jsonl.gz"
        if cache.exists():
            out = []
            with gzip.open(cache, "rt", encoding="utf-8") as fh:
                for line in fh:
                    d = json.loads(line)
                    d["adp_dates"] = tuple(d["adp_dates"])
                    d["cwes"] = tuple(d["cwes"])
                    out.append(CveRecord(**d))
            return out
    out = sorted(iter_records(archive), key=lambda r: id_sort_key(r.cve_id))
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            for r in out:
                fh.write(json.dumps(asdict(r), sort_keys=True) + "\n")
        tmp.replace(cache)
    return out
