"""Generate the synthetic data fixture in examples/fixture/ (deterministic).

Everything here is invented. IDs use the `SYN-` prefix so no record can be
mistaken for a real CVE, KEV entry or EPSS score. The files mimic the real
formats (KEV JSON, EPSS CSV with comment line, cvelistV5 nested zip of CVE
JSON 5 records) so the same readers run on fixtures and on real snapshots.

usage: python scripts/make_fixture.py [OUT_DIR]   (default examples/fixture)
tests/test_fixture.py regenerates it and compares sha256 with the manifest.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sys
import zipfile
from datetime import date, timedelta
from pathlib import Path

import numpy as np

SEED = 20250401
N_RECORDS = 600
T0 = date(2025, 4, 1)
ZIP_TIME = (1980, 1, 1, 0, 0, 0)

VECTORS = {  # (vector, base score)
    "rce": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    "rce4": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    "auth": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", 8.2),
    "lpe": ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    "cred": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    "dos": ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    "xss": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    "low": ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
}
CWES = {"rce": "CWE-78", "rce4": "CWE-502", "auth": "CWE-287", "lpe": "CWE-269",
        "cred": "CWE-522", "dos": "CWE-400", "xss": "CWE-79", "low": "CWE-20"}


def _ts(d: date, hour: int = 10) -> str:
    return f"{d.isoformat()}T{hour:02d}:00:00.000Z"


def make_records(rng: np.random.Generator) -> list[dict]:
    recs = []
    kinds = list(VECTORS)
    for n in range(N_RECORDS):
        year = int(rng.integers(2016, 2026))
        cve = f"SYN-{year}-{10000 + n:05d}"
        if n >= N_RECORDS - 40:  # published after t0: must stay out of the pool
            pub = T0 + timedelta(days=int(rng.integers(1, 150)))
            year = pub.year
            cve = f"SYN-{year}-{10000 + n:05d}"
        else:
            start = date(year, 1, 1)
            end = min(date(year, 12, 31), T0 - timedelta(days=2))
            pub = start + timedelta(days=int(rng.integers(0, max(1, (end - start).days))))
        state = "REJECTED" if n % 61 == 7 else "PUBLISHED"
        cna: dict = {"providerMetadata": {"orgId": "00000000-0000-0000-0000-000000000000",
                                          "shortName": "synthetic-cna"}}
        u = rng.random()
        kind = kinds[int(rng.integers(len(kinds)))]
        vec, score = VECTORS[kind]
        if u < 0.36:  # ~36% have CVSS in the CNA container (real t0 pool: 35.6%)
            key = {"4.0": "cvssV4_0", "3.1": "cvssV3_1", "3.0": "cvssV3_0"}[vec[5:8]]
            cna["metrics"] = [{key: {"version": vec[5:8], "vectorString": vec,
                                     "baseScore": score}}]
        if rng.random() < 0.8:
            cna["problemTypes"] = [{"descriptions": [{"type": "CWE", "lang": "en",
                                                      "cweId": CWES[kind],
                                                      "description": CWES[kind]}]}]
        updated = pub + timedelta(days=int(rng.integers(0, 30)))
        if pub < T0 and updated >= T0:
            updated = T0 - timedelta(days=1)
        containers: dict = {"cna": cna}
        if rng.random() < 0.2 and pub < T0:
            adp_date = min(updated, T0 - timedelta(days=1))
            adp = {"providerMetadata": {"orgId": "00000000-0000-0000-0000-000000000001",
                                        "shortName": "synthetic-adp",
                                        "dateUpdated": _ts(adp_date, 12)}}
            if "metrics" not in cna:
                adp["metrics"] = [{"cvssV3_1": {"version": "3.1", "vectorString": vec,
                                                "baseScore": score}}]
            containers["adp"] = [adp]
        recs.append({
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": cve, "state": state, "assignerShortName": "synthetic-cna",
                            "datePublished": _ts(pub), "dateUpdated": _ts(updated, 11)},
            "containers": containers,
        })
    return recs


def _zip_bytes(members: list[tuple[str, bytes]], compress: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.compress_type = compress
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()


def cve_archive(recs: list[dict], cutoff: date) -> bytes:
    members = []
    for r in recs:
        if r["cveMetadata"]["datePublished"][:10] >= cutoff.isoformat():
            continue
        cve = r["cveMetadata"]["cveId"]
        year = cve.split("-")[1]
        serial = int(cve.split("-")[2])
        name = f"cves/{year}/{serial // 1000}xxx/{cve}.json"
        members.append((name, (json.dumps(r, indent=2, sort_keys=True) + "\n").encode()))
    members.sort()
    inner = _zip_bytes(members, zipfile.ZIP_DEFLATED)
    return _zip_bytes([("cves.zip", inner)], zipfile.ZIP_STORED)  # nested like cvelistV5


def kev_json(ids: list[str], version: str, released: str, added: dict[str, str]) -> bytes:
    vulns = [{
        "cveID": c, "vendorProject": "Synthetic", "product": "Synthetic",
        "vulnerabilityName": "Synthetic fixture entry", "dateAdded": added[c],
        "shortDescription": "Synthetic record for tests.", "requiredAction": "n/a",
        "dueDate": added[c], "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": [],
    } for c in sorted(ids)]
    doc = {"title": "Synthetic KEV fixture (not CISA data)", "catalogVersion": version,
           "dateReleased": released, "count": len(vulns), "vulnerabilities": vulns}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def epss_csv(scores: dict[str, tuple[float, float]], score_date: str) -> bytes:
    lines = [f"#model_version:v2025.03.14,score_date:{score_date}", "cve,epss,percentile"]
    for c in sorted(scores):
        e, p = scores[c]
        lines.append(f"{c},{e:.5f},{p:.5f}")
    raw = ("\n".join(lines) + "\n").encode()
    return gzip.compress(raw, mtime=0)


def main(out: Path) -> dict[str, str]:
    rng = np.random.default_rng(SEED)
    recs = make_records(rng)
    pre = [r["cveMetadata"]["cveId"] for r in recs
           if r["cveMetadata"]["state"] == "PUBLISHED" and r["cveMetadata"]["datePublished"][:10]
           < T0.isoformat()]
    post = [r["cveMetadata"]["cveId"] for r in recs
            if r["cveMetadata"]["datePublished"][:10] >= T0.isoformat()]
    order = rng.permutation(len(pre))
    kev0 = [pre[i] for i in order[:30]]
    new_pre = [pre[i] for i in order[30:45]]  # observable at t0, added later: y = 1
    new_mid = [pre[i] for i in order[45:48]]  # added between the two snapshots (also y = 1)
    new_post = list(post[:5])  # published after t0, added later: not in the pool
    deleted = kev0[0]  # in KEV(t0), removed before t0 + delta: deletion rule (a)
    added = {c: "2024-06-01" for c in kev0}
    added.update({c: "2025-05-20" for c in new_mid})
    added.update({c: "2025-07-15" for c in new_pre + new_post})
    files: dict[str, bytes] = {
        "kev/kev-2025-03-31.json": kev_json(kev0, "SYN.2025.03.31", "2025-03-31T18:00:00.000Z",
                                            added),
        "kev/kev-2025-06-01.json": kev_json(kev0 + new_mid, "SYN.2025.06.01",
                                            "2025-06-01T17:00:00.000Z", added),
        "kev/kev-2025-09-25.json": kev_json(
            [c for c in kev0 if c != deleted] + new_mid + new_pre + new_post, "SYN.2025.09.25",
            "2025-09-25T16:00:00.000Z", added),
    }
    kev_set = set(kev0)
    raw_scores = {}
    for c in pre:
        base = rng.beta(0.6, 12.0)
        if c in kev_set:
            base = 0.3 + 0.7 * rng.random()
        elif c in new_pre:
            base = 0.05 + 0.5 * rng.random()
        raw_scores[c] = float(base)
    ranked = sorted(raw_scores, key=lambda c: (raw_scores[c], c))
    scores = {c: (raw_scores[c], (i + 1) / len(ranked)) for i, c in enumerate(ranked)}
    files["epss/epss_scores-2025-03-31.csv.gz"] = epss_csv(scores, "2025-03-31T12:55:00Z")
    # The t0-dated file is produced after t0 00:00Z and must never be used at t0.
    shifted = {c: (min(1.0, e * 1.5), p) for c, (e, p) in scores.items()}
    files["epss/epss_scores-2025-04-01.csv.gz"] = epss_csv(shifted, "2025-04-01T12:55:00Z")
    files["cve5/2025-03-31_all_CVEs_at_midnight.zip.zip"] = cve_archive(recs, T0)
    files["cve5/2025-09-27_all_CVEs_at_midnight.zip.zip"] = cve_archive(recs, date(2025, 9, 28))

    out.mkdir(parents=True, exist_ok=True)
    sums = {}
    for rel, data in files.items():
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        sums[rel] = hashlib.sha256(data).hexdigest()
    entries = [
        ("kev@2025-03-31", "kev", "2025-03-31T18:00:00Z", "kev/kev-2025-03-31.json", None),
        ("kev@2025-06-01", "kev", "2025-06-01T17:00:00Z", "kev/kev-2025-06-01.json", None),
        ("kev@2025-09-25", "kev", "2025-09-25T16:00:00Z", "kev/kev-2025-09-25.json", None),
        ("epss@2025-03-31", "epss", "2025-03-31T12:55:00Z", "epss/epss_scores-2025-03-31.csv.gz",
         "2025-03-31"),
        ("epss@2025-04-01", "epss", "2025-04-01T12:55:00Z", "epss/epss_scores-2025-04-01.csv.gz",
         "2025-04-01"),
        ("cve5@2025-04-01", "cve5", "2025-04-01T00:00:00Z",
         "cve5/2025-03-31_all_CVEs_at_midnight.zip.zip", None),
        ("cve5@2025-09-28", "cve5", "2025-09-28T00:00:00Z",
         "cve5/2025-09-27_all_CVEs_at_midnight.zip.zip", None),
    ]
    lines = [
        "# Synthetic fixture manifest, generated by scripts/make_fixture.py. Do not edit.",
        "# All records are invented (SYN- IDs); no third-party data is included.",
        "schema: 1",
        "snapshots:",
    ]
    for sid, kind, taken, rel, fd in entries:
        lines += [f"  - id: {sid}", f"    kind: {kind}", f'    taken_at: "{taken}"',
                  f"    path: {rel}", f"    sha256: {sums[rel]}"]
        if fd:
            lines.append(f"    file_date: {fd}")
        lines.append("    source: {synthetic: true}")
    (out / "manifest.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sums


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("examples/fixture")
    for rel, s in main(target).items():
        print(f"{s}  {rel}")
