"""CISA KEV catalog snapshot reader (one git-commit version of the JSON file)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class KevSnapshot:
    catalog_version: str
    date_released: str
    cve_ids: frozenset[str]


def load_kev(path: Path) -> KevSnapshot:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    ids = frozenset(v["cveID"] for v in data["vulnerabilities"])
    if len(ids) != len(data["vulnerabilities"]):
        raise ValueError(f"{path}: duplicate cveID entries")
    return KevSnapshot(
        catalog_version=str(data.get("catalogVersion", "")),
        date_released=str(data.get("dateReleased", "")),
        cve_ids=ids,
    )
