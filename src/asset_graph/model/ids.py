"""Vulnerability identifiers.

Real records use `CVE-YYYY-NNNN`. Synthetic fixtures use the `SYN-` prefix
so they can never be mistaken for real CVE records.
"""

from __future__ import annotations

import re

_ID = re.compile(r"^(CVE|SYN)-(\d{4})-(\d{4,})$")


def parse_vuln_id(vuln_id: str) -> tuple[str, int, int]:
    """Return (prefix, year, serial). Raises ValueError on malformed IDs."""
    m = _ID.match(vuln_id)
    if not m:
        raise ValueError(f"malformed vulnerability id: {vuln_id!r}")
    return m.group(1), int(m.group(2)), int(m.group(3))


def id_sort_key(vuln_id: str) -> tuple[int, int]:
    """Numeric (year, serial) key; DESIGN.md §9.2 forbids plain string order."""
    _, year, serial = parse_vuln_id(vuln_id)
    return year, serial
