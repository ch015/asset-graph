"""CVSS vector parsing (vector only; scores come from the data, DESIGN.md §11)."""

from __future__ import annotations

_PREFIX = {"CVSS:4.0": "4.0", "CVSS:3.1": "3.1", "CVSS:3.0": "3.0"}


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    """Return (version, metrics). v2 vectors have no prefix and return version "2.0"."""
    parts = vector.strip().split("/")
    if parts and parts[0] in _PREFIX:
        version = _PREFIX[parts[0]]
        parts = parts[1:]
    else:
        version = "2.0"
    metrics: dict[str, str] = {}
    for p in parts:
        if ":" not in p:
            raise ValueError(f"bad CVSS metric {p!r} in {vector!r}")
        k, v = p.split(":", 1)
        metrics[k] = v
    return version, metrics


def normalized_impact_metrics(vector: str) -> dict[str, str]:
    """Map v3/v4 metric names onto one vocabulary: AV, PR, UI, C, I, A.

    v4 uses VC/VI/VA for the vulnerable system; those map to C/I/A.
    """
    version, m = parse_vector(vector)
    if version == "4.0":
        return {
            "AV": m.get("AV", ""),
            "PR": m.get("PR", ""),
            "UI": m.get("UI", ""),
            "C": m.get("VC", ""),
            "I": m.get("VI", ""),
            "A": m.get("VA", ""),
        }
    if version in ("3.1", "3.0"):
        return {k: m.get(k, "") for k in ("AV", "PR", "UI", "C", "I", "A")}
    # v2: AV:N/AC:L/Au:N/C:P/I:P/A:P ; map Au to PR roughly, C/I/A C->H, P->L
    lvl = {"C": "H", "P": "L", "N": "N"}
    return {
        "AV": m.get("AV", ""),
        "PR": "N" if m.get("Au") == "N" else "L",
        "UI": "",
        "C": lvl.get(m.get("C", ""), ""),
        "I": lvl.get(m.get("I", ""), ""),
        "A": lvl.get(m.get("A", ""), ""),
    }
