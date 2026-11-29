"""Observed vulnerability signals (what a defender can see at t0)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Signal:
    """Per-CVE observed signals read from t0 snapshots only (DESIGN.md §6.3)."""

    cve_id: str
    published: str  # ISO date from the t0 CVE snapshot
    cvss_score: float | None
    cvss_version: str | None  # "4.0", "3.1", "3.0", "2.0" or None
    cvss_vector: str | None
    cvss_source: str | None  # "cna" or ADP short name
    cwes: tuple[str, ...]
    epss: float | None
    epss_percentile: float | None
    kev: bool
    impact: str  # DESIGN.md §6.3 impact type


@dataclass(frozen=True)
class ObservedVuln:
    """A VulnInstance as the defender sees it: CVE x Component x Workload + signals."""

    instance_id: str
    cve_id: str
    component_id: str
    workload_id: str
    signal: Signal
