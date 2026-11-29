"""Score baselines, no graph information (DESIGN.md §9.2).

Every method returns a full ranking of instance ids. Shared rules:
- tie-break: (CVE year, CVE serial, component id, workload id) ascending,
  numeric, never CVE-ID string order;
- missing CVSS sorts after every instance with a CVSS score;
- missing EPSS counts as 0.
v0.1 uses the "untuned" defaults: tau_e = EPSS percentile 0.9. Calibration on
seeds 1000-1049 is v0.2.

Sensitivity variants (review M-03, not primary baselines): missing CVSS is
largely the same set as off-path instances, so "missing last" works as a path
filter. `B-cvss-na-random` puts missing-CVSS instances at uniformly random
positions; `B-cvss-na-median` scores them at the environment's median CVSS.
"""

from __future__ import annotations

from collections.abc import Callable

import numpy as np

from asset_graph.model.ids import id_sort_key
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.vuln import ObservedVuln

TAU_E_PERCENTILE = 0.9


def tiebreak(v: ObservedVuln) -> tuple:
    year, serial = id_sort_key(v.cve_id)
    return (year, serial, v.component_id, v.workload_id)


def _cvss_key(v: ObservedVuln) -> tuple:
    s = v.signal.cvss_score
    return (0, -s) if s is not None else (1, 0.0)


def _epss(v: ObservedVuln) -> float:
    return v.signal.epss if v.signal.epss is not None else 0.0


def _above_tau(v: ObservedVuln) -> int:
    pct = v.signal.epss_percentile
    return int(pct is not None and pct >= TAU_E_PERCENTILE)


def b_cvss(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    return [v.instance_id for v in sorted(obs.vulns, key=lambda v: (*_cvss_key(v), tiebreak(v)))]


def b_epss(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    return [v.instance_id for v in sorted(obs.vulns, key=lambda v: (-_epss(v), tiebreak(v)))]


def b_kev_cvss(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    return [
        v.instance_id
        for v in sorted(obs.vulns, key=lambda v: (-int(v.signal.kev), *_cvss_key(v), tiebreak(v)))
    ]


def b_combo(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    """Lexicographic (KEV, 1[EPSS >= tau_e], CVSS, EPSS), all descending."""
    return [
        v.instance_id
        for v in sorted(
            obs.vulns,
            key=lambda v: (-int(v.signal.kev), -_above_tau(v), *_cvss_key(v), -_epss(v),
                           tiebreak(v)),
        )
    ]


def b_cvss_na_median(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    present = [v.signal.cvss_score for v in obs.vulns if v.signal.cvss_score is not None]
    med = float(np.median(present)) if present else 0.0

    def score(v):
        s = v.signal.cvss_score
        return med if s is None else s

    return [v.instance_id for v in sorted(obs.vulns, key=lambda v: (-score(v), tiebreak(v)))]


def b_cvss_na_random(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    if rng is None:
        raise ValueError("B-cvss-na-random needs the baseline_sensitivity stream")
    ranked = b_cvss(obs)
    sev = {v.instance_id: v.signal.cvss_score for v in obs.vulns}
    present = [i for i in ranked if sev[i] is not None]
    missing = [i for i in ranked if sev[i] is None]
    missing = [missing[j] for j in rng.permutation(len(missing))]
    slots = set(rng.choice(len(ranked), size=len(missing), replace=False).tolist())
    it_p, it_m = iter(present), iter(missing)
    return [next(it_m) if k in slots else next(it_p) for k in range(len(ranked))]


def b_random(obs: ObservedGraph, rng: np.random.Generator | None = None) -> list[str]:
    if rng is None:
        raise ValueError("B-random needs the random_baseline stream")
    ids = [v.instance_id for v in sorted(obs.vulns, key=tiebreak)]
    return [ids[i] for i in rng.permutation(len(ids))]


METHODS: dict[str, Callable[..., list[str]]] = {
    "B-random": b_random,
    "B-cvss": b_cvss,
    "B-epss": b_epss,
    "B-kev-cvss": b_kev_cvss,
    "B-combo": b_combo,
    "B-cvss-na-random": b_cvss_na_random,
    "B-cvss-na-median": b_cvss_na_median,
}

# methods that take a random stream, and which one (DESIGN.md §12.2)
NEEDS_RNG: dict[str, str] = {"B-random": "random_baseline",
                             "B-cvss-na-random": "baseline_sensitivity"}
