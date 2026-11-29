"""Stratified CVE pool (DESIGN.md §6.3, review M-03).

Strata: L1 = in KEV(t0); L2 = y_v = 1; L3 = the rest, split by CVSS
severity x CVE age at t0. Each draw picks L1 with probability `l1_share`,
L2 with `l2_share`, otherwise L3 proportionally to stratum size (equal to a
uniform draw over L3). Per-draw probabilities are recorded as `per_draw_prob`;
they are not inclusion probabilities (see `approx_inclusion`).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from asset_graph.model.ids import id_sort_key
from asset_graph.model.vuln import Signal
from asset_graph.synth.outcome import Outcomes


def severity_bin(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def age_bin(cve_year: int, t0_year: int) -> str:
    age = t0_year - cve_year
    if age <= 1:
        return "0-1y"
    if age <= 5:
        return "2-5y"
    return "6y+"


@dataclass
class Pool:
    strata: dict[str, list[str]]  # stratum -> sorted CVE ids
    stratum_of: dict[str, str]
    l1_share: float
    l2_share: float
    per_draw_prob: dict[str, float] = field(default_factory=dict)  # stratum -> per-CVE, one draw
    impact_of: dict[str, str] = field(default_factory=dict)  # CVE -> impact type
    require_cvss: bool = False  # "CVSS present only" condition (DESIGN.md §6.3)
    uniform: bool = False  # uniform-sampling sensitivity condition (natural base rates, §6.3)

    def sizes(self) -> dict[str, int]:
        return {k: len(v) for k, v in sorted(self.strata.items())}

    def approx_inclusion(self, n_draws: int) -> dict[str, float]:
        """Approximate probability that one CVE of L1/L2/L3 is in an environment.

        1 - (1 - p)^n with p the per-draw probability (review m-07). Draws are
        without replacement and an exhausted group's share is renormalized, so
        this is an approximation; it is not an exact inclusion probability.
        """
        out = {}
        for g in ("L1", "L2", "L3"):
            ks = [k for k in self.strata if k[:2] == g]
            p = self.per_draw_prob[ks[0]] if ks else 0.0
            out[g] = 1.0 - (1.0 - p) ** n_draws
        return out

    def impact_by_stratum(self) -> dict[str, dict[str, int]]:
        """Impact-type counts for L1 (KEV), L2 (later KEV) and L3 (rest), review M-04."""
        out: dict[str, dict[str, int]] = {"L1": {}, "L2": {}, "L3": {}}
        for k, members in self.strata.items():
            d = out[k[:2]]
            for c in members:
                t = self.impact_of[c]
                d[t] = d.get(t, 0) + 1
        return {k: dict(sorted(v.items())) for k, v in out.items()}


def build_pool(signals: dict[str, Signal], out: Outcomes, l1_share: float, l2_share: float,
               t0_year: int, require_cvss: bool = False, uniform: bool = False) -> Pool:
    """With `uniform`, l1_share and l2_share are replaced by the strata's natural shares of
    the pool, so every draw is uniform over the pool (DESIGN.md §6.3 sensitivity)."""
    strata: dict[str, list[str]] = {}
    stratum_of: dict[str, str] = {}
    for cve in sorted(signals, key=id_sort_key):
        s = signals[cve]
        if require_cvss and s.cvss_score is None:
            continue
        if s.kev:
            st = "L1"
        elif cve in out.positives:
            st = "L2"
        else:
            st = f"L3:{severity_bin(s.cvss_score)}:{age_bin(id_sort_key(cve)[0], t0_year)}"
        strata.setdefault(st, []).append(cve)
        stratum_of[cve] = st
    if uniform:
        total = len(stratum_of)
        l1_share = len(strata.get("L1", [])) / total if total else 0.0
        l2_share = len(strata.get("L2", [])) / total if total else 0.0
    pool = Pool(strata, stratum_of, l1_share, l2_share,
                impact_of={c: signals[c].impact for c in stratum_of}, require_cvss=require_cvss,
                uniform=uniform)
    n_l3 = sum(len(v) for k, v in strata.items() if k.startswith("L3"))
    l1 = l1_share if strata.get("L1") else 0.0
    l2 = l2_share if strata.get("L2") else 0.0
    rest = 1.0 - l1 - l2
    for k, v in strata.items():
        if k == "L1":
            pool.per_draw_prob[k] = l1 / len(v)
        elif k == "L2":
            pool.per_draw_prob[k] = l2 / len(v)
        else:
            pool.per_draw_prob[k] = rest / n_l3 if n_l3 else 0.0
    return pool


def sample_cves(pool: Pool, n: int, rng: np.random.Generator) -> list[str]:
    """Draw n distinct CVEs (without replacement inside one environment)."""
    order = sorted(pool.strata)
    l3 = [c for k in order if k.startswith("L3") for c in pool.strata[k]]
    groups = {"L1": list(pool.strata.get("L1", [])), "L2": list(pool.strata.get("L2", [])),
              "L3": l3}
    probs = np.array([
        pool.l1_share if groups["L1"] else 0.0,
        pool.l2_share if groups["L2"] else 0.0,
        0.0,
    ])
    probs[2] = 1.0 - probs.sum()
    taken: set[str] = set()
    out: list[str] = []
    total = sum(len(g) for g in groups.values())
    if n > total:
        raise ValueError(f"pool has {total} CVEs, cannot draw {n}")
    names = ["L1", "L2", "L3"]
    while len(out) < n:
        g = names[int(rng.choice(3, p=probs))]
        cand = groups[g]
        if not cand:
            continue
        c = cand[int(rng.integers(len(cand)))]
        if c in taken:
            # resample; exhausting a small group just shifts draws to the others
            if all(x in taken for x in cand):
                probs[names.index(g)] = 0.0
                if probs.sum() == 0:
                    break
                probs = probs / probs.sum()
            continue
        taken.add(c)
        out.append(c)
    return out
