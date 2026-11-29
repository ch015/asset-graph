"""v0.1 metrics: RR@k, AURRC_K, k_alpha with censoring, Kaplan-Meier median (DESIGN.md §7.2)."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np

from asset_graph.sim.bitset import Propagator


def rr_curve_detail(prop: Propagator, ranking: Sequence[str], k_max: int,
                    on_path: set[str]) -> dict:
    """RR@k for k = 1..k_max with Monte Carlo standard errors (review m-08).

    Off-path instances (not in V_crit of G*_det) cannot change any world's
    outcome, so they are skipped without re-propagating.

    All k share the eval worlds (CRN). With per-world risks r0_m and rk_m,
    RR@k = mean(r0 - rk) / mean(r0) is a ratio estimator; its delta-method SE is
    sd(d_m - RR@k * r0_m) / (sqrt(M) * mean(r0)) with d_m = r0_m - rk_m. The
    same formula with d_m averaged over k gives the SE of AURRC.
    """
    r0_vec = prop.per_world_risk(prop.facts())
    r0 = float(r0_vec.mean())
    if r0 <= 0:
        raise ValueError("R(G*) must be positive")
    m = len(r0_vec)
    patched: set[str] = set()
    rk_vec = r0_vec
    curve: list[float] = []
    se: list[float] = []
    d_sum = np.zeros(m)

    def _se(d: np.ndarray, ratio: float) -> float:
        return float(np.std(d - ratio * r0_vec, ddof=1) / (np.sqrt(m) * r0)) if m > 1 else 0.0

    k_done = 0
    for inst in ranking[:k_max]:
        patched.add(inst)
        if inst in on_path:
            rk_vec = prop.per_world_risk(prop.facts(patched))
        d = r0_vec - rk_vec
        rr = (r0 - float(rk_vec.mean())) / r0
        curve.append(rr)
        se.append(_se(d, rr))
        d_sum += d
        k_done += 1
    while len(curve) < k_max:  # fewer instances than K: the curve stays flat
        d = r0_vec - rk_vec
        curve.append(curve[-1] if curve else 0.0)
        se.append(se[-1] if se else 0.0)
        d_sum += d
    a = float(sum(curve) / len(curve)) if curve else 0.0
    aurrc_se = _se(d_sum / k_max, a) if k_max else 0.0
    return {"curve": curve, "se": se, "aurrc_se": aurrc_se}


def rr_curve(prop: Propagator, ranking: Sequence[str], k_max: int, r0: float,
             on_path: set[str]) -> list[float]:
    """RR@k for k = 1..k_max on the eval worlds (see rr_curve_detail)."""
    if r0 <= 0:
        raise ValueError("R(G*) must be positive")
    return rr_curve_detail(prop, ranking, k_max, on_path)["curve"]


def aurrc(curve: Sequence[float]) -> float:
    return float(sum(curve) / len(curve))


def k_alpha(curve: Sequence[float], alpha: float) -> int | None:
    """Smallest k with RR@k >= alpha; None means right-censored at K."""
    for k, rr in enumerate(curve, start=1):
        if rr >= alpha - 1e-12:
            return k
    return None


def km_median(values: Sequence[int | None], k_max: int) -> float | None:
    """Kaplan-Meier median of k_alpha with right censoring at k_max.

    Returns None when the survival curve never drops to 0.5 (median > K).
    """
    times = sorted(v for v in values if v is not None)
    n_at_risk = len(values)
    surv = 1.0
    i = 0
    while i < len(times):
        t = times[i]
        d = 0
        while i < len(times) and times[i] == t:
            d += 1
            i += 1
        surv *= 1.0 - d / n_at_risk
        n_at_risk -= d
        if surv <= 0.5 + 1e-12:
            return float(t)
    return None


# ---------------------------------------------------------------- v0.2 metrics (§7.2-§7.4)

def pcr_at_k(g, ranking: Sequence[str], ks: Sequence[int]) -> dict[int, float | None]:
    """PCR@k on G*_det: share of initially connected (entry, target) pairs cut by S_k."""
    from asset_graph.model.graph import reachable_targets

    of_inst = g.actions_of_instance()
    entries = sorted(g.entries.values())
    base = {e: reachable_targets(g, e) for e in entries}
    n0 = sum(len(v) for v in base.values())
    out: dict[int, float | None] = {}
    for k in ks:
        if n0 == 0:
            out[k] = None
            continue
        disabled = {ai for i in ranking[:k] for ai in of_inst.get(i, ())}
        after = sum(len(reachable_targets(g, e, disabled) & base[e]) for e in entries)
        out[k] = (n0 - after) / n0
    return out


def wpr_at_k(curve: Sequence[float], r0: float, eps_mc: float, ks: Sequence[int]) -> dict:
    """WPR@k: share of the first k picks whose marginal true risk reduction <= eps_MC."""
    marg = [r0 * (curve[0] if i == 0 else curve[i] - curve[i - 1]) for i in range(len(curve))]
    return {k: sum(m <= eps_mc for m in marg[:k]) / k for k in ks if k <= len(curve)}


def ng_at_k(method: Sequence[float], random: Sequence[float], oracle: Sequence[float],
            eps: float = 0.01) -> dict:
    """NG@k as a ratio of sums over I_k = {i : oracle_i - random_i > eps} (§7.2)."""
    num = den = 0.0
    used = 0
    for m, r, o in zip(method, random, oracle, strict=True):
        if o - r > eps:
            num += m - r
            den += o - r
            used += 1
    return {"ng": num / den if den > 0 else None, "n_used": used,
            "n_excluded": len(method) - used}
