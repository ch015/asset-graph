"""v0.1 metrics: RR@k, AURRC_K, k_alpha with censoring, Kaplan-Meier median (DESIGN.md §7.2)."""

from __future__ import annotations

from collections.abc import Sequence

from asset_graph.sim.bitset import Propagator


def rr_curve(prop: Propagator, ranking: Sequence[str], k_max: int, r0: float,
             on_path: set[str]) -> list[float]:
    """RR@k for k = 1..k_max on the eval worlds.

    Off-path instances (not in V_crit of G*_det) cannot change any world's
    outcome, so they are skipped without re-propagating.
    """
    if r0 <= 0:
        raise ValueError("R(G*) must be positive")
    patched: set[str] = set()
    out: list[float] = []
    rk = r0
    for inst in ranking[:k_max]:
        patched.add(inst)
        if inst in on_path:
            rk, _ = prop.risk(patched)
        out.append((r0 - rk) / r0)
    while len(out) < k_max:  # fewer instances than K: the curve stays flat
        out.append(out[-1] if out else 0.0)
    return out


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
