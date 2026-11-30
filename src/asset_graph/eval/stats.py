"""Statistics and decision rules (DESIGN.md §2.1, §2.2, §7.5, §7.7).

All functions are pure; randomness comes from the caller's generator (the
`bootstrap` stream), so results are deterministic.

- Paired comparisons: d_i = metric(A)_i - metric(B)_i over environments.
- H1: one-sided Wilcoxon signed-rank test of d_i - margin > 0, Hodges-Lehmann
  (HL) estimate and its one-sided 95% lower bound (LB) from the Walsh averages.
- Exploratory cells: HL, BCa bootstrap 95% CI, Cliff's delta.
- H3: factor-design main effects and the reach x privesc interaction with
  environment-bootstrap percentile CIs.
- H4: D(rho), the break-even rho* with linear interpolation, and its
  environment-bootstrap CI.
- Holm-Bonferroni over the confirmatory family.
"""

from __future__ import annotations

import warnings
from collections.abc import Sequence

import numpy as np
from scipy import stats as sps


def walsh_averages(d: np.ndarray) -> np.ndarray:
    i, j = np.triu_indices(len(d))
    return np.sort((d[i] + d[j]) / 2.0)


def hodges_lehmann(d: Sequence[float]) -> float:
    return float(np.median(walsh_averages(np.asarray(d, dtype=np.float64))))


def hl_lower_bound(d: Sequence[float], alpha: float = 0.05) -> float:
    """One-sided (1 - alpha) lower confidence bound for the HL location (Walsh averages).

    Uses the normal approximation of the signed-rank statistic for the order
    statistic index C = floor(n(n+1)/4 - z * sqrt(n(n+1)(2n+1)/24)).
    """
    w = walsh_averages(np.asarray(d, dtype=np.float64))
    n = len(d)
    z = sps.norm.ppf(1 - alpha)
    c = int(np.floor(n * (n + 1) / 4 - z * np.sqrt(n * (n + 1) * (2 * n + 1) / 24)))
    c = min(max(c, 0), len(w) - 1)
    return float(w[c])


def wilcoxon_greater(d: Sequence[float], margin: float = 0.0) -> float:
    """One-sided p-value for H0: location of d - margin <= 0."""
    x = np.asarray(d, dtype=np.float64) - margin
    if np.all(x == 0):
        return 1.0
    return float(sps.wilcoxon(x, alternative="greater", zero_method="wilcox").pvalue)


def cliffs_delta(a: Sequence[float], b: Sequence[float]) -> float:
    a = np.asarray(a, dtype=np.float64)
    b = np.asarray(b, dtype=np.float64)
    gt = (a[:, None] > b[None, :]).sum()
    lt = (a[:, None] < b[None, :]).sum()
    return float((gt - lt) / (len(a) * len(b)))


def _hl_vec(s: np.ndarray, axis: int = -1) -> np.ndarray:
    s = np.moveaxis(np.asarray(s, dtype=np.float64), axis, -1)
    i, j = np.triu_indices(s.shape[-1])
    return np.median((s[..., i] + s[..., j]) / 2.0, axis=-1)


def bca_ci(d: Sequence[float], rng: np.random.Generator, n_resamples: int = 10_000
           ) -> tuple[float, float]:
    """BCa bootstrap 95% CI of the HL estimate (resampling environments)."""
    x = np.asarray(d, dtype=np.float64)
    if len(x) < 3 or np.all(x == x[0]):
        v = hodges_lehmann(x) if len(x) else float("nan")
        return v, v
    res = sps.bootstrap((x,), _hl_vec, vectorized=True, n_resamples=n_resamples, batch=100,
                        method="BCa", confidence_level=0.95, rng=rng)
    return float(res.confidence_interval.low), float(res.confidence_interval.high)


def percentile_hl_ci(d: Sequence[float], rng: np.random.Generator, n_resamples: int = 10_000
                     ) -> tuple[float, float]:
    """Percentile bootstrap 95% CI of the HL estimate; used when BCa is undefined."""
    x = np.asarray(d, dtype=np.float64)
    idx = rng.integers(0, len(x), size=(n_resamples, len(x)))
    hl = np.concatenate([_hl_vec(x[idx[i:i + 100]]) for i in range(0, n_resamples, 100)])
    return float(np.quantile(hl, 0.025)), float(np.quantile(hl, 0.975))


def paired_summary(a: Sequence[float], b: Sequence[float], rng: np.random.Generator,
                   n_resamples: int = 10_000) -> dict:
    d = np.asarray(a, dtype=np.float64) - np.asarray(b, dtype=np.float64)
    with np.errstate(invalid="ignore", divide="ignore"), warnings.catch_warnings():
        # the NaN case is handled below; scipy's warning about it is expected
        warnings.simplefilter("ignore", sps.DegenerateDataWarning)
        lo, hi = bca_ci(d, rng, n_resamples)
    out = {"n": len(d), "mean_diff": float(d.mean()), "hl": hodges_lehmann(d),
           "bca95": [lo, hi], "cliffs_delta": cliffs_delta(a, b),
           "wilcoxon_p_greater": wilcoxon_greater(d)}
    if not (np.isfinite(lo) and np.isfinite(hi)):
        # BCa needs a non-degenerate jackknife; with mostly tied differences it is NaN
        out["bca95"] = list(percentile_hl_ci(d, rng, n_resamples))
        out["ci_method"] = "percentile (BCa undefined: near-constant differences)"
    return out


def h1_test(a: Sequence[float], b: Sequence[float], margin: float = 0.10,
            alpha: float = 0.05) -> dict:
    d = np.asarray(a, dtype=np.float64) - np.asarray(b, dtype=np.float64)
    return {"n": len(d), "margin": margin, "hl": hodges_lehmann(d),
            "lb95": hl_lower_bound(d, alpha), "p": wilcoxon_greater(d, margin),
            "sd": float(d.std(ddof=1)) if len(d) > 1 else None,
            "n_required_power80": required_n(d, margin, alpha)}


def required_n(d: Sequence[float], margin: float = 0.10, alpha: float = 0.05,
               power: float = 0.8) -> int | None:
    """Pilot-based N for the H1 test (§7.7): normal approximation of the one-sided test
    of location > margin, with sd and HL from the pilot, divided by the Wilcoxon
    asymptotic relative efficiency 3/pi. None if the pilot HL does not exceed the margin."""
    x = np.asarray(d, dtype=np.float64)
    delta = hodges_lehmann(x) - margin
    sd = float(x.std(ddof=1))
    if delta <= 0 or len(x) < 2:
        return None
    z = sps.norm.ppf(1 - alpha) + sps.norm.ppf(power)
    return int(np.ceil((z * sd / delta) ** 2 / (3 / np.pi)))


def decide_h1(p_holm: float, lb: float, margin: float = 0.10) -> str:
    """§2.2: supported / partial / not supported."""
    if lb <= 0:
        return "not supported"
    if p_holm < 0.05 and lb > margin:
        return "supported"
    return "partial"


def holm(pvalues: dict[str, float]) -> dict[str, float]:
    """Holm-Bonferroni adjusted p-values (monotone)."""
    names = sorted(pvalues, key=lambda k: (pvalues[k], k))
    m = len(names)
    out: dict[str, float] = {}
    running = 0.0
    for i, k in enumerate(names):
        running = max(running, min(1.0, (m - i) * pvalues[k]))
        out[k] = running
    return out


def factor_effects(cells: dict[str, np.ndarray]) -> dict[str, np.ndarray]:
    """Per-environment ME_a, ME_b, ME_c and IE_ab from the 8 cells 'abc' (§9.4)."""
    A = {k: np.asarray(v, dtype=np.float64) for k, v in cells.items()}
    bits = [(a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1)]

    def cell(a, b, c):
        return A[f"{a}{b}{c}"]

    me_a = sum(cell(1, b, c) - cell(0, b, c) for _, b, c in bits if _ == 0) / 4
    me_b = sum(cell(a, 1, c) - cell(a, 0, c) for a, _, c in bits if _ == 0) / 4
    me_c = sum(cell(a, b, 1) - cell(a, b, 0) for a, b, _ in bits if _ == 0) / 4
    ie_ab = sum((cell(1, 1, c) - cell(0, 1, c)) - (cell(1, 0, c) - cell(0, 0, c))
                for c in (0, 1)) / 2
    return {"ME_reach": me_a, "ME_privesc": me_b, "ME_hop": me_c, "IE_reach_privesc": ie_ab}


def percentile_ci(x: np.ndarray, rng: np.random.Generator, n_boot: int = 2000) -> list[float]:
    idx = rng.integers(0, len(x), size=(n_boot, len(x)))
    means = x[idx].mean(axis=1)
    return [float(np.quantile(means, 0.025)), float(np.quantile(means, 0.975))]


def h3_test(cells: dict[str, Sequence[float]], rng: np.random.Generator,
            n_boot: int = 2000) -> dict:
    """§2.1 H3: reach main effect is the largest and IE_ab > 0 (bootstrap CIs)."""
    eff = factor_effects({k: np.asarray(v) for k, v in cells.items()})
    out = {k: {"mean": float(v.mean()), "ci95": percentile_ci(v, rng, n_boot)}
           for k, v in eff.items()}
    for other in ("ME_privesc", "ME_hop"):
        diff = eff["ME_reach"] - eff[other]
        out[f"ME_reach-{other}"] = {"mean": float(diff.mean()),
                                    "ci95": percentile_ci(diff, rng, n_boot)}
    c1 = (out["ME_reach-ME_privesc"]["ci95"][0] > 0 and out["ME_reach-ME_hop"]["ci95"][0] > 0)
    c2 = out["IE_reach_privesc"]["ci95"][0] > 0
    out["conditions"] = {"reach_largest": bool(c1), "interaction_positive": bool(c2)}
    out["decision"] = ("supported" if c1 and c2 else "partial" if c1 or c2
                       else "not supported")
    return out


def rho_star(rhos: Sequence[float], d: Sequence[float]) -> dict:
    """First crossing of D(rho) <= 0 with linear interpolation (§7.5)."""
    rhos = list(rhos)
    d = list(d)
    if d[0] <= 0:
        return {"rho_star": 0.0, "crossings": None, "note": "no advantage at rho = 0"}
    crossings = sum(1 for i in range(1, len(d)) if (d[i - 1] > 0) != (d[i] > 0))
    for i in range(1, len(d)):
        if d[i] <= 0:
            r0, r1, d0, d1 = rhos[i - 1], rhos[i], d[i - 1], d[i]
            return {"rho_star": r0 + (r1 - r0) * d0 / (d0 - d1), "crossings": crossings}
    return {"rho_star": None, "crossings": 0, "note": f"> {rhos[-1]}"}


def h4_test(rhos: Sequence[float], diffs: np.ndarray, rng: np.random.Generator,
            n_boot: int = 2000) -> dict:
    """diffs: (n_env, n_rho) per-environment AURRC(G-greedy) - AURRC(B-combo)."""
    diffs = np.asarray(diffs, dtype=np.float64)
    point = rho_star(rhos, diffs.mean(axis=0))
    boots = []
    for _ in range(n_boot):
        idx = rng.integers(0, diffs.shape[0], size=diffs.shape[0])
        r = rho_star(rhos, diffs[idx].mean(axis=0))["rho_star"]
        boots.append(np.inf if r is None else r)
    # inverted-CDF percentiles: no interpolation, so "no crossing" (inf) stays inf
    lo = float(np.quantile(boots, 0.025, method="inverted_cdf"))
    hi = float(np.quantile(boots, 0.975, method="inverted_cdf"))
    inside = 0 < lo and hi <= rhos[-1]
    pt = point["rho_star"]
    if inside:
        decision = "supported"
    elif pt is not None and 0 < pt <= rhos[-1]:
        decision = "partial"
    else:
        decision = "not supported"
    return {"D": [float(x) for x in diffs.mean(axis=0)], **point, "ci95": [lo, hi],
            "decision": decision}
