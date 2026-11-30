"""Truth models T-A, T-B, T-C (DESIGN.md §6.4). T-A-corr is v0.3.

T-A: p*_e = sigmoid(b0 + b_type(e) + b_y*y_v + b_kev*kev_v(t0) + b_av*1[AV=N] + eps_e)
T-B: p*_e = sigmoid(b0 + b_type(e) + eps_e)            (scores unrelated to the truth)
T-C: p*_e = sigmoid(b0 + b_y*y_v + eps_e), eps_e with tau_c   (only the future outcome)

eps_e ~ N(0, tau^2) per vulnerability instance (T-C uses tau_c). The same
standard-normal draws are used by every model, scaled by its tau, so the
models differ only in their formula. Non-vulnerability edges use the rule
default probability on the logit scale plus N(0, tau_other^2); structural
edges with probability 1.0 stay at 1.0. Hidden-rule edges (rules/variants/)
are non-vulnerability edges with their variant probability.

The beta values in profiles/*.yaml are fixed by the pre-registration draft
(docs/prereg/) and must not be tuned on evaluation seeds.
"""

from __future__ import annotations

import numpy as np

from asset_graph.ingest.cvss import normalized_impact_metrics
from asset_graph.model.graph import AttackGraph
from asset_graph.model.vuln import Signal

TRUTH_MODELS = ("T-A", "T-B", "T-C")


def _logit(p: float) -> float:
    return float(np.log(p / (1.0 - p)))


def true_probabilities(g: AttackGraph, rules: dict, truth: dict, signals: dict[str, Signal],
                       y: dict[str, int], cve_of_instance: dict[str, str],
                       kev_truth: dict[str, bool], rng: np.random.Generator) -> np.ndarray:
    """kev_truth is KEV(t0) with deletion rule (a) applied (DESIGN.md §6.3)."""
    model = truth["model"]
    if model not in TRUTH_MODELS:
        raise NotImplementedError(f"truth model {model} is not implemented (T-A-corr is v0.3)")
    eps: dict[str, float] = {}
    for inst in sorted(cve_of_instance):
        # one standard-normal draw per instance, scaled by the model's tau (review m-05:
        # rescaling a N(0, tau) draw divided by tau, which fails at tau = 0).
        # numpy's normal(0, tau) is 0 + tau * standard_normal, so T-A/T-B numbers are unchanged.
        z = float(rng.standard_normal())
        scale = float(truth["tau_c"]) if model == "T-C" else float(truth["tau"])
        eps[inst] = 0.0 + scale * z
    p = np.empty(len(g.actions), dtype=np.float64)
    for ai, a in enumerate(g.actions):
        if a.vuln_instance is not None:
            cve = cve_of_instance[a.vuln_instance]
            s = signals[cve]
            av_n = bool(s.cvss_vector) and normalized_impact_metrics(s.cvss_vector)["AV"] == "N"
            if model == "T-A":
                z = (truth["beta0"] + truth["beta_type"].get(s.impact, 0.0)
                     + truth["beta_y"] * y.get(cve, 0) + truth["beta_kev"] * int(kev_truth[cve])
                     + truth["beta_av"] * int(av_n))
            elif model == "T-B":
                z = truth["beta0"] + truth["beta_type"].get(s.impact, 0.0)
            else:  # T-C
                z = truth["beta0"] + truth["beta_y"] * y.get(cve, 0)
            z += eps[a.vuln_instance]
            p[ai] = 1.0 / (1.0 + np.exp(-z))
        else:
            base = float(rules[a.rule]["p"])
            if base >= 1.0:
                p[ai] = 1.0
            else:
                z = _logit(base) + float(rng.normal(0.0, truth["tau_other"]))
                p[ai] = 1.0 / (1.0 + np.exp(-z))
    return p
