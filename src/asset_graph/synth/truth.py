"""Truth model T-A (DESIGN.md §6.4). T-B, T-C and T-A-corr are v0.2/v0.3.

p*_e = sigmoid(b0 + b_type(e) + b_y*y_v + b_kev*kev_v(t0) + b_av*1[AV=N] + eps_e),
eps_e ~ N(0, tau^2) per vulnerability instance. Non-vulnerability edges use
the rule default probability on the logit scale plus N(0, tau_other^2);
structural edges with probability 1.0 stay at 1.0.

The beta values in profiles/*.yaml are provisional v0.1 defaults. They are
fixed by pre-registration in v0.2 (DESIGN.md §2.4) and must not be tuned on
evaluation seeds.
"""

from __future__ import annotations

import numpy as np

from asset_graph.ingest.cvss import normalized_impact_metrics
from asset_graph.model.graph import AttackGraph
from asset_graph.model.vuln import Signal


def _logit(p: float) -> float:
    return float(np.log(p / (1.0 - p)))


def true_probabilities(g: AttackGraph, rules: dict, truth: dict, signals: dict[str, Signal],
                       y: dict[str, int], cve_of_instance: dict[str, str],
                       kev_truth: dict[str, bool], rng: np.random.Generator) -> np.ndarray:
    """kev_truth is KEV(t0) with deletion rule (a) applied (DESIGN.md §6.3)."""
    if truth["model"] != "T-A":
        raise NotImplementedError(f"truth model {truth['model']} is planned for v0.2")
    eps: dict[str, float] = {}
    for inst in sorted(cve_of_instance):
        eps[inst] = float(rng.normal(0.0, truth["tau"]))
    p = np.empty(len(g.actions), dtype=np.float64)
    for ai, a in enumerate(g.actions):
        if a.vuln_instance is not None:
            cve = cve_of_instance[a.vuln_instance]
            s = signals[cve]
            av_n = bool(s.cvss_vector) and normalized_impact_metrics(s.cvss_vector)["AV"] == "N"
            z = (truth["beta0"] + truth["beta_type"].get(s.impact, 0.0)
                 + truth["beta_y"] * y.get(cve, 0) + truth["beta_kev"] * int(kev_truth[cve])
                 + truth["beta_av"] * int(av_n) + eps[a.vuln_instance])
            p[ai] = 1.0 / (1.0 + np.exp(-z))
        else:
            base = float(rules[a.rule]["p"])
            if base >= 1.0:
                p[ai] = 1.0
            else:
                z = _logit(base) + float(rng.normal(0.0, truth["tau_other"]))
                p[ai] = 1.0 / (1.0 + np.exp(-z))
    return p
