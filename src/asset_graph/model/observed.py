"""Observed graph Ĝ: what prioritization methods receive (DESIGN.md §6.1)."""

from __future__ import annotations

from dataclasses import dataclass, field

from asset_graph.model.graph import AttackGraph
from asset_graph.model.vuln import ObservedVuln


@dataclass(frozen=True)
class ObservedGraph:
    """Ĝ plus t0 signals. Contains no p*, no outcome y, no sampling strata.

    Ĝ = R̂(Ŵ): the defender's rules applied to the noisy inventory Ŵ
    (synth/observe.py). With zero noise and no rule mismatch it has the
    structure of G*.
    """

    graph: AttackGraph
    vulns: tuple[ObservedVuln, ...]
    internet_facing: frozenset[str]  # workload ids the defender sees as internet-facing
    # attacker profile pi (a shared design assumption, DESIGN.md §14) and the defender's
    # fixed per-rule probabilities for non-vulnerability edges (rules/attack-rules-v0.yaml)
    entry_weights: dict[str, float] = field(default_factory=dict)
    rule_p: dict[str, float] = field(default_factory=dict)
