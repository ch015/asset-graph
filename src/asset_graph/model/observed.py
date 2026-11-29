"""Observed graph Ĝ: what prioritization methods receive (DESIGN.md §6.1)."""

from __future__ import annotations

from dataclasses import dataclass

from asset_graph.model.graph import AttackGraph
from asset_graph.model.vuln import ObservedVuln


@dataclass(frozen=True)
class ObservedGraph:
    """Ĝ plus t0 signals. Contains no p*, no outcome y, no sampling strata.

    In v0.1 the observation transform is the identity (no noise, R̂ = R*);
    noise and rule mismatch arrive in v0.2 (DESIGN.md §15).
    """

    graph: AttackGraph
    vulns: tuple[ObservedVuln, ...]
    internet_facing: frozenset[str]  # workload ids exposed to the internet
