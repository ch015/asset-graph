"""True graph G*: evaluation-only (DESIGN.md §6.1).

`prioritize/` must not import this module (tests/test_information_flow.py).
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from asset_graph.model.graph import AttackGraph


@dataclass(frozen=True)
class TrueGraph:
    graph: AttackGraph
    p: np.ndarray  # per-action success probability p*_e, shape (n_actions,)
    entry_weights: dict[str, float]  # pi_s, sums to 1
    y: dict[str, int]  # outcome y_v per CVE in this environment
    stratum: dict[str, str]  # sampling stratum per CVE (L1, L2, L3:...)
