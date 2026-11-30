"""Regression tests for the v0.2 implementation review, m-07: stronger assertions for centrality values and the sweep D(rho).

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import numpy as np
import pytest

from test_graph_methods import hand_graph, sig


def test_m07_centrality_values_on_a_hand_graph():
    """Two equal parallel edges share the entry->target credit; the dead end gets none."""
    from asset_graph.model.observed import ObservedGraph
    from asset_graph.model.vuln import ObservedVuln
    from asset_graph.prioritize import graph as G

    g, obs = hand_graph()
    obs = ObservedGraph(g, tuple(
        ObservedVuln(v.instance_id, v.cve_id, v.component_id, v.workload_id,
                     sig(v.cve_id, 0.5)) for v in obs.vulns), obs.internet_facing,
        obs.entry_weights, obs.rule_p)
    sc = G.centrality_scores(obs)
    assert sc["va"] == pytest.approx(1.0) and sc["vb"] == pytest.approx(1.0)  # 2.0 / 2
    assert sc["vc"] == 0.0

def test_m07_sweep_difference_is_greedy_minus_combo(tmp_path):
    """Guards existing behaviour (passes before and after): D(rho) is the mean paired
    difference, and G-greedy really differs from B-combo."""
    import json

    from asset_graph.eval.runner import sweep
    from test_sweep import _exp

    res = json.loads((sweep(_exp(tmp_path), tmp_path / "s", log=lambda *_: None)
                      / "sweep.json").read_text())
    for j, v in enumerate(res["values"]):
        rows = [x for x in res["aurrc"][str(v)] if x is not None]
        d = float(np.mean([a - b for a, b in rows]))
        assert res["h4"]["D"][j] == pytest.approx(d, abs=1e-9)
        assert any(a != b for a, b in rows)  # G-greedy really differs from B-combo
