"""Regression tests for the v0.2 implementation review, m-05 and m-07: truth-model noise draws and the T-A logit decomposition.

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import numpy as np
import pytest

from test_graph_methods import sig


def test_m05_tc_with_tau_zero():
    from asset_graph.model.graph import AttackGraph
    from asset_graph.synth.truth import true_probabilities

    g = AttackGraph()
    e = g.fact("entry:x", "entry")
    g.entries["x"] = e
    g.add_action("R1", [e], g.fact("exec_low:h", "exec_low"), "v1")
    s = sig("SYN-2020-0001", 0.1)
    truth = {"model": "T-C", "beta0": -2.0, "beta_type": {}, "beta_y": 2.0, "beta_kev": 2.0,
             "beta_av": 0.5, "tau": 0.0, "tau_c": 2.0, "tau_other": 0.5}
    p = true_probabilities(g, {}, truth, {"SYN-2020-0001": s}, {"SYN-2020-0001": 0},
                           {"v1": "SYN-2020-0001"}, {"SYN-2020-0001": False},
                           np.random.default_rng(0))
    z = np.random.default_rng(0).standard_normal()
    assert p[0] == pytest.approx(1 / (1 + np.exp(-(-2.0 + 2.0 * z))))

def test_m05_ta_noise_draws_are_unchanged():
    """Guards existing behaviour (passes before and after): the rewrite keeps T-A's
    numbers (v0.1/v0.2 hashes), eps = tau * N(0,1), and checks the T-A logit sum (m-07)."""
    from asset_graph.model.graph import AttackGraph
    from asset_graph.synth.truth import true_probabilities

    g = AttackGraph()
    e = g.fact("entry:x", "entry")
    g.entries["x"] = e
    g.add_action("R1", [e], g.fact("exec_low:h", "exec_low"), "v1")
    s = sig("SYN-2020-0001", 0.1)
    truth = {"model": "T-A", "beta0": -2.0, "beta_type": {"remote_code_exec": 1.0},
             "beta_y": 2.0, "beta_kev": 2.0, "beta_av": 0.5, "tau": 1.3, "tau_c": 2.0,
             "tau_other": 0.5}
    p = true_probabilities(g, {}, truth, {"SYN-2020-0001": s}, {"SYN-2020-0001": 1},
                           {"v1": "SYN-2020-0001"}, {"SYN-2020-0001": True},
                           np.random.default_rng(3))
    eps = float(np.random.default_rng(3).normal(0.0, 1.3))
    z = -2.0 + 1.0 + 2.0 * 1 + 2.0 * 1 + 0.5 * 0 + eps  # T-A logit decomposition (m-07)
    assert p[0] == 1.0 / (1.0 + np.exp(-z))
