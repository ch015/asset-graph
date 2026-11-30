"""Regression tests for the v0.2 implementation review, M-01, M-02: factor-design score definitions (DESIGN.md §9.4).

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import pytest

from test_graph_methods import hand_graph, sig


def _obs_with_edgeless_kev():
    """hand_graph plus an instance `vd` (KEV, impact `other`) that has no attack edge."""
    from asset_graph.model.observed import ObservedGraph
    from asset_graph.model.vuln import ObservedVuln

    g, obs = hand_graph()
    vd = ObservedVuln("vd", "SYN-2020-0004", "c4", "h2",
                      sig("SYN-2020-0004", 0.4, True, impact="other"))
    return ObservedGraph(g, (*obs.vulns, vd), obs.internet_facing, obs.entry_weights,
                         obs.rule_p)

def test_m01_factor_000_uses_signals_not_edges():
    """§9.4: p̂_v is the signal-based probability, defined whether or not v has an edge."""
    from asset_graph.prioritize import graph as G

    obs = _obs_with_edgeless_kev()
    sc = G.factor_score(obs, 0, 0, 0)
    assert sc["vd"] == pytest.approx(1.0)  # max(EPSS 0.4, kappa * KEV) = 1
    assert sc["va"] == pytest.approx(0.01) and sc["vc"] == pytest.approx(1.0)
    # the a = 1 cell still zeroes it (off-path), as the design intends
    assert G.factor_score(obs, 1, 0, 0)["vd"] == 0.0
    # the (0,0,0) ranking is the signal score with B-combo tie-break, no graph filter
    rk = G.GRAPH_METHODS["G-factor-000"](obs)
    assert rk.index("vd") < rk.index("va")

def _lateral_graph():
    """Review script gpriv.py: va -> R8 lateral -> vb -> R2 -> role -> R7 -> data. No R4/R5."""
    from asset_graph.model.graph import AttackGraph

    g = AttackGraph()
    e = g.fact("entry:internet", "entry")
    g.entries["internet"] = e
    n1, n2 = g.fact("net:h1", "net"), g.fact("net:h2", "net")
    l1, l2 = g.fact("exec_low:h1", "exec_low"), g.fact("exec_low:h2", "exec_low")
    r = g.fact("priv:r", "priv")
    t = g.fact("data:ds", "data")
    g.targets[t] = 3.0
    g.add_action("EXPOSE", [e], n1)
    g.add_action("R1", [n1], l1, "va")
    g.add_action("R8", [l1], n2)
    g.add_action("R1", [n2], l2, "vb")
    g.add_action("R2", [l2], r)
    g.add_action("R7", [r], t)
    g.add_action("R1", [n1], g.fact("exec_low:h3", "exec_low"), "vc")
    return g

def test_m02_privesc_gain_follows_only_identity_edges():
    from asset_graph.prioritize.graph import privesc_gain

    g = _lateral_graph()
    gp = privesc_gain(g)
    # va gives no identity on its own host; lateral movement (R8) does not count
    assert gp["va"] == 0.0 and gp["vc"] == 0.0
    assert gp["vb"] == 1.0  # its run-as identity reads the target

def test_m02_privesc_gain_counts_r4_r5_reach():
    """Value = identities added through R4/R5 + targets the reached identities read (R7)."""
    from asset_graph.prioritize.graph import privesc_gain

    g = _lateral_graph()
    r = g.fact_index("priv:r")
    r2 = g.fact("priv:r2", "priv")
    adm = g.fact("priv:admin", "priv")
    t2 = g.fact("data:ds2", "data")
    g.targets[t2] = 1.0
    g.add_action("R4", [r], r2)
    g.add_action("R5", [r2], adm)
    g.add_action("R7", [adm], t2)
    # ve: a host whose run-as identity is r2
    n5, l5 = g.fact("net:h5", "net"), g.fact("exec_low:h5", "exec_low")
    g.add_action("EXPOSE", [g.entries["internet"]], n5)
    g.add_action("R1", [n5], l5, "ve")
    g.add_action("R2", [l5], r2)
    gp = privesc_gain(g)
    # vb: {r} + r2, admin (2) + ds 3.0 + ds2 1.0 = 6; ve: {r2} + admin (1) + ds2 1.0 = 2
    assert gp["vb"] == 1.0
    assert gp["ve"] == pytest.approx(2.0 / 6.0)
    assert gp["va"] == 0.0
