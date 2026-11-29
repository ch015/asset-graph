from __future__ import annotations

import numpy as np

from asset_graph.eval.metrics import aurrc, k_alpha, km_median, rr_curve
from asset_graph.model.graph import AttackGraph, on_path_instances
from asset_graph.sim.bitset import Propagator, sample_worlds


def _parallel_graph():
    """internet -> net:h; two parallel vulns v1, v2 give exec; exec -> data (target).

    An off-path vuln v3 gives exec on a host that leads nowhere.
    """
    g = AttackGraph()
    e = g.fact("entry:internet", "entry")
    g.entries["internet"] = e
    net = g.fact("net:h", "net")
    ex = g.fact("exec_low:h", "exec_low")
    dead = g.fact("exec_low:x", "exec_low")
    data = g.fact("data:d", "data")
    g.targets[data] = 2.0
    g.add_action("EXPOSE", [e], net)
    g.add_action("R1", [net], ex, "v1")
    g.add_action("R1", [net], ex, "v2")
    g.add_action("R1", [net], dead, "v3")
    g.add_action("R7", [ex], data)
    return g


def test_deterministic_risk_and_non_submodularity():
    g = _parallel_graph()
    p = np.ones(len(g.actions))
    w = sample_worlds(p, {"internet": 1.0}, 130, np.random.default_rng(0))
    prop = Propagator(g, w)
    assert prop.risk()[0] == 2.0
    # either parallel patch alone has no effect; both together remove all risk
    assert prop.risk({"v1"})[0] == 2.0
    assert prop.risk({"v2"})[0] == 2.0
    assert prop.risk({"v1", "v2"})[0] == 0.0
    assert prop.risk({"v3"})[0] == 2.0
    assert on_path_instances(g) == {"v1", "v2"}


def test_probabilistic_risk_matches_expectation():
    g = _parallel_graph()
    p = np.array([1.0, 0.5, 0.5, 0.5, 1.0])
    w = sample_worlds(p, {"internet": 1.0}, 20000, np.random.default_rng(1))
    prop = Propagator(g, w)
    r, se = prop.risk()
    assert abs(r - 2.0 * 0.75) < 4 * se  # P(v1 or v2 works) = 0.75
    r1, _ = prop.risk({"v1"})
    assert abs(r1 - 1.0) < 0.05


def test_rr_curve_and_summaries():
    g = _parallel_graph()
    prop = Propagator(g, sample_worlds(np.ones(5), {"internet": 1.0}, 64,
                                       np.random.default_rng(0)))
    r0 = prop.risk()[0]
    curve = rr_curve(prop, ["v3", "v1", "v2"], 5, r0, on_path_instances(g))
    assert curve == [0.0, 0.0, 1.0, 1.0, 1.0]  # padded flat after the last instance
    assert aurrc(curve) == 0.6
    assert k_alpha(curve, 0.5) == 3
    assert k_alpha([0.1, 0.2], 0.5) is None
    # KM median: events at 2, 4; two censored; n = 4 -> S(2)=0.75, S(4)=0.5
    assert km_median([2, 4, None, None], 50) == 4.0
    assert km_median([None, None, 3], 50) is None
