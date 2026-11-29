"""Graph methods (DESIGN.md §9.3) and oracles on hand-built graphs."""

from itertools import combinations

import numpy as np
import pytest

from asset_graph.model.graph import AttackGraph, reachable_targets
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.truth import TrueGraph
from asset_graph.model.vuln import ObservedVuln, Signal
from asset_graph.oracle.oracles import o_exact, o_greedy
from asset_graph.prioritize import graph as G
from asset_graph.propagate import Propagator, greedy_select, sample_worlds


def sig(cve, epss=0.0, kev=False, cvss=5.0, impact="remote_code_exec"):
    return Signal(cve, "2020-01-01", cvss, "3.1", None, "cna", (), epss, epss, kev, impact)


def hand_graph():
    """internet -> h1 (va, vb parallel) -> role -> data; internet -> h2 (vc) -> dead end."""
    g = AttackGraph()
    e = g.fact("entry:internet", "entry")
    g.entries["internet"] = e
    t = g.fact("data:ds", "data")
    g.targets[t] = 2.0
    n1, n2 = g.fact("net:h1", "net"), g.fact("net:h2", "net")
    l1, l2 = g.fact("exec_low:h1", "exec_low"), g.fact("exec_low:h2", "exec_low")
    r = g.fact("priv:r", "priv")
    g.add_action("EXPOSE", [e], n1)
    g.add_action("EXPOSE", [e], n2)
    g.add_action("R1", [n1], l1, "va")
    g.add_action("R1", [n1], l1, "vb")
    g.add_action("R1", [n2], l2, "vc")
    g.add_action("R2", [l1], r)
    g.add_action("R7", [r], t)
    vulns = (ObservedVuln("va", "SYN-2020-0001", "c1", "h1", sig("SYN-2020-0001", 0.01)),
             ObservedVuln("vb", "SYN-2020-0002", "c2", "h1", sig("SYN-2020-0002", 0.02)),
             ObservedVuln("vc", "SYN-2020-0003", "c3", "h2", sig("SYN-2020-0003", 0.9, True)))
    obs = ObservedGraph(g, vulns, frozenset({"h1", "h2"}), {"internet": 1.0},
                        {"EXPOSE": 1.0, "R2": 0.9, "R7": 0.95})
    return g, obs


def test_reach_mincut_and_filters():
    _, obs = hand_graph()
    combo = G.b_combo(obs)
    assert combo[0] == "vc"  # KEV first in B-combo, although it is off-path
    assert G.g_reach(obs)[:2] == ["vb", "va"] and G.g_reach(obs)[2] == "vc"
    assert set(G.g_mincut(obs)[:2]) == {"va", "vb"}
    assert G.hop_distance(obs.graph) == {"va": 1.0, "vb": 1.0, "vc": 1.0}
    gp = G.privesc_gain(obs.graph)
    assert gp["va"] == gp["vb"] == 1.0 and gp["vc"] == 0.0
    # factor a = 1 zeroes off-path instances
    sc = G.factor_score(obs, 1, 0, 0)
    assert sc["vc"] == 0.0 and sc["vb"] == pytest.approx(0.02)


def test_centrality_splits_parallel_shortest_paths():
    g, obs = hand_graph()
    obs = ObservedGraph(g, tuple(
        ObservedVuln(v.instance_id, v.cve_id, v.component_id, v.workload_id,
                     sig(v.cve_id, 0.5)) for v in obs.vulns), obs.internet_facing,
        obs.entry_weights, obs.rule_p)
    ranking = G.g_centrality(obs)
    assert ranking[-1] == "vc"  # no target behind h2


def brute_min_cut(g, entry, target, insts):
    for k in range(len(insts) + 1):
        for s in combinations(insts, k):
            dis = {ai for ai, a in enumerate(g.actions) if a.vuln_instance in s}
            if target not in reachable_targets(g, entry, dis):
                return k
    return None


@pytest.mark.parametrize("seed", range(10))
def test_min_cut_matches_brute_force(seed):
    rng = np.random.default_rng(seed)
    g = AttackGraph()
    e = g.fact("entry:x", "entry")
    g.entries["x"] = e
    t = g.fact("data:t", "data")
    g.targets[t] = 1.0
    facts = [g.fact(f"f{i}", "net") for i in range(6)]
    nodes = [e, *facts, t]
    insts = []
    for j in range(14):
        u, v = sorted(rng.choice(len(nodes), 2, replace=False))
        inst = f"v{j}" if rng.random() < 0.7 else None
        if inst:
            insts.append(inst)
        g.add_action("R1" if inst else "R8", [nodes[u]], nodes[v], inst)
    big = float(len(g.actions) + 1)
    edges = [(len(g.facts), e, big * 10, -1), (t, len(g.facts) + 1, big * 10, -1)]
    for ai, a in enumerate(g.actions):
        edges.append((a.pre[0], a.post, 1.0 if a.vuln_instance else big, ai))
    value, cut = G._min_cut(len(g.facts) + 2, edges, len(g.facts), len(g.facts) + 1)
    want = brute_min_cut(g, e, t, insts)
    if want is None:
        assert value >= big
    else:
        assert value == want
        dis = {ai for ai in cut}
        assert t not in reachable_targets(g, e, dis)


def test_greedy_select_and_oracles_find_the_obvious_optimum():
    g, obs = hand_graph()
    p = np.array([1.0, 1.0, 0.9, 0.8, 1.0, 1.0, 1.0])
    true = TrueGraph(g, p, {"internet": 1.0}, {}, {})
    tie = ["vc", "vb", "va"]
    prop = Propagator(g, sample_worlds(p, {"internet": 1.0}, 256, np.random.default_rng(0)))
    picks, fill = greedy_select(prop, ["va", "vb"], {"vc": 0, "vb": 1, "va": 2}, 1)
    assert picks == ["va"] and fill == ["vb"]  # va works more often than vb
    rk = o_greedy(true, frozenset({"va", "vb"}), tie, np.random.default_rng(1), 256, 2)
    assert rk[:2] == ["va", "vb"]
    ex = o_exact(true, frozenset({"va", "vb"}), tie, np.random.default_rng(1), 256)
    assert ex["sets"][1] == ["va"] and sorted(ex["sets"][2]) == ["va", "vb"]
    assert "skipped" in o_exact(true, frozenset({"va", "vb"}), tie, np.random.default_rng(1),
                                256, max_candidates=1)


def test_greedy_methods_need_the_select_stream():
    _, obs = hand_graph()
    with pytest.raises(ValueError, match="select"):
        G.g_greedy(obs)
    r1 = G.g_greedy(obs, np.random.default_rng(5), m_sel=128, k_greedy=2)
    r2 = G.g_greedy(obs, np.random.default_rng(5), m_sel=128, k_greedy=2)
    assert r1 == r2 and sorted(r1) == ["va", "vb", "vc"]


def test_every_method_returns_a_permutation_of_the_observed_instances():
    _, obs = hand_graph()
    for name, fn in G.GRAPH_METHODS.items():
        rng = np.random.default_rng(0) if name in G.GRAPH_NEEDS_RNG else None
        assert sorted(fn(obs, rng)) == ["va", "vb", "vc"], name


@pytest.mark.parametrize("seed", range(6))
def test_privesc_gain_fast_path_matches_closure(seed, monkeypatch):
    rng = np.random.default_rng(seed)
    g = AttackGraph()
    g.entries["x"] = g.fact("entry:x", "entry")
    kinds = ["net", "exec_low", "priv", "priv", "data"]
    facts = [g.fact(f"{kinds[i % 5]}:{i}", kinds[i % 5]) for i in range(25)]
    for f in facts:
        if g.facts[f].kind == "data":
            g.targets[f] = float(rng.uniform(1, 3))
    for j in range(60):  # random graph with cycles, one precondition per action
        u, v = rng.choice(len(facts), 2, replace=False)
        g.add_action("R1" if j < 20 else "R4", [facts[u]], facts[v], f"v{j}" if j < 20 else None)
    fast = G.privesc_gain(g)
    monkeypatch.setattr(G, "_closure_values", lambda *_: None)
    slow = G.privesc_gain(g)
    assert fast.keys() == slow.keys()
    assert all(fast[k] == pytest.approx(slow[k]) for k in fast)
