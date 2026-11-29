"""Statistics and decision rules (DESIGN.md §2.1, §2.2, §7.2-§7.5)."""

import numpy as np
import pytest
from scipy import stats as sps

from asset_graph.eval import stats as st
from asset_graph.eval.metrics import ng_at_k, pcr_at_k, wpr_at_k
from asset_graph.model.graph import AttackGraph


def test_hodges_lehmann_and_lower_bound():
    d = [1.0, 2.0, 3.0]
    # Walsh averages: 1, 1.5, 2, 2, 2.5, 3 -> median 2
    assert st.hodges_lehmann(d) == 2.0
    rng = np.random.default_rng(0)
    cover = 0
    for _ in range(300):  # one-sided 95% LB should cover the true location ~95% of the time
        x = rng.normal(0.3, 1.0, 60)
        cover += st.hl_lower_bound(x) <= 0.3
    assert 0.91 <= cover / 300 <= 0.99


def test_wilcoxon_matches_scipy_with_margin():
    x = np.random.default_rng(1).normal(0.2, 0.1, 40)
    want = sps.wilcoxon(x - 0.1, alternative="greater").pvalue
    assert st.wilcoxon_greater(x, 0.1) == pytest.approx(want)


def test_decision_rules():
    assert st.decide_h1(0.01, 0.12) == "supported"
    assert st.decide_h1(0.01, 0.05) == "partial"
    assert st.decide_h1(0.20, 0.12) == "partial"
    assert st.decide_h1(0.01, -0.01) == "not supported"
    adj = st.holm({"H1": 0.01, "H3": 0.04, "H4": 0.03})
    assert adj == pytest.approx({"H1": 0.03, "H4": 0.06, "H3": 0.06})


def test_cliffs_delta_and_bca():
    assert st.cliffs_delta([3, 4], [1, 2]) == 1.0
    assert st.cliffs_delta([1, 2], [1, 2]) == 0.0
    x = np.random.default_rng(2).normal(0.5, 0.2, 50)
    lo, hi = st.bca_ci(x, np.random.default_rng(3), 2000)
    assert lo < st.hodges_lehmann(x) < hi
    assert st.bca_ci(x, np.random.default_rng(3), 2000) == (lo, hi)  # deterministic


def test_factor_effects_recover_an_additive_design():
    rng = np.random.default_rng(4)
    base = rng.normal(0.2, 0.05, 30)
    cells = {f"{a}{b}{c}": base + 0.10 * a + 0.03 * b + 0.01 * c + 0.02 * a * b
             for a in (0, 1) for b in (0, 1) for c in (0, 1)}
    eff = st.factor_effects(cells)
    assert eff["ME_reach"] == pytest.approx(np.full(30, 0.11))
    assert eff["ME_privesc"] == pytest.approx(np.full(30, 0.04))
    assert eff["ME_hop"] == pytest.approx(np.full(30, 0.01))
    assert eff["IE_reach_privesc"] == pytest.approx(np.full(30, 0.02))
    assert st.h3_test(cells, np.random.default_rng(5), 500)["decision"] == "supported"


def test_rho_star_interpolation_and_edge_cases():
    rhos = [0.0, 0.1, 0.2, 0.3]
    assert st.rho_star(rhos, [0.2, 0.1, -0.1, -0.2])["rho_star"] == pytest.approx(0.15)
    assert st.rho_star(rhos, [-0.1, 0.1, 0.2, 0.3])["rho_star"] == 0.0
    none = st.rho_star(rhos, [0.3, 0.2, 0.1, 0.05])
    assert none["rho_star"] is None and none["note"] == "> 0.3"
    diffs = np.tile([0.2, 0.1, -0.1, -0.2], (40, 1)) + np.random.default_rng(6).normal(
        0, 0.01, (40, 4))
    h4 = st.h4_test(rhos, diffs, np.random.default_rng(7), 300)
    assert h4["decision"] == "supported" and 0.1 < h4["rho_star"] < 0.2


def test_ng_is_a_ratio_of_sums_with_exclusions():
    ng = ng_at_k([0.5, 0.2, 0.0], [0.0, 0.0, 0.0], [1.0, 0.4, 0.005])
    assert ng["ng"] == pytest.approx(0.7 / 1.4) and ng["n_excluded"] == 1


def test_pcr_and_wpr():
    g = AttackGraph()
    e1, e2 = g.fact("entry:a", "entry"), g.fact("entry:b", "entry")
    g.entries.update({"a": e1, "b": e2})
    t = g.fact("data:t", "data")
    g.targets[t] = 1.0
    g.add_action("R1", [e1], t, "v1")
    g.add_action("R1", [e2], t, "v2")
    assert pcr_at_k(g, ["v1", "v2"], [1, 2]) == {1: 0.5, 2: 1.0}
    assert wpr_at_k([0.5, 0.5, 1.0], 2.0, 0.1, [1, 3]) == {1: 0.0, 3: pytest.approx(1 / 3)}


def test_required_n_shrinks_with_effect_and_is_none_below_margin():
    rng = np.random.default_rng(8)
    x = rng.normal(0.0, 0.1, 30)
    assert st.required_n(x + 0.30) < st.required_n(x + 0.15)
    assert st.required_n(x + 0.05) is None
