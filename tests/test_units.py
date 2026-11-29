"""Unit tests for behaviour the review found untested (review m-12)."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace as NS

import numpy as np
import pytest
import yaml

from asset_graph.attack.rules import load_rules
from asset_graph.eval.metrics import rr_curve
from asset_graph.eval.runner import evaluate_env, summarize
from asset_graph.ingest.cve5 import CveRecord
from asset_graph.ingest.cvss import normalized_impact_metrics
from asset_graph.ingest.manifest import parse_time
from asset_graph.model.graph import AttackGraph
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.truth import TrueGraph
from asset_graph.prioritize.baselines import METHODS
from asset_graph.signals import build
from asset_graph.signals.leakage import LeakageError, check_record, utc_iso
from asset_graph.sim.bitset import Propagator, sample_worlds
from asset_graph.synth.env import make_environment
from asset_graph.synth.outcome import outcomes
from asset_graph.synth.pool import build_pool
from conftest import ROOT, T0


def test_cvss_v2_vector_mapping():
    m = normalized_impact_metrics("AV:N/AC:L/Au:N/C:C/I:P/A:N")
    assert m == {"AV": "N", "PR": "N", "UI": "", "C": "H", "I": "L", "A": "N"}
    assert normalized_impact_metrics("AV:L/AC:L/Au:S/C:N/I:N/A:C")["PR"] == "L"
    assert normalized_impact_metrics("AV:N/AC:L/Au:M/C:C/I:C/A:C")["PR"] == "L"


@pytest.mark.parametrize("raw, expected", [
    ("2024-01-01", "2024-01-01T00:00:00+00:00"),
    ("2024-01-01T10:00:00", "2024-01-01T10:00:00+00:00"),
    ("2024-01-01T10:00:00.123Z", "2024-01-01T10:00:00.123+00:00"),
    ("2024-01-01T10:00:00.123456", "2024-01-01T10:00:00.123456+00:00"),
    ("2024-01-01T10:00:00+09:00", "2024-01-01T10:00:00+09:00"),
    ("2024-01-01T10:00:00-05:00", "2024-01-01T10:00:00-05:00"),
])
def test_utc_iso_boundaries(raw, expected):
    assert utc_iso(raw) == expected


def _rec(updated):
    return CveRecord("SYN-2020-0001", "PUBLISHED", "2020-01-01T00:00:00", updated, (), None, None,
                     None, None, ())


def test_leakage_boundary_uses_utc_offsets():
    as_of = datetime(2025, 4, 1, tzinfo=UTC)
    check_record(_rec("2025-04-01T08:59:59+09:00"), as_of)  # 2025-03-31T23:59:59Z
    check_record(_rec("2025-04-01T00:00:00"), as_of)  # equal to as_of is allowed
    with pytest.raises(LeakageError):
        check_record(_rec("2025-04-01T00:00:00.001Z"), as_of)
    with pytest.raises(LeakageError):
        check_record(_rec("2025-03-31T20:00:00-05:00"), as_of)  # 01:00Z on t0
    assert parse_time(utc_iso("2025-03-31T20:00:00-05:00")) > as_of


def _two_target_graph():
    g = AttackGraph()
    e = g.fact("entry:internet", "entry")
    g.entries["internet"] = e
    n = g.fact("net:h", "net")
    a, b = g.fact("data:a", "data"), g.fact("data:b", "data")
    g.targets[a], g.targets[b] = 2.0, 3.0
    g.add_action("EXPOSE", [e], n)
    g.add_action("R1", [n], a, "va")
    g.add_action("R1", [n], b, "vb")
    return g


def test_multi_target_weighted_risk():
    g = _two_target_graph()
    prop = Propagator(g, sample_worlds(np.ones(3), {"internet": 1.0}, 70,
                                       np.random.default_rng(0)))
    assert prop.risk()[0] == 5.0
    assert prop.risk({"va"})[0] == 3.0
    assert prop.risk({"vb"})[0] == 2.0
    assert prop.risk({"va", "vb"})[0] == 0.0
    assert rr_curve(prop, ["va", "vb"], 2, 5.0, {"va", "vb"}) == [0.4, 1.0]


def _fake(g, p, m):
    exp = NS(cfg={"budget_K": 2, "alphas": [0.5], "mc": {"M_eval": m}, "methods": ["B-cvss"]})
    true = TrueGraph(g, np.asarray(p, dtype=float), {"internet": 1.0}, {}, {})
    obs = ObservedGraph(g, (), frozenset())
    return NS(exp=exp), NS(seed=0, meta={}, true=true, observed=obs, on_path=frozenset())


def test_environment_exclusion_rule():
    g = _two_target_graph()
    prep, env = _fake(g, [1.0, 0.0, 0.0], 256)  # no world reaches a target: R = 0
    assert evaluate_env(prep, env)["excluded"].startswith("R(G*) <= 2")
    prep, env = _fake(g, [1.0, 0.02, 0.0], 64)  # one of 64 eval worlds reaches a target
    rec = evaluate_env(prep, env)
    assert 0 < rec["R0"] <= 2 * rec["R0_se"] and "excluded" in rec
    prep, env = _fake(g, [1.0, 1.0, 1.0], 64)
    assert "excluded" not in evaluate_env(prep, env)


def test_summarize_aggregates_and_ignores_excluded():
    def env(a, curve, k50):
        return {"methods": {"X": {"aurrc": a, "rr_curve": curve, "aurrc_se": 0.01,
                                  "k_alpha": {"0.5": k50}}}}
    res = {"config": {"methods": ["X"], "budget_K": 5, "alphas": [0.5]},
           "environments": [env(0.2, [0.1, 0.2, 0.3, 0.4, 0.5], 5),
                            env(0.4, [0.3, 0.4, 0.5, 0.6, 0.7], 3),
                            {"excluded": "R(G*) <= 2 x MC standard error"}]}
    (row,) = summarize(res)
    assert row["n_envs"] == 2
    assert row["aurrc_mean"] == pytest.approx(0.3)
    assert row["aurrc_sd"] == pytest.approx(np.std([0.2, 0.4], ddof=1))
    assert row["rr@5_mean"] == pytest.approx(0.6)
    assert "rr@10_mean" not in row  # k above budget K is not reported
    assert row["k50_km_median"] == 3.0 and row["k50_censored"] == 0  # S(3) = 1/2
    assert row["aurrc_mc_se_mean"] == pytest.approx(0.01)


def test_off_path_skip_equals_full_repropagation(store):
    """The skip in rr_curve must equal re-propagating at every k on fixture environments."""
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    prof = yaml.safe_load((ROOT / "profiles" / "small-startup.yaml").read_text(encoding="utf-8"))
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    rules = load_rules(ROOT / "rules" / "attack-rules-v0.yaml")
    checked = 0
    for seed in range(5):
        env = make_environment(prof, rules, sig, out, pool, seed)
        w = sample_worlds(env.true.p, env.true.entry_weights, 256, np.random.default_rng(seed))
        prop = Propagator(env.true.graph, w)
        r0, _ = prop.risk()
        if r0 <= 0:
            continue
        for name in ("B-cvss", "B-epss"):
            ranking = METHODS[name](env.observed)
            fast = rr_curve(prop, ranking, 50, r0, set(env.on_path))
            full = [(r0 - prop.risk(set(ranking[:k]))[0]) / r0 for k in range(1, 51)]
            assert fast == full, (seed, name)
            checked += 1
    assert checked >= 6
