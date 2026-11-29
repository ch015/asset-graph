"""The vectorised propagator must match the v0.1 queue propagator bit for bit."""

import numpy as np
import pytest

from asset_graph.model.graph import AttackGraph
from asset_graph.propagate import Propagator, sample_worlds
from reference_propagator import QueuePropagator


def random_graph(rng: np.random.Generator, n_facts: int = 30, n_actions: int = 80,
                 max_pre: int = 3) -> AttackGraph:
    g = AttackGraph()
    for e in range(3):
        g.entries[f"e{e}"] = g.fact(f"entry:e{e}", "entry")
    for i in range(n_facts):
        g.fact(f"f{i}", "net")
    for t in range(3):
        g.targets[g.fact(f"data:t{t}", "data")] = float(t + 1)
    n = len(g.facts)
    for a in range(n_actions):
        k = int(rng.integers(1, max_pre + 1))
        pre = rng.choice(n, size=k, replace=False).tolist()
        post = int(rng.integers(3, n))
        inst = f"v{a % 17}" if rng.random() < 0.5 else None
        g.add_action("R1" if inst else "R8", pre, post, inst)
    return g


@pytest.mark.parametrize("seed", range(8))
def test_facts_match_reference(seed):
    rng = np.random.default_rng(seed)
    g = random_graph(rng)
    p = rng.uniform(0.2, 1.0, size=len(g.actions))
    w = sample_worlds(p, {"e0": 0.5, "e1": 0.3, "e2": 0.2}, 200, rng)
    new, old = Propagator(g, w), QueuePropagator(g, w)
    for patched in (set(), {"v1"}, {"v2", "v3", "v5"}, {f"v{i}" for i in range(17)}):
        assert np.array_equal(new.facts(patched), old.facts(patched))
        assert new.risk(patched) == old.risk(patched)


def test_batch_patch_risk_matches_single_patches():
    rng = np.random.default_rng(42)
    g = random_graph(rng, max_pre=2)
    p = rng.uniform(0.3, 1.0, size=len(g.actions))
    w = sample_worlds(p, {"e0": 0.6, "e1": 0.3, "e2": 0.1}, 130, rng)
    prop = Propagator(g, w)
    base = ["v0"]
    cands = [[f"v{i}"] for i in range(1, 17)] + [["v1", "v2"]]
    got = prop.batch_patch_risk(base, cands, chunk_words=6)  # forces several chunks
    want = [prop.risk(set(base) | set(c))[0] for c in cands]
    assert np.allclose(got, want, rtol=0, atol=1e-12)
