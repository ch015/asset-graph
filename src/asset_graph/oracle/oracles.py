"""O-greedy and O-exact (DESIGN.md §9.3).

Both choose on the `select` worlds of G* with p* and are scored by the
evaluator on the separate `eval` worlds, so they cannot overfit the worlds
they are scored on (§7.1).

- O-greedy: the G-greedy procedure on (G*, p*) with candidates V_crit.
- O-exact: for k = 1..k_max (<= 3) the patch set of size k that minimises the
  select-world risk, by full enumeration of V_crit. Environments with more than
  `max_candidates` on-path instances or more than `max_attack_edges` attack
  edges are skipped and reported (§9.3: C(60, 3) = 34,220 sets).
"""

from __future__ import annotations

from itertools import combinations
from math import comb

from asset_graph.model.truth import TrueGraph
from asset_graph.propagate import Propagator, greedy_select, sample_worlds

ATTACK_RULES = frozenset({"R1", "R1c", "R2", "R3", "R4", "R5", "R6", "R7", "R8",
                          "H1", "H2", "H3"})


def o_greedy(true: TrueGraph, on_path: frozenset[str], tie_order: list[str], rng,
             m_sel: int = 512, k_greedy: int = 20) -> list[str]:
    rank = {i: r for r, i in enumerate(tie_order)}
    cands = sorted(on_path, key=lambda i: rank[i])
    if not cands:
        return list(tie_order)
    prop = Propagator(true.graph, sample_worlds(true.p, true.entry_weights, m_sel, rng))
    picks, fill = greedy_select(prop, cands, rank, k_greedy)
    head = picks + fill
    used = set(head)
    return head + [i for i in tie_order if i not in used]


def o_exact(true: TrueGraph, on_path: frozenset[str], tie_order: list[str], rng,
            m_sel: int = 512, k_max: int = 3, max_candidates: int = 60,
            max_attack_edges: int = 200) -> dict:
    """{"sets": {k: [instances]}} or {"skipped": reason}."""
    n_attack = sum(a.rule in ATTACK_RULES for a in true.graph.actions)
    if n_attack > max_attack_edges:
        return {"skipped": f"attack edges {n_attack} > {max_attack_edges}"}
    if len(on_path) > max_candidates:
        return {"skipped": f"on-path candidates {len(on_path)} > {max_candidates}"}
    rank = {i: r for r, i in enumerate(tie_order)}
    cands = sorted(on_path, key=lambda i: rank[i])
    prop = Propagator(true.graph, sample_worlds(true.p, true.entry_weights, m_sel, rng))
    sets: dict[int, list[str]] = {}
    for k in range(1, min(k_max, len(cands)) + 1):
        combos = [list(c) for c in combinations(cands, k)]
        risks = prop.batch_patch_risk([], combos)
        best = float(risks.min())
        # first minimum in enumeration order = lexicographic by tie rank
        j = next(i for i, r in enumerate(risks) if r <= best + 1e-12)
        sets[k] = combos[j]
    return {"sets": sets, "n_candidates": len(cands),
            "n_sets": sum(comb(len(cands), k) for k in sets)}
