"""Generic world-bitset propagation on an AND/OR graph (DESIGN.md §9.6 item 2).

This module knows nothing about the truth: it takes a graph, per-action
success probabilities and entry weights from the caller. The evaluator
(`sim/`) uses it with p* on G*; graph methods (`prioritize/`) and the
oracles use it with their own probabilities on their own graph and the
`select` stream.

M worlds are sampled once: for every action a bit says whether it works in
that world, and every world has one entry point s_m ~ pi. Bits are packed
64 worlds per uint64 word. Propagation computes the least fixed point for
all worlds at once and is vectorised over actions: in each round an
action's bits are its works bits AND the bits of all its preconditions, and
a fact's bits are the OR of its concluding actions' bits. The least fixed
point is unique, so the result does not depend on evaluation order.

`batch_patch_risk` evaluates many alternative patch sets in one pass by
stacking them along the word axis; G-greedy and the oracles use it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np

from asset_graph.model.graph import AttackGraph


@dataclass(frozen=True)
class Worlds:
    m: int
    works: np.ndarray  # (n_actions, words) uint64
    entry_bits: dict[str, np.ndarray]  # entry id -> (words,) uint64
    valid: np.ndarray  # (words,) uint64 mask of real worlds (last word may be partial)


def pack(bools: np.ndarray, words: int) -> np.ndarray:
    """Pack a (..., m) bool array into (..., words) uint64, little-endian bit order."""
    m = bools.shape[-1]
    pad = words * 64 - m
    if pad:
        bools = np.concatenate([bools, np.zeros(bools.shape[:-1] + (pad,), dtype=bool)], axis=-1)
    by = np.packbits(bools.reshape(bools.shape[:-1] + (words, 64)), axis=-1, bitorder="little")
    return by.view(np.uint64).reshape(bools.shape[:-1] + (words,))


def sample_worlds(p: np.ndarray, entry_weights: dict[str, float], m: int,
                  rng: np.random.Generator) -> Worlds:
    words = (m + 63) // 64
    works = pack(rng.random((len(p), m)) < p[:, None], words)
    names = sorted(entry_weights)
    probs = np.array([entry_weights[n] for n in names], dtype=np.float64)
    probs = probs / probs.sum()
    pick = rng.choice(len(names), size=m, p=probs)
    entry_bits = {n: pack(pick == i, words) for i, n in enumerate(names)}
    valid = pack(np.ones(m, dtype=bool), words)
    return Worlds(m, works, entry_bits, valid)


class Propagator:
    """Vectorised least-fixed-point propagation for one graph and one set of worlds."""

    def __init__(self, g: AttackGraph, worlds: Worlds):
        self.g = g
        self.w = worlds
        self.n_facts = len(g.facts)
        n_act = len(g.actions)
        width = max((len(a.pre) for a in g.actions), default=1) or 1
        # padded precondition matrix; padding points at an always-true row (index n_facts)
        pre = np.full((n_act, width), self.n_facts, dtype=np.int64)
        for ai, a in enumerate(g.actions):
            pre[ai, : len(a.pre)] = a.pre
        self.pre = pre
        post = np.array([a.post for a in g.actions], dtype=np.int64)
        self.order = np.argsort(post, kind="stable")
        sorted_post = post[self.order]
        self.posts, self.starts = (np.unique(sorted_post, return_index=True)
                                   if n_act else (np.zeros(0, np.int64), np.zeros(0, np.int64)))
        self.of_instance = g.actions_of_instance()
        self.target_idx = np.array(sorted(g.targets), dtype=np.int64)
        self.target_w = np.array([g.targets[t] for t in sorted(g.targets)], dtype=np.float64)
        words = worlds.valid.shape[0]
        self.entry0 = np.zeros((self.n_facts + 1, words), dtype=np.uint64)
        self.entry0[self.n_facts] = worlds.valid
        for entry, fidx in sorted(g.entries.items()):
            bits = worlds.entry_bits.get(entry)
            if bits is not None:
                self.entry0[fidx] |= bits

    def _fixed_point(self, works: np.ndarray, f: np.ndarray) -> np.ndarray:
        """works: (n_actions, W); f: (n_facts + 1, W) initial facts (row n_facts all ones)."""
        if works.shape[0] == 0:
            return f
        while True:
            act = works.copy()
            for j in range(self.pre.shape[1]):
                act &= f[self.pre[:, j]]
            red = np.bitwise_or.reduceat(act[self.order], self.starts, axis=0)
            new = f[self.posts] | red
            if np.array_equal(new, f[self.posts]):
                return f
            f[self.posts] = new

    def _works_patched(self, patched) -> np.ndarray:
        works = self.w.works
        dis = sorted({ai for inst in patched for ai in self.of_instance.get(inst, ())})
        if dis:
            works = works.copy()
            works[dis] = 0
        return works

    def facts(self, patched: frozenset[str] | set[str] = frozenset()) -> np.ndarray:
        """(n_facts, words) fact bits after patching `patched` instances."""
        f = self._fixed_point(self._works_patched(patched), self.entry0.copy())
        return f[: self.n_facts]

    def per_world_risk(self, f: np.ndarray) -> np.ndarray:
        """sum_t w_t * Reach_m(t) for each world m, shape (m,)."""
        if len(self.target_idx) == 0:
            return np.zeros(self.w.m)
        bits = np.unpackbits(np.ascontiguousarray(f[self.target_idx]).view(np.uint8), axis=-1,
                             bitorder="little")
        bits = bits[:, : self.w.m].astype(np.float64)
        return self.target_w @ bits

    def risk(self, patched: frozenset[str] | set[str] = frozenset()) -> tuple[float, float]:
        """(R, Monte Carlo standard error) after patching `patched` instances."""
        r = self.per_world_risk(self.facts(patched))
        se = float(r.std(ddof=1) / np.sqrt(len(r))) if len(r) > 1 else 0.0
        return float(r.mean()), se

    def batch_patch_risk(self, base: Sequence[str], extra: Sequence[Sequence[str]],
                         chunk_words: int | None = None) -> np.ndarray:
        """Mean risk R(base ∪ extra[j]) for every j, evaluated on the same worlds.

        Candidate patch sets are stacked along the word axis (one copy of the
        worlds per candidate) and propagated together, `chunk_words` words at a
        time. The default keeps the works matrix of one chunk near 32 MB.
        """
        words = self.w.valid.shape[0]
        if chunk_words is None:
            chunk_words = max(words, min(4096, (4 << 20) // max(1, len(self.g.actions))))
        base_works = self._works_patched(base)
        out = np.empty(len(extra), dtype=np.float64)
        per = max(1, chunk_words // words)
        if len(self.target_idx) == 0:
            out[:] = 0.0
            return out
        tw = self.target_w
        for s in range(0, len(extra), per):
            group = extra[s:s + per]
            n = len(group)
            works = np.tile(base_works, (1, n))
            for j, cand in enumerate(group):
                acts = sorted({ai for inst in cand for ai in self.of_instance.get(inst, ())})
                if acts:
                    works[acts, j * words:(j + 1) * words] = 0
            f = self._fixed_point(works, np.tile(self.entry0, (1, n)))
            tb = f[self.target_idx].reshape(len(self.target_idx), n, words)
            bits = np.unpackbits(np.ascontiguousarray(tb).view(np.uint8), axis=-1,
                                 bitorder="little")[:, :, : self.w.m].astype(np.float64)
            out[s:s + n] = np.einsum("t,tnm->n", tw, bits) / self.w.m
        return out


def greedy_select(prop: Propagator, candidates: Sequence[str], tie_rank: dict[str, int],
                  k_greedy: int) -> tuple[list[str], list[str]]:
    """Greedy risk reduction on `prop`'s worlds (DESIGN.md §9.6 items 1, 4, 5).

    Each step re-evaluates every remaining candidate (no lazy evaluation: risk
    reduction on an AND/OR graph is not submodular) and takes the one with the
    lowest risk after patching; ties go to the lower `tie_rank`. After
    `k_greedy` steps the remaining candidates are ordered by the last step's
    marginal reduction (largest first, ties by `tie_rank`).

    Returns (greedy picks, remaining candidates in fill order).
    """
    chosen: list[str] = []
    rest = sorted(candidates, key=lambda c: tie_rank[c])
    last: dict[str, float] = {}
    current = prop.risk(chosen)[0]
    for _ in range(min(k_greedy, len(rest))):
        risks = prop.batch_patch_risk(chosen, [[c] for c in rest])
        best = float(risks.min())
        j = next(i for i, r in enumerate(risks) if r <= best + 1e-12)
        last = {c: current - float(r) for c, r in zip(rest, risks, strict=True)}
        chosen.append(rest.pop(j))
        current = best
    fill = sorted(rest, key=lambda c: (-last.get(c, 0.0), tie_rank[c]))
    return chosen, fill
