"""World-bitset propagation (DESIGN.md §9.6 item 2).

M worlds are sampled once: for every action a bit says whether it works in
that world, and every world has one entry point s_m ~ pi. Bits are packed
64 worlds per uint64 word. Propagation runs the AND/OR fixed point for all
worlds at once: an action's bits are its works bits AND the bits of all its
preconditions; a fact's bits are the OR of its concluding actions.

All methods are scored on the same worlds (common random numbers);
patching only clears the works bits of the patched instances' actions.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

import numpy as np

from asset_graph.model.graph import AttackGraph


@dataclass(frozen=True)
class Worlds:
    m: int
    works: np.ndarray  # (n_actions, words) uint64
    entry_bits: dict[str, np.ndarray]  # entry id -> (words,) uint64
    valid: np.ndarray  # (words,) uint64 mask of real worlds (last word may be partial)


def _pack(bools: np.ndarray, words: int) -> np.ndarray:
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
    works = _pack(rng.random((len(p), m)) < p[:, None], words)
    names = sorted(entry_weights)
    probs = np.array([entry_weights[n] for n in names], dtype=np.float64)
    probs = probs / probs.sum()
    pick = rng.choice(len(names), size=m, p=probs)
    entry_bits = {n: _pack(pick == i, words) for i, n in enumerate(names)}
    valid = _pack(np.ones(m, dtype=bool), words)
    return Worlds(m, works, entry_bits, valid)


class Propagator:
    """Reusable propagation for one graph and one set of worlds."""

    def __init__(self, g: AttackGraph, worlds: Worlds):
        self.g = g
        self.w = worlds
        self.by_pre = g.actions_by_pre()
        self.of_instance = g.actions_of_instance()
        self.target_idx = np.array(sorted(g.targets), dtype=np.int64)
        self.target_w = np.array([g.targets[t] for t in sorted(g.targets)], dtype=np.float64)

    def facts(self, patched: frozenset[str] | set[str] = frozenset()) -> np.ndarray:
        g, w = self.g, self.w
        disabled = {ai for inst in patched for ai in self.of_instance.get(inst, ())}
        words = w.valid.shape[0]
        f = np.zeros((len(g.facts), words), dtype=np.uint64)
        queue: deque[int] = deque()
        for entry, fidx in sorted(g.entries.items()):
            bits = w.entry_bits.get(entry)
            if bits is not None and bits.any():
                f[fidx] |= bits
                queue.append(fidx)
        queued = set(queue)
        while queue:
            fi = queue.popleft()
            queued.discard(fi)
            for ai in self.by_pre[fi]:
                if ai in disabled:
                    continue
                a = g.actions[ai]
                bits = w.works[ai].copy()
                for q in a.pre:
                    bits &= f[q]
                    if not bits.any():
                        break
                new = bits & ~f[a.post]
                if new.any():
                    f[a.post] |= new
                    if a.post not in queued:
                        queue.append(a.post)
                        queued.add(a.post)
        return f

    def per_world_risk(self, f: np.ndarray) -> np.ndarray:
        """sum_t w_t * Reach_m(t) for each world m, shape (m,)."""
        if len(self.target_idx) == 0:
            return np.zeros(self.w.m)
        bits = np.unpackbits(f[self.target_idx].view(np.uint8), axis=-1, bitorder="little")
        bits = bits[:, : self.w.m].astype(np.float64)
        return self.target_w @ bits

    def risk(self, patched: frozenset[str] | set[str] = frozenset()) -> tuple[float, float]:
        """(R, Monte Carlo standard error) after patching `patched` instances."""
        r = self.per_world_risk(self.facts(patched))
        se = float(r.std(ddof=1) / np.sqrt(len(r))) if len(r) > 1 else 0.0
        return float(r.mean()), se
