"""Reference propagator for tests: the v0.1 queue-based implementation.

`asset_graph.propagate.Propagator` (vectorised) must give bit-identical
facts; tests/test_propagate.py compares the two on random graphs.
"""

from __future__ import annotations

from collections import deque

import numpy as np

from asset_graph.model.graph import AttackGraph
from asset_graph.propagate import Worlds


class QueuePropagator:
    """The v0.1 queue-based propagator, kept as an independent reference."""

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
