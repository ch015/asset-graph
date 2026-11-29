"""Independent random streams per environment seed (DESIGN.md §12.2).

Each stream is SeedSequence(entropy=seed, spawn_key=(index,)), so the
amount drawn from one stream never changes another stream's numbers.
"""

from __future__ import annotations

import numpy as np

# New streams are appended so existing stream indexes (and their numbers) never change.
STREAMS = ("synth", "noise", "select", "eval", "random_baseline", "bootstrap",
           "baseline_sensitivity", "truth", "labeling", "rule_mismatch")


def stream(seed: int, name: str) -> np.random.Generator:
    if name not in STREAMS:
        raise KeyError(name)
    ss = np.random.SeedSequence(entropy=int(seed), spawn_key=(STREAMS.index(name),))
    return np.random.Generator(np.random.PCG64(ss))
