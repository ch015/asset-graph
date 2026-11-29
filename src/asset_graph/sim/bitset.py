"""Evaluator-side world bitsets (DESIGN.md §9.6 item 2).

The propagation engine is generic and lives in `asset_graph.propagate` so
that graph methods can use it on Ĝ without importing the evaluator. The
evaluator scores every method on the same `eval` worlds of G* with p*
(common random numbers); patching only clears the works bits of the patched
instances' actions.
"""

from __future__ import annotations

from asset_graph.propagate import Propagator, Worlds, sample_worlds

__all__ = ["Propagator", "Worlds", "sample_worlds"]
