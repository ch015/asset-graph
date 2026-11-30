"""Regression tests for the v0.2 implementation review, m-06: the min-cut augmenting path search is not recursive.

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import sys


def test_m06_min_cut_on_a_path_longer_than_the_recursion_limit():
    from asset_graph.prioritize import graph as G

    n = sys.getrecursionlimit() + 500
    edges = [(i, i + 1, 1.0 if i == n // 2 else 1e9, i) for i in range(n)]
    value, cut = G._min_cut(n + 1, edges, 0, n)
    assert value == 1.0 and cut == {n // 2}
