"""Information-flow rule (DESIGN.md §10.1): prioritize/ sees the observed side only."""

from __future__ import annotations

import ast

from conftest import ROOT

FORBIDDEN = ("asset_graph.model.truth", "asset_graph.sim", "asset_graph.synth",
             "asset_graph.eval", "asset_graph.oracle", "asset_graph.signals.store")


def _imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            for a in node.names:
                yield f"{node.module}.{a.name}"


def test_prioritize_does_not_import_truth_side():
    files = sorted((ROOT / "src" / "asset_graph" / "prioritize").rglob("*.py"))
    assert files
    bad = [(f.name, m) for f in files for m in _imports(f)
           if any(m == x or m.startswith(x + ".") for x in FORBIDDEN)]
    assert bad == []


def test_methods_only_receive_observed_graph():
    import inspect

    from asset_graph.prioritize.baselines import METHODS

    for fn in METHODS.values():
        params = list(inspect.signature(fn).parameters)
        assert params[0] == "obs"
