"""Information-flow rule (DESIGN.md §10.1): prioritize/ sees the observed side only.

Review m-04: the check is an allowlist. A deny list missed `asset_graph.ingest`
(a method could read a future KEV file directly) and dynamic imports.
"""

from __future__ import annotations

import ast
from pathlib import Path

from conftest import ROOT

ALLOWED_PREFIXES = (
    "__future__", "collections", "dataclasses", "functools", "heapq", "itertools", "math",
    "typing", "numpy",
    "asset_graph.model.observed", "asset_graph.model.vuln", "asset_graph.model.graph",
    "asset_graph.model.ids", "asset_graph.prioritize",
    # generic propagation engine; it is itself checked against this list below
    "asset_graph.propagate",
)
BANNED_CALLS = {"__import__", "open", "exec", "eval", "compile", "import_module"}


def _ok(module: str) -> bool:
    return any(module == p or module.startswith(p + ".") for p in ALLOWED_PREFIXES)


def violations(files: list[Path]) -> list[tuple[str, str]]:
    bad = []
    for f in files:
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                bad += [(f.name, a.name) for a in node.names if not _ok(a.name)]
            elif isinstance(node, ast.ImportFrom):
                mod = ("." * node.level) + (node.module or "")
                if node.level or not _ok(mod):
                    bad.append((f.name, mod))
            elif isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
                if name in BANNED_CALLS:
                    bad.append((f.name, f"call {name}()"))
    return bad


def _prioritize_files():
    files = sorted((ROOT / "src" / "asset_graph" / "prioritize").rglob("*.py"))
    assert files
    return files


def test_prioritize_imports_only_the_observed_side():
    assert violations(_prioritize_files()) == []


def test_propagation_engine_is_truth_free():
    """prioritize/ may use asset_graph.propagate only because it imports nothing truth-side."""
    assert violations([ROOT / "src" / "asset_graph" / "propagate.py"]) == []


def test_checker_catches_ingest_and_dynamic_imports(tmp_path):
    planted = tmp_path / "planted.py"
    planted.write_text(
        "from asset_graph.ingest.kev import load_kev\n"
        "import importlib\n"
        "m = importlib.import_module('asset_graph.model.truth')\n"
        "from .x import y\n"
        "data = open('data/raw/kev/kev-206dacd1.json').read()\n",
        encoding="utf-8")
    found = {m for _, m in violations([planted])}
    assert {"asset_graph.ingest.kev", "importlib", "call import_module()", ".x",
            "call open()"} <= found


def test_methods_only_receive_observed_graph():
    import inspect

    from asset_graph.prioritize.baselines import METHODS
    from asset_graph.prioritize.graph import GRAPH_METHODS

    for fn in [*METHODS.values(), *GRAPH_METHODS.values()]:
        params = list(inspect.signature(fn).parameters)
        assert params[0] == "obs"
