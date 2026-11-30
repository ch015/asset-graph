"""Regression tests for the v0.2 implementation review, m-08: population-weighted labeling error.

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import csv

import pytest

from conftest import ROOT


def test_m08_score_reports_population_weighted_error(store, tmp_path):
    from asset_graph.labeling import KEY, draw_sample, score, write_forms
    from asset_graph.signals import build
    from conftest import T0
    from test_labeling import _fill, _rows

    sig_ = build(store, T0)
    write_forms(sig_, draw_sample(sig_, 3, 4), tmp_path)
    key_rows = _rows(tmp_path / KEY)
    assert "rule_type_population" in key_rows[0]
    key = {r["sample_id"]: r["rule_type"] for r in key_rows}
    _fill(tmp_path / "labeling-form.csv", tmp_path / "a.csv", key)
    wrong = dict(key)
    first = sorted(k for k, t in key.items() if t == "other")[0]
    wrong[first] = "dos_only"
    _fill(tmp_path / "labeling-form.csv", tmp_path / "b.csv", wrong)
    res = score(tmp_path / KEY, tmp_path / "a.csv", tmp_path / "b.csv")
    assert res["weighted_error_rater_a"] == 0.0
    pop = {r["rule_type"]: int(r["rule_type_population"]) for r in key_rows}
    n_other = sum(t == "other" for t in key.values())
    want = pop["other"] / sum(pop.values()) / n_other
    assert res["weighted_error_rater_b"] == pytest.approx(want)
    assert "precision" in (ROOT / "docs" / "labeling-guide.md").read_text(encoding="utf-8")
    with open(tmp_path / KEY, newline="", encoding="utf-8") as fh:
        assert len(list(csv.DictReader(fh))) == len(key)
