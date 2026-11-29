"""Impact-type labeling tools (DESIGN.md §6.3): forms are blind, scoring is correct."""

import csv

import pytest

from asset_graph.attack.impact import IMPACT_TYPES
from asset_graph.labeling import (
    FORM,
    KEY,
    cohens_kappa,
    draw_sample,
    score,
    wilson,
    write_forms,
)
from asset_graph.signals import build
from conftest import T0


def _rows(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _fill(form, out, labels):
    rows = _rows(form)
    for r in rows:
        r["label"] = labels[r["sample_id"]]
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def test_forms_are_blind_and_stratified(store, tmp_path):
    sig = build(store, T0)
    sample = draw_sample(sig, 5, 0)
    assert sample == draw_sample(sig, 5, 0)
    counts = {t: sum(x[1] == t for x in sample) for t in IMPACT_TYPES}
    assert all(c <= 5 for c in counts.values()) and sum(counts.values()) == len(sample)
    write_forms(sig, sample, tmp_path)
    form = _rows(tmp_path / FORM)
    assert "rule_type" not in form[0] and all(r["label"] == "" for r in form)
    text = (tmp_path / FORM).read_text(encoding="utf-8")
    assert not any(t in text for t in ("remote_code_exec", "cred_disclosure", "dos_only"))
    key = _rows(tmp_path / KEY)
    assert [r["cve_id"] for r in key] == [r["cve_id"] for r in form]


def test_score_reports_kappa_and_agreement(store, tmp_path):
    sig = build(store, T0)
    write_forms(sig, draw_sample(sig, 4, 1), tmp_path)
    key = {r["sample_id"]: r["rule_type"] for r in _rows(tmp_path / KEY)}
    _fill(tmp_path / FORM, tmp_path / "a.csv", key)
    flipped = dict(key)
    first = sorted(flipped)[0]
    flipped[first] = "other" if key[first] != "other" else "dos_only"
    _fill(tmp_path / FORM, tmp_path / "b.csv", flipped)
    res = score(tmp_path / KEY, tmp_path / "a.csv", tmp_path / "b.csv")
    assert res["n"] == len(key)
    assert res["kappa_raters"] == pytest.approx(cohens_kappa(
        [key[i] for i in sorted(key)], [flipped[i] for i in sorted(key)]))
    assert all(v["agree"] == v["n"] for v in res["agreement_rater_a"].values())
    assert sum(v["n"] - v["agree"] for v in res["agreement_rater_b"].values()) == 1


def test_missing_or_unknown_labels_fail(store, tmp_path):
    sig = build(store, T0)
    write_forms(sig, draw_sample(sig, 2, 2), tmp_path)
    key = {r["sample_id"]: r["rule_type"] for r in _rows(tmp_path / KEY)}
    _fill(tmp_path / FORM, tmp_path / "a.csv", key)
    _fill(tmp_path / FORM, tmp_path / "empty.csv", dict.fromkeys(key, ""))
    with pytest.raises(ValueError, match="no label"):
        score(tmp_path / KEY, tmp_path / "a.csv", tmp_path / "empty.csv")
    _fill(tmp_path / FORM, tmp_path / "bad.csv", dict.fromkeys(key, "rce"))
    with pytest.raises(ValueError, match="unknown labels"):
        score(tmp_path / KEY, tmp_path / "a.csv", tmp_path / "bad.csv")


def test_wilson_interval():
    lo, hi = wilson(45, 50)
    assert 0.78 < lo < 0.79 and 0.95 < hi < 0.97
