"""BCa is undefined on near-constant differences; the summary must stay finite.

Found in the v0.2 review-fix verification: after M-01, G-factor-000 ties B-combo in 24 of
30 pilot environments, BCa returned NaN and `asset-graph report` crashed.
"""

import math

import numpy as np

from asset_graph.eval import stats as st
from asset_graph.eval.report import _ci


def test_paired_summary_falls_back_to_percentile_when_bca_is_undefined():
    a = np.zeros(30)
    a[[4, 7, 9]] = [-5.5e-4, 4.8e-4, -2.2e-4]
    out = st.paired_summary(a, np.zeros(30), np.random.default_rng(0), 2000)
    lo, hi = out["bca95"]
    assert math.isfinite(lo) and math.isfinite(hi) and lo <= out["hl"] <= hi
    assert out["ci_method"].startswith("percentile")


def test_regular_data_keeps_bca_and_adds_no_key():
    x = np.random.default_rng(1).normal(0.1, 0.05, 30)
    out = st.paired_summary(x, np.zeros(30), np.random.default_rng(0), 2000)
    assert "ci_method" not in out  # keeps existing results.json hashes unchanged


def test_report_formats_non_finite_bounds():
    assert _ci(["nan", "inf"]) == "[nan, inf]"
