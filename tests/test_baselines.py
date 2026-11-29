from __future__ import annotations

import numpy as np
import pytest

from asset_graph.model.graph import AttackGraph
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.vuln import ObservedVuln, Signal
from asset_graph.prioritize.baselines import METHODS


def _sig(cve, cvss=None, epss=None, pct=None, kev=False):
    return Signal(cve, "2024-01-01", cvss, "3.1" if cvss is not None else None, None, None, (),
                  epss, pct, kev, "other")


def _obs(sigs):
    vulns = tuple(ObservedVuln(f"{s.cve_id}@c@w", s.cve_id, "c", "w", s) for s in sigs)
    return ObservedGraph(AttackGraph(), vulns, frozenset())


def ids(r):
    return [x.split("@")[0] for x in r]


def test_cvss_missing_last_and_numeric_tiebreak():
    o = _obs([_sig("SYN-2020-10000", 9.8), _sig("SYN-2020-9999", 9.8), _sig("SYN-2019-0001", None),
              _sig("SYN-2021-0005", 5.0)])
    assert ids(METHODS["B-cvss"](o)) == ["SYN-2020-9999", "SYN-2020-10000", "SYN-2021-0005",
                                         "SYN-2019-0001"]


def test_epss_missing_is_zero():
    o = _obs([_sig("SYN-2020-0001", epss=None), _sig("SYN-2020-0002", epss=0.2),
              _sig("SYN-2020-0003", epss=0.0)])
    assert ids(METHODS["B-epss"](o)) == ["SYN-2020-0002", "SYN-2020-0001", "SYN-2020-0003"]


def test_kev_and_combo_keys():
    a = _sig("SYN-2020-0001", cvss=9.9, epss=0.9, pct=0.99)
    b = _sig("SYN-2020-0002", cvss=4.0, epss=0.01, pct=0.1, kev=True)
    c = _sig("SYN-2020-0003", cvss=5.0, epss=0.5, pct=0.95)
    d = _sig("SYN-2020-0004", cvss=9.0, epss=0.05, pct=0.5)
    o = _obs([a, b, c, d])
    assert ids(METHODS["B-kev-cvss"](o)) == ["SYN-2020-0002", "SYN-2020-0001", "SYN-2020-0004",
                                             "SYN-2020-0003"]
    # (KEV, EPSS pct >= 0.9, CVSS, EPSS)
    assert ids(METHODS["B-combo"](o)) == ["SYN-2020-0002", "SYN-2020-0001", "SYN-2020-0003",
                                          "SYN-2020-0004"]


def test_random_is_seeded_permutation():
    o = _obs([_sig(f"SYN-2020-{i:04d}") for i in range(1, 30)])
    r1 = METHODS["B-random"](o, np.random.default_rng(5))
    r2 = METHODS["B-random"](o, np.random.default_rng(5))
    assert r1 == r2 and sorted(r1) == sorted(v.instance_id for v in o.vulns)
    with pytest.raises(ValueError):
        METHODS["B-random"](o)
