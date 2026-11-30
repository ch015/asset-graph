"""Impact-type labeling tools (DESIGN.md §6.3, review m-12). The labeling is human work.

`asset-graph label-sample` draws a stratified sample of CVEs from an
experiment's t0 signals (`per_type` CVEs per rule-assigned impact type) and
writes two files:

- labeling-form.csv: what raters see. CVE id, a link to the public record, the
  t0 CVSS vector and CWEs, and an empty `label` column. The rule's type is NOT
  in this file so raters are blind to it.
- labeling-key.csv:  sample id -> the rule's type (`impact-v0.1`) and how many
  CVEs of the experiment's t0 signals the rule put in that type
  (`rule_type_population`). Keep it away from the raters until both forms are
  filled in.

`asset-graph label-score` reads the key and two filled forms and reports
Cohen's kappa between the raters, each rater's agreement with the rule per type
with a Wilson 95% interval, and the confusion matrices. Because the sample has
the same size per rule type, the per-type agreement is the rule's *precision*
for that type. The overall misclassification rate is estimated by weighting
each type's disagreement by its population share (`weighted_error_<rater>`,
review m-08). No labels are produced
by code; until two people who did not write the rules fill in the forms, the
misclassification rate stays unmeasured.
"""

from __future__ import annotations

import csv
import math
from pathlib import Path

from asset_graph.attack.impact import IMPACT_RULES_VERSION, IMPACT_TYPES
from asset_graph.model.ids import id_sort_key
from asset_graph.model.vuln import Signal
from asset_graph.seeds import stream

FORM = "labeling-form.csv"
KEY = "labeling-key.csv"


def draw_sample(signals: dict[str, Signal], per_type: int, seed: int) -> list[tuple[str, str]]:
    """[(cve_id, rule type)] with up to `per_type` CVEs per type, shuffled together."""
    rng = stream(seed, "labeling")
    by_type: dict[str, list[str]] = {t: [] for t in IMPACT_TYPES}
    for cve in sorted(signals, key=id_sort_key):
        by_type[signals[cve].impact].append(cve)
    picked: list[tuple[str, str]] = []
    for t in IMPACT_TYPES:
        pool = by_type[t]
        n = min(per_type, len(pool))
        idx = sorted(int(i) for i in rng.choice(len(pool), n, replace=False)) if n else []
        picked += [(pool[i], t) for i in idx]
    order = rng.permutation(len(picked))
    return [picked[int(i)] for i in order]


def write_forms(signals: dict[str, Signal], sample: list[tuple[str, str]], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    population = {t: 0 for t in IMPACT_TYPES}
    for s in signals.values():
        population[s.impact] += 1
    with open(out / FORM, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_id", "cve_id", "record_url", "cvss_version", "cvss_vector", "cwes",
                    "label", "note"])
        for k, (cve, _) in enumerate(sample):
            s = signals[cve]
            w.writerow([f"S{k:04d}", cve, f"https://www.cve.org/CVERecord?id={cve}",
                        s.cvss_version or "", s.cvss_vector or "", " ".join(s.cwes), "", ""])
    with open(out / KEY, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["sample_id", "cve_id", "rule_type", "rules_version", "rule_type_population"])
        for k, (cve, t) in enumerate(sample):
            w.writerow([f"S{k:04d}", cve, t, IMPACT_RULES_VERSION, population[t]])


def _read(path: Path, col: str) -> dict[str, str]:
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["sample_id"]: r[col].strip() for r in csv.DictReader(fh)}


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (c - h, c + h)


def cohens_kappa(a: list[str], b: list[str]) -> float:
    n = len(a)
    labels = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b, strict=True)) / n
    pe = sum((a.count(t) / n) * (b.count(t) / n) for t in labels)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def confusion(truth: list[str], pred: list[str]) -> dict[str, dict[str, int]]:
    out = {t: dict.fromkeys(IMPACT_TYPES, 0) for t in IMPACT_TYPES}
    for t, p in zip(truth, pred, strict=True):
        out[t][p] += 1
    return out


def score(key_path: Path, rater_a: Path, rater_b: Path) -> dict:
    key = _read(key_path, "rule_type")
    pop_by_id = _read(key_path, "rule_type_population")
    population = {key[i]: int(pop_by_id[i]) for i in key}
    la, lb = _read(rater_a, "label"), _read(rater_b, "label")
    ids = sorted(key)
    missing = [i for i in ids if not la.get(i) or not lb.get(i)]
    if missing:
        raise ValueError(f"{len(missing)} samples have no label in one of the forms "
                         f"(first: {missing[0]})")
    bad = sorted({x for x in [*la.values(), *lb.values()] if x and x not in IMPACT_TYPES})
    if bad:
        raise ValueError(f"unknown labels {bad}; use one of {list(IMPACT_TYPES)}")
    a = [la[i] for i in ids]
    b = [lb[i] for i in ids]
    rule = [key[i] for i in ids]
    out: dict = {"n": len(ids), "kappa_raters": cohens_kappa(a, b),
                 "rules_version": IMPACT_RULES_VERSION, "per_type": {}}
    for name, lab in (("rater_a", a), ("rater_b", b)):
        out[f"agreement_{name}"] = {}
        for t in IMPACT_TYPES:
            idx = [j for j, r in enumerate(rule) if r == t]
            k = sum(lab[j] == t for j in idx)
            out[f"agreement_{name}"][t] = {"n": len(idx), "agree": k,
                                           "wilson95": list(wilson(k, len(idx)))}
        out[f"confusion_rule_vs_{name}"] = confusion(rule, lab)
        # population-weighted misclassification rate of the rule (types weighted by share)
        total = sum(population.values())
        err = 0.0
        for t, v in out[f"agreement_{name}"].items():
            if v["n"]:
                err += population[t] / total * (1 - v["agree"] / v["n"])
        out[f"weighted_error_{name}"] = err
    out["population"] = dict(sorted(population.items()))
    return out
