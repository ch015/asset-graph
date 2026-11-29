"""Experiment runner: `asset-graph run experiments/<name>.yaml` (DESIGN.md §9, §12).

Writes into <out>/<name>/:
- results.json      per-environment curves and metrics (deterministic; hashed)
- summary.csv       per-method summary
- run_manifest.json code, data snapshots, config hashes, results sha256
- timing.json       wall time and host info (not hashed, not deterministic)
"""

from __future__ import annotations

import csv
import hashlib
import json
import platform
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import numpy as np
import yaml

import asset_graph
from asset_graph.attack.impact import IMPACT_RULES_VERSION
from asset_graph.attack.rules import load_rules
from asset_graph.eval.metrics import aurrc, k_alpha, km_median, rr_curve_detail
from asset_graph.ingest.manifest import parse_time, sha256_file
from asset_graph.prioritize.baselines import METHODS, NEEDS_RNG
from asset_graph.seeds import stream
from asset_graph.signals import SnapshotStore, build
from asset_graph.sim.bitset import Propagator, sample_worlds
from asset_graph.synth.env import Environment, make_environment
from asset_graph.synth.outcome import Outcomes, outcomes
from asset_graph.synth.pool import Pool, build_pool

REPORT_K = (5, 10, 20)


@dataclass
class Experiment:
    path: Path
    cfg: dict

    def rel(self, key_path: str) -> Path:
        return (self.path.parent / key_path).resolve()

    @property
    def name(self) -> str:
        return self.cfg["name"]

    def seeds(self) -> list[int]:
        start, count = self.cfg["seeds"]
        return list(range(int(start), int(start) + int(count)))


def load_experiment(path: Path) -> Experiment:
    path = Path(path)
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    for key in ("name", "data", "t0", "delta_days", "profile", "rules", "seeds", "methods",
                "budget_K", "mc"):
        if key not in cfg:
            raise ValueError(f"{path}: missing key {key!r}")
    unknown = [m for m in cfg["methods"] if m not in METHODS]
    if unknown:
        raise ValueError(f"{path}: methods not implemented in v0.1: {unknown}")
    return Experiment(path, cfg)


@dataclass
class Prepared:
    exp: Experiment
    store: SnapshotStore
    profile: dict
    rules: dict
    signals: dict
    leakage: dict
    outcomes: Outcomes
    pool: Pool


def prepare(exp: Experiment) -> Prepared:
    data = exp.cfg["data"]
    cache = exp.rel(data["cache_dir"]) if data.get("cache_dir") else None
    store = SnapshotStore(exp.rel(data["manifest"]), exp.rel(data["data_dir"]), cache)
    t0 = parse_time(exp.cfg["t0"])
    leak_stats: dict = {}
    signals = build(store, t0, stats=leak_stats)
    outs = outcomes(store, t0, int(exp.cfg["delta_days"]))
    profile = yaml.safe_load(exp.rel(exp.cfg["profile"]).read_text(encoding="utf-8"))
    rules = load_rules(exp.rel(exp.cfg["rules"]))
    pool = build_pool(signals, outs, profile["pool"]["l1_share"], profile["pool"]["l2_share"],
                      t0.year, require_cvss=bool(exp.cfg.get("pool", {}).get("require_cvss")))
    return Prepared(exp, store, profile, rules, signals, leak_stats, outs, pool)


def environment(prep: Prepared, seed: int) -> Environment:
    return make_environment(prep.profile, prep.rules, prep.signals, prep.outcomes, prep.pool,
                            seed)


def _r(x: float) -> float:
    return float(round(x, 10))


def evaluate_env(prep: Prepared, env: Environment) -> dict:
    cfg = prep.exp.cfg
    k_max = int(cfg["budget_K"])
    alphas = [float(a) for a in cfg.get("alphas", [0.5, 0.9])]
    worlds = sample_worlds(env.true.p, env.true.entry_weights, int(cfg["mc"]["M_eval"]),
                           stream(env.seed, "eval"))
    prop = Propagator(env.true.graph, worlds)
    r0, se = prop.risk()
    rec = {"seed": env.seed, "meta": env.meta, "R0": _r(r0), "R0_se": _r(se)}
    if r0 <= 2 * se or r0 <= 0:
        rec["excluded"] = "R(G*) <= 2 x MC standard error"
        return rec
    rec["methods"] = {}
    for name in cfg["methods"]:
        rng = stream(env.seed, NEEDS_RNG[name]) if name in NEEDS_RNG else None
        ranking = METHODS[name](env.observed, rng)  # observed view only
        det = rr_curve_detail(prop, ranking, k_max, set(env.on_path))
        curve = det["curve"]
        top = ranking[:k_max]
        rec["methods"][name] = {
            "rr_curve": [_r(x) for x in curve],
            "rr_se": {str(k): _r(det["se"][k - 1]) for k in REPORT_K if k <= k_max},
            "aurrc": _r(aurrc(curve)),
            "aurrc_se": _r(det["aurrc_se"]),
            "k_alpha": {str(a): k_alpha(curve, a) for a in alphas},
            "on_path_in_top_k": {str(k): sum(i in env.on_path for i in top[:k]) for k in REPORT_K},
        }
    return rec


def summarize(results: dict) -> list[dict]:
    cfg_methods = results["config"]["methods"]
    k_max = results["config"]["budget_K"]
    envs = [e for e in results["environments"] if "methods" in e]
    rows = []
    for m in cfg_methods:
        a = np.array([e["methods"][m]["aurrc"] for e in envs])
        row = {"method": m, "n_envs": len(envs),
               "aurrc_mean": _r(float(a.mean())) if len(a) else None,
               "aurrc_sd": _r(float(a.std(ddof=1))) if len(a) > 1 else None,
               # mean per-environment Monte Carlo SE; compare with aurrc_sd (between envs)
               "aurrc_mc_se_mean": _r(float(np.mean([e["methods"][m]["aurrc_se"] for e in envs])))
               if envs else None}
        for k in REPORT_K:
            if k <= k_max:
                v = [e["methods"][m]["rr_curve"][k - 1] for e in envs]
                row[f"rr@{k}_mean"] = _r(float(np.mean(v))) if v else None
        for alpha in results["config"]["alphas"]:
            vals = [e["methods"][m]["k_alpha"][str(alpha)] for e in envs]
            med = km_median(vals, k_max)
            row[f"k{int(round(alpha * 100))}_km_median"] = med if med is not None else f">{k_max}"
            row[f"k{int(round(alpha * 100))}_censored"] = sum(v is None for v in vals)
        rows.append(row)
    return rows


def _git_commit(cwd: Path) -> dict:
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=cwd, capture_output=True,
                             text=True, check=True).stdout.strip()
        # untracked files count (review m-08): a new module changes the run too
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=cwd,
                               capture_output=True, text=True, check=True).stdout.strip() != ""
        return {"commit": sha, "dirty": dirty}
    except (OSError, subprocess.CalledProcessError):
        return {"commit": None, "dirty": None}


def dumps(obj) -> str:
    return json.dumps(obj, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def run(exp_path: Path, out_root: Path = Path("runs"), log=print) -> Path:
    t_start = time.time()
    exp = load_experiment(exp_path)
    prep = prepare(exp)
    t0 = parse_time(exp.cfg["t0"])
    log(f"[{exp.name}] t0={t0.date()} pool={len(prep.signals)} CVEs "
        f"(L1={len(prep.pool.strata.get('L1', []))}, L2={len(prep.pool.strata.get('L2', []))}), "
        f"seeds={len(exp.seeds())}")
    envs = []
    for seed in exp.seeds():
        env = environment(prep, seed)
        envs.append(evaluate_env(prep, env))
    cfg = {
        "name": exp.name,
        "t0": t0.isoformat(),
        "t1": (t0 + timedelta(days=int(exp.cfg["delta_days"]))).isoformat(),
        "delta_days": int(exp.cfg["delta_days"]),
        "methods": list(exp.cfg["methods"]),
        "budget_K": int(exp.cfg["budget_K"]),
        "M_eval": int(exp.cfg["mc"]["M_eval"]),
        "alphas": [float(a) for a in exp.cfg.get("alphas", [0.5, 0.9])],
        "seeds": exp.cfg["seeds"],
        "profile": prep.profile["name"],
        "truth_model": prep.profile["truth"]["model"],
        "pool_condition": "cvss_present_only" if prep.pool.require_cvss else "all",
    }
    results = {
        "asset_graph_version": asset_graph.__version__,
        "config": cfg,
        "pool": {"sizes": prep.pool.sizes(),
                 "per_draw_prob": {k: _r(v) for k, v in sorted(prep.pool.per_draw_prob.items())},
                 "positives_total": len(prep.outcomes.positives),
                 "positives_in_pool": len(prep.pool.strata.get("L2", [])),
                 "kev_deleted_total": len(prep.outcomes.deleted),
                 "impact_by_stratum": prep.pool.impact_by_stratum()},
        "environments": envs,
    }
    results["summary"] = summarize(results)
    out_dir = Path(out_root) / exp.name
    out_dir.mkdir(parents=True, exist_ok=True)
    text = dumps(results)
    (out_dir / "results.json").write_text(text, encoding="utf-8")
    results_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    with open(out_dir / "summary.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(results["summary"][0].keys()))
        w.writeheader()
        w.writerows(results["summary"])
    repo = Path(asset_graph.__file__).resolve().parents[2]
    manifest = {
        "asset_graph_version": asset_graph.__version__,
        "code": _git_commit(repo),
        "python": platform.python_version(),
        "numpy": np.__version__,
        "experiment": {"file": exp.path.name, "sha256": sha256_file(exp.path)},
        "profile_sha256": sha256_file(exp.rel(exp.cfg["profile"])),
        "rules_sha256": sha256_file(exp.rel(exp.cfg["rules"])),
        "impact_rules_version": IMPACT_RULES_VERSION,
        "data_snapshots": [
            {"id": e.id, "kind": e.kind, "taken_at": e.taken_at.isoformat(), "sha256": e.sha256,
             "url": e.url, "source": e.source}
            for e in sorted(prep.store.used.values(), key=lambda e: e.id)
        ],
        # reaching this point means no LeakageError was raised (review m-08)
        "leakage_checks": {"status": "passed", **prep.leakage},
        "outcome_snapshots": {"kev_t0": prep.outcomes.kev_t0_snapshot,
                              "kev_t1": prep.outcomes.kev_t1_snapshot},
        "results_sha256": results_sha,
    }
    (out_dir / "run_manifest.json").write_text(dumps(manifest), encoding="utf-8")
    timing = {"elapsed_s": round(time.time() - t_start, 2), "platform": platform.platform(),
              "machine": platform.machine(), "argv": sys.argv[1:]}
    (out_dir / "timing.json").write_text(dumps(timing), encoding="utf-8")
    log(f"[{exp.name}] wrote {out_dir} results_sha256={results_sha}")
    return out_dir
