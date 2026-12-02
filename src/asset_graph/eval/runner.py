"""Experiment runner: `asset-graph run experiments/<name>.yaml` (DESIGN.md §9, §12).

Writes into <out>/<name>/:
- results.json      per-environment curves and metrics, summary and statistics
                    (deterministic; hashed)
- summary.csv       per-method summary
- run_manifest.json code, data snapshots, config hashes, results sha256
- timing.json       wall time per method, graph sizes and host info (not hashed)

v0.2 experiment keys (all optional): `noise` (rho_miss, rho_spur, eta_hidden,
eta_false), `variants` (rule-mismatch file), `truth_model` (overrides the
profile), `method_params` (per method keyword arguments), `oracles`
(O-greedy / O-exact with their parameters), `stats` (h1 pair, comparisons),
`pcr` (false skips PCR@k on very large graphs).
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
from asset_graph.eval import stats as st
from asset_graph.eval.metrics import (
    aurrc,
    k_alpha,
    km_median,
    ng_at_k,
    pcr_at_k,
    rr_curve_detail,
    wpr_at_k,
)
from asset_graph.ingest.manifest import parse_time, sha256_file
from asset_graph.model.graph import on_path_instances
from asset_graph.oracle.oracles import o_exact, o_greedy
from asset_graph.prioritize.baselines import METHODS as BASE_METHODS
from asset_graph.prioritize.baselines import NEEDS_RNG as BASE_NEEDS_RNG
from asset_graph.prioritize.baselines import b_combo
from asset_graph.prioritize.graph import GRAPH_METHODS, GRAPH_NEEDS_RNG
from asset_graph.seeds import stream
from asset_graph.signals import SnapshotStore, build
from asset_graph.sim.bitset import Propagator, sample_worlds
from asset_graph.synth.env import Environment, make_environment
from asset_graph.synth.observe import Noise, load_variants
from asset_graph.synth.outcome import Outcomes, outcomes
from asset_graph.synth.pool import Pool, build_pool

REPORT_K = (5, 10, 20)
METHODS = {**BASE_METHODS, **GRAPH_METHODS}
NEEDS_RNG = {**BASE_NEEDS_RNG, **GRAPH_NEEDS_RNG}
ORACLES = ("O-greedy", "O-exact")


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
        raise ValueError(f"{path}: methods not implemented: {unknown}")
    bad_oracles = [o for o in cfg.get("oracles", {}) if o not in ORACLES]
    if bad_oracles:
        raise ValueError(f"{path}: unknown oracles: {bad_oracles}")
    Noise.from_cfg(cfg.get("noise"))  # validates keys and ranges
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
    noise: Noise
    variants: dict | None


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
                      t0.year, require_cvss=bool(exp.cfg.get("pool", {}).get("require_cvss")),
                      uniform=bool(exp.cfg.get("pool", {}).get("uniform")))
    variants = load_variants(exp.rel(exp.cfg["variants"])) if exp.cfg.get("variants") else None
    return Prepared(exp, store, profile, rules, signals, leak_stats, outs, pool,
                    Noise.from_cfg(exp.cfg.get("noise")), variants)


def environment(prep: Prepared, seed: int, noise: Noise | None = None) -> Environment:
    return make_environment(prep.profile, prep.rules, prep.signals, prep.outcomes, prep.pool,
                            seed, noise if noise is not None else getattr(prep, "noise", None),
                            getattr(prep, "variants", None),
                            prep.exp.cfg.get("truth_model"))


def _r(x: float) -> float:
    return float(round(x, 10))


def _score(prop: Propagator, ranking: list[str], env: Environment, k_max: int,
           alphas: list[float], r0: float, r0_se: float, pcr: bool) -> dict:
    det = rr_curve_detail(prop, ranking, k_max, set(env.on_path))
    curve = det["curve"]
    top = ranking[:k_max]
    ks = [k for k in REPORT_K if k <= k_max]
    rec = {
        "rr_curve": [_r(x) for x in curve],
        "rr_se": {str(k): _r(det["se"][k - 1]) for k in ks},
        "aurrc": _r(aurrc(curve)),
        "aurrc_se": _r(det["aurrc_se"]),
        "k_alpha": {str(a): k_alpha(curve, a) for a in alphas},
        "on_path_in_top_k": {str(k): sum(i in env.on_path for i in top[:k]) for k in REPORT_K},
        # §7.4 P@k and WPR@k (eps_MC = 2 x MC standard error of R(G*)), §7.3 PCR@k
        "p_at_k": {str(k): _r(sum(i in env.on_path for i in top[:k]) / k) for k in ks},
        "wpr_at_k": {str(k): _r(v) for k, v in
                     wpr_at_k(curve, r0, 2 * r0_se, ks).items()},
    }
    if pcr:
        rec["pcr_at_k"] = {str(k): (None if v is None else _r(v))
                           for k, v in pcr_at_k(env.true.graph, ranking, ks).items()}
    return rec


def evaluate_env(prep: Prepared, env: Environment, timer: dict | None = None) -> dict:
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
    timer = timer if timer is not None else {}
    params = cfg.get("method_params", {}) or {}
    pcr = bool(cfg.get("pcr", True))
    rec["methods"] = {}
    for name in cfg["methods"]:
        rng = stream(env.seed, NEEDS_RNG[name]) if name in NEEDS_RNG else None
        t = time.perf_counter()
        ranking = METHODS[name](env.observed, rng, **params.get(name, {}))  # observed view only
        timer[name] = timer.get(name, 0.0) + time.perf_counter() - t
        rec["methods"][name] = _score(prop, ranking, env, k_max, alphas, r0, se, pcr)
    oracles = cfg.get("oracles", {}) or {}
    if oracles:
        tie = b_combo(env.observed)
        rec["oracles"] = {}
        if "O-greedy" in oracles:
            t = time.perf_counter()
            ranking = o_greedy(env.true, env.on_path, tie, stream(env.seed, "select"),
                               **(oracles["O-greedy"] or {}))
            timer["O-greedy"] = timer.get("O-greedy", 0.0) + time.perf_counter() - t
            rec["oracles"]["O-greedy"] = _score(prop, ranking, env, k_max, alphas, r0, se, pcr)
        if "O-exact" in oracles:
            t = time.perf_counter()
            ex = o_exact(env.true, env.on_path, tie, stream(env.seed, "select"),
                         **(oracles["O-exact"] or {}))
            timer["O-exact"] = timer.get("O-exact", 0.0) + time.perf_counter() - t
            if "skipped" in ex:
                rec["oracles"]["O-exact"] = {"skipped": ex["skipped"]}
            else:
                rr = {str(k): _r((r0 - prop.risk(set(v))[0]) / r0) for k, v in ex["sets"].items()}
                rec["oracles"]["O-exact"] = {"rr_at_k": rr, "n_candidates": ex["n_candidates"],
                                             "n_sets": ex["n_sets"]}
    return rec


def _method_row(name: str, recs: list[dict], k_max: int, alphas: list[float]) -> dict:
    a = np.array([r["aurrc"] for r in recs])
    row = {"method": name, "n_envs": len(recs),
           "aurrc_mean": _r(float(a.mean())) if len(a) else None,
           "aurrc_sd": _r(float(a.std(ddof=1))) if len(a) > 1 else None,
           # mean per-environment Monte Carlo SE; compare with aurrc_sd (between envs)
           "aurrc_mc_se_mean": _r(float(np.mean([r["aurrc_se"] for r in recs])))
           if recs else None}
    for k in REPORT_K:
        if k <= k_max:
            v = [r["rr_curve"][k - 1] for r in recs]
            row[f"rr@{k}_mean"] = _r(float(np.mean(v))) if v else None
    for alpha in alphas:
        vals = [r["k_alpha"][str(alpha)] for r in recs]
        med = km_median(vals, k_max)
        row[f"k{int(round(alpha * 100))}_km_median"] = med if med is not None else f">{k_max}"
        row[f"k{int(round(alpha * 100))}_censored"] = sum(v is None for v in vals)
    for key, label in (("p_at_k", "P"), ("wpr_at_k", "WPR"), ("pcr_at_k", "PCR")):
        for k in REPORT_K:
            v = [r[key][str(k)] for r in recs if key in r and r[key].get(str(k)) is not None]
            if v:
                row[f"{label}@{k}_mean"] = _r(float(np.mean(v)))
    return row


def summarize(results: dict) -> list[dict]:
    cfg = results["config"]
    k_max = cfg["budget_K"]
    envs = [e for e in results["environments"] if "methods" in e]
    rows = [_method_row(m, [e["methods"][m] for e in envs], k_max, cfg["alphas"])
            for m in cfg["methods"]]
    if envs and "O-greedy" in envs[0].get("oracles", {}):
        rows.append(_method_row("O-greedy", [e["oracles"]["O-greedy"] for e in envs], k_max,
                                cfg["alphas"]))
        if "B-random" in cfg["methods"]:
            for row in rows:
                m = row["method"]
                for k in REPORT_K:
                    if k > k_max:
                        continue
                    src = [e["oracles"]["O-greedy"] if m == "O-greedy" else e["methods"][m]
                           for e in envs]
                    ng = ng_at_k([r["rr_curve"][k - 1] for r in src],
                                 [e["methods"]["B-random"]["rr_curve"][k - 1] for e in envs],
                                 [e["oracles"]["O-greedy"]["rr_curve"][k - 1] for e in envs])
                    row[f"NG@{k}"] = None if ng["ng"] is None else _r(ng["ng"])
                    row[f"NG@{k}_excluded"] = ng["n_excluded"]
    return rows


def oracle_exact_summary(results: dict) -> dict | None:
    """NG_exact@k (k <= 3) over environments where O-exact ran (§7.2)."""
    envs = [e for e in results["environments"] if "methods" in e
            and "rr_at_k" in e.get("oracles", {}).get("O-exact", {})]
    all_envs = [e for e in results["environments"] if "methods" in e
                and "O-exact" in e.get("oracles", {})]
    if not all_envs:
        return None
    out = {"n_envs_run": len(envs), "n_envs_skipped": len(all_envs) - len(envs), "ng_exact": {}}
    if not envs or "B-random" not in results["config"]["methods"]:
        return out
    ks = sorted({int(k) for e in envs for k in e["oracles"]["O-exact"]["rr_at_k"]})
    for m in results["config"]["methods"] + ["O-greedy"]:
        out["ng_exact"][m] = {}
        for k in ks:
            sub = [e for e in envs if str(k) in e["oracles"]["O-exact"]["rr_at_k"]]
            if m == "O-greedy" and "O-greedy" not in sub[0]["oracles"]:
                continue
            src = [e["oracles"]["O-greedy"] if m == "O-greedy" else e["methods"][m] for e in sub]
            ng = ng_at_k([r["rr_curve"][k - 1] for r in src],
                         [e["methods"]["B-random"]["rr_curve"][k - 1] for e in sub],
                         [e["oracles"]["O-exact"]["rr_at_k"][str(k)] for e in sub])
            out["ng_exact"][m][str(k)] = {"ng": None if ng["ng"] is None else _r(ng["ng"]),
                                          "n_used": ng["n_used"]}
    return out


def _metric(e: dict, m: str, metric: str, k: int | None):
    r = e["oracles"][m] if m in ORACLES else e["methods"][m]
    return r["aurrc"] if metric == "aurrc" else r["rr_curve"][k - 1]


def _clean(obj):
    if isinstance(obj, float):
        # strict JSON has no Infinity/NaN; rho* CIs use "inf" for "no crossing"
        return _r(obj) if np.isfinite(obj) else str(obj)
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [_clean(v) for v in obj]
    return obj


def statistics(results: dict, exp_cfg: dict, rng: np.random.Generator) -> dict:
    """Paired comparisons, Δ_filter/Δ_order, H1 and H3 (§2.1, §7.2, §7.7)."""
    cfg = results["config"]
    envs = [e for e in results["environments"] if "methods" in e]
    scfg = exp_cfg.get("stats", {}) or {}
    n_res = int(scfg.get("n_resamples", 10_000))
    out: dict = {"n_envs": len(envs), "label": scfg.get("label", "exploratory")}
    if len(envs) < 3:
        return out
    methods = set(cfg["methods"]) | ({"O-greedy"} if "O-greedy" in envs[0].get("oracles", {})
                                     else set())
    comps = scfg.get("compare")
    if comps is None:
        ref = "B-combo"
        comps = [[m, ref] for m in cfg["methods"] if m != ref and ref in cfg["methods"]]
    out["paired_aurrc"] = {}
    for a, b in comps:
        if a in methods and b in methods:
            out["paired_aurrc"][f"{a} - {b}"] = st.paired_summary(
                [_metric(e, a, "aurrc", None) for e in envs],
                [_metric(e, b, "aurrc", None) for e in envs], rng, n_res)
    if {"G-reach", "B-combo", "G-greedy"} <= methods:
        reach = np.array([_metric(e, "G-reach", "aurrc", None) for e in envs])
        combo = np.array([_metric(e, "B-combo", "aurrc", None) for e in envs])
        greedy = np.array([_metric(e, "G-greedy", "aurrc", None) for e in envs])
        out["decomposition"] = {
            "delta_filter": st.paired_summary(reach, combo, rng, n_res),
            "delta_order": st.paired_summary(greedy, reach, rng, n_res),
            "sum_equals_greedy_minus_combo": _r(float((greedy - combo).mean())),
        }
    h1 = scfg.get("h1")
    if h1 and {h1["a"], h1["b"]} <= methods:
        k = int(h1.get("k", 10))
        res = st.h1_test([_metric(e, h1["a"], "rr", k) for e in envs],
                         [_metric(e, h1["b"], "rr", k) for e in envs],
                         float(h1.get("margin", 0.10)))
        # H3 and H4 are decided by CIs, not p-values: Bonferroni over the 3-hypothesis
        # family bounds Holm from above (conservative, DESIGN.md §2.1)
        res["p_family_adjusted"] = min(1.0, 3 * res["p"])
        res["decision"] = st.decide_h1(res["p_family_adjusted"], res["lb95"], res["margin"])
        res.update({"a": h1["a"], "b": h1["b"], "k": k})
        out["h1"] = res
    cells = {f"{a}{b}{c}": f"G-factor-{a}{b}{c}" for a in (0, 1) for b in (0, 1) for c in (0, 1)}
    if set(cells.values()) <= methods:
        out["h3"] = st.h3_test({k: [_metric(e, m, "aurrc", None) for e in envs]
                                for k, m in cells.items()}, rng)
    return _clean(out)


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


def _size_summary(sizes: list[dict]) -> dict:
    out = {}
    for key in ("instances", "actions", "candidates_observed", "candidates_true"):
        v = np.array([x[key] for x in sizes], dtype=np.float64)
        if len(v):
            out[key] = {"mean": round(float(v.mean()), 1), "max": int(v.max())}
    return out


PREREG_TAG = "prereg-v1"


PREREG_HASHES = Path("docs") / "prereg" / "prereg-v1.sha256"


def require_prereg(exp: Experiment, repo: Path) -> dict | None:
    """A run labelled confirmatory needs a verified pre-registration (DESIGN.md §2.4).

    Checks, in order (review m-02): tag `prereg-v1` exists and is an ancestor of HEAD;
    `git verify-tag` accepts its signature (an unsigned or lightweight tag fails); every
    file listed in docs/prereg/prereg-v1.sha256 still has the registered sha256.
    """
    if (exp.cfg.get("stats") or {}).get("label") != "confirmatory":
        return None
    name = exp.path.name

    def git(*args):
        return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True,
                              check=True)

    try:
        tag = git("rev-list", "-n", "1", PREREG_TAG).stdout.strip()
        git("merge-base", "--is-ancestor", tag, "HEAD")
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError(
            f"{name} is labelled confirmatory, but tag {PREREG_TAG} is missing or not "
            "an ancestor of HEAD; pre-register first (docs/prereg/)") from e
    try:
        git("verify-tag", PREREG_TAG)
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError(
            f"{name}: tag {PREREG_TAG} is not a signed tag that git verify-tag accepts; "
            "DESIGN.md §2.4 requires a signed tag") from e
    hash_file = Path(repo) / PREREG_HASHES
    if not hash_file.exists():
        raise RuntimeError(f"{name}: {PREREG_HASHES} is missing")
    bad = []
    n = 0
    for line in hash_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        n += 1
        f = Path(repo) / rel
        if not f.exists() or sha256_file(f) != digest:
            bad.append(rel)
    if bad:
        raise RuntimeError(f"{name}: pre-registered files changed since the tag: {bad}")
    return {"tag": PREREG_TAG, "commit": tag, "hashes_checked": n}


CHECKPOINT_DIR = "checkpoint"


def _checkpoint_header(exp: Experiment) -> dict:
    """What a checkpoint must match to be reused: the experiment file and the code."""
    repo = Path(asset_graph.__file__).resolve().parents[2]
    return {"asset_graph_version": asset_graph.__version__,
            "experiment_sha256": sha256_file(exp.path),
            "code": _git_commit(repo)}


def _open_checkpoint(exp: Experiment, out_dir: Path, resume: bool, log) -> Path:
    """Per-environment checkpoints in <out>/<name>/checkpoint/ (v0.3).

    Every finished environment is written as seed-<seed>.json. With `resume`, the
    environments already there are loaded instead of recomputed; the header must match
    the current experiment file and code commit (a dirty tree never matches), so a
    resumed run gives the same results.json as an uninterrupted one.
    """
    ck = out_dir / CHECKPOINT_DIR
    header = _checkpoint_header(exp)
    head_path = ck / "header.json"
    if resume and head_path.exists():
        old = json.loads(head_path.read_text(encoding="utf-8"))
        if old != header or header["code"].get("dirty") is not False:
            raise RuntimeError(
                f"{ck}: checkpoint does not match this experiment file and code commit "
                f"(or the working tree is dirty); remove the directory to start over")
        log(f"[{exp.name}] resuming from {ck}")
    else:
        if ck.exists():
            for f in ck.glob("seed-*.json"):
                f.unlink()
        ck.mkdir(parents=True, exist_ok=True)
        head_path.write_text(dumps(header), encoding="utf-8")
    return ck


def run(exp_path: Path, out_root: Path = Path("runs"), log=print, resume: bool = False) -> Path:
    t_start = time.time()
    exp = load_experiment(exp_path)
    prereg = require_prereg(exp, Path(asset_graph.__file__).resolve().parents[2])
    out_dir = Path(out_root) / exp.name
    ck = _open_checkpoint(exp, out_dir, resume, log)
    prep = prepare(exp)
    t0 = parse_time(exp.cfg["t0"])
    log(f"[{exp.name}] t0={t0.date()} pool={len(prep.signals)} CVEs "
        f"(L1={len(prep.pool.strata.get('L1', []))}, L2={len(prep.pool.strata.get('L2', []))}), "
        f"seeds={len(exp.seeds())}")
    envs = []
    timer: dict[str, float] = {}
    sizes = []
    t_loop = time.time()
    n_resumed = 0
    for n_done, seed in enumerate(exp.seeds(), start=1):
        ck_file = ck / f"seed-{seed}.json"
        if resume and ck_file.exists():
            saved = json.loads(ck_file.read_text(encoding="utf-8"))
            envs.append(saved["rec"])
            sizes.append(saved["size"])
            for k, v in saved["timer"].items():
                timer[k] = timer.get(k, 0.0) + v
            n_resumed += 1
        else:
            env_timer: dict[str, float] = {}
            t_env = time.perf_counter()
            env = environment(prep, seed)
            env_timer["synth"] = time.perf_counter() - t_env
            rec = evaluate_env(prep, env, env_timer)
            size = {"seed": seed, "instances": env.meta["counts"]["vuln_instances"],
                    "actions": env.meta["graph"]["actions"],
                    "candidates_observed": len(on_path_instances(env.observed.graph)),
                    "candidates_true": len(env.on_path)}
            # write through a JSON round trip so fresh and resumed records are identical
            text = dumps({"rec": rec, "size": size, "timer": env_timer})
            tmp = ck_file.with_suffix(".tmp")
            tmp.write_text(text, encoding="utf-8")
            tmp.replace(ck_file)
            saved = json.loads(text)
            envs.append(saved["rec"])
            sizes.append(saved["size"])
            for k, v in env_timer.items():
                timer[k] = timer.get(k, 0.0) + v
        if n_done % 10 == 0 or n_done == len(exp.seeds()):
            log(f"[{exp.name}] {n_done}/{len(exp.seeds())} environments, "
                f"{time.time() - t_loop:.1f}s")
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
        "truth_model": exp.cfg.get("truth_model") or prep.profile["truth"]["model"],
        "pool_condition": "+".join(
            [c for c, on in (("cvss_present_only", prep.pool.require_cvss),
                             ("uniform", prep.pool.uniform)) if on]) or "all",
        "noise": prep.noise.as_dict(),
        "method_params": exp.cfg.get("method_params") or {},
        "oracles": exp.cfg.get("oracles") or {},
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
    ex = oracle_exact_summary(results)
    if ex is not None:
        results["oracle_exact"] = ex
    t_stats = time.perf_counter()
    results["stats"] = statistics(results, exp.cfg, stream(exp.seeds()[0], "bootstrap"))
    timer["stats"] = time.perf_counter() - t_stats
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
        "variants_sha256": (sha256_file(exp.rel(exp.cfg["variants"]))
                            if exp.cfg.get("variants") else None),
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
        "prereg": prereg,
    }
    (out_dir / "run_manifest.json").write_text(dumps(manifest), encoding="utf-8")
    n_env = max(1, len(envs))
    timing = {"elapsed_s": round(time.time() - t_start, 2), "platform": platform.platform(),
              "machine": platform.machine(), "processor": platform.processor(),
              "python": platform.python_version(), "argv": sys.argv[1:],
              "seconds_total": {k: round(v, 3) for k, v in sorted(timer.items())},
              "seconds_per_env": {k: round(v / n_env, 4) for k, v in sorted(timer.items())
                                  if k != "stats"},
              "graph_sizes": _size_summary(sizes),
              "environments_resumed": n_resumed}
    (out_dir / "timing.json").write_text(dumps(timing), encoding="utf-8")
    log(f"[{exp.name}] wrote {out_dir} results_sha256={results_sha}")
    return out_dir


def sweep(exp_path: Path, out_root: Path = Path("runs"), log=print) -> Path:
    """E3-style sweep (DESIGN.md §7.5): one noise parameter over a grid, same seeds.

    The experiment's `sweep` block names the parameter (`param`, e.g. rho_miss),
    the grid (`values`) and the two methods compared (`a`, `b`, default G-greedy
    and B-combo). For every environment seed and grid value the environment is
    regenerated with only that parameter changed (paired across the grid), and
    D(rho) = mean_i AURRC(a) - AURRC(b), rho* and its bootstrap CI are computed.
    Writes sweep.json (hashed), run_manifest.json and timing.json.
    """
    t_start = time.time()
    exp = load_experiment(exp_path)
    prereg = require_prereg(exp, Path(asset_graph.__file__).resolve().parents[2])
    sw = exp.cfg["sweep"]
    param = sw["param"]
    values = [float(v) for v in sw["values"]]
    a, b = sw.get("a", "G-greedy"), sw.get("b", "B-combo")
    prep = prepare(exp)
    sub_cfg = {**exp.cfg, "methods": [a, b], "oracles": {}, "pcr": False}
    sub = Prepared(Experiment(exp.path, sub_cfg), prep.store, prep.profile, prep.rules,
                   prep.signals, prep.leakage, prep.outcomes, prep.pool, prep.noise,
                   prep.variants)
    base = prep.noise.as_dict()
    seeds = exp.seeds()
    table: dict[str, list] = {}
    timer: dict[str, float] = {}
    for v in values:
        noise = Noise.from_cfg({**base, param: v})
        rows = []
        for seed in seeds:
            rec = evaluate_env(sub, environment(sub, seed, noise), timer)
            rows.append(None if "excluded" in rec else
                        [rec["methods"][a]["aurrc"], rec["methods"][b]["aurrc"]])
        table[str(v)] = rows
        log(f"[{exp.name}] {param}={v}: done, {time.time() - t_start:.1f}s")
    keep = [i for i in range(len(seeds)) if all(table[str(v)][i] is not None for v in values)]
    diffs = np.array([[table[str(v)][i][0] - table[str(v)][i][1] for v in values]
                      for i in keep])
    h4 = st.h4_test(values, diffs, stream(seeds[0], "bootstrap"),
                    int(sw.get("n_boot", 2000))) if len(keep) >= 3 else None
    result = {"asset_graph_version": asset_graph.__version__, "name": exp.name,
              "param": param, "values": values, "a": a, "b": b, "seeds": exp.cfg["seeds"],
              "noise_base": base, "truth_model": sub_cfg.get("truth_model")
              or prep.profile["truth"]["model"], "profile": prep.profile["name"],
              "label": (exp.cfg.get("stats") or {}).get("label", "exploratory"),
              "n_envs_used": len(keep), "n_envs_excluded": len(seeds) - len(keep),
              "aurrc": table, "h4": _clean(h4) if h4 else None}
    out_dir = Path(out_root) / exp.name
    out_dir.mkdir(parents=True, exist_ok=True)
    text = dumps(result)
    (out_dir / "sweep.json").write_text(text, encoding="utf-8")
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    repo = Path(asset_graph.__file__).resolve().parents[2]
    manifest = {"asset_graph_version": asset_graph.__version__, "code": _git_commit(repo),
                "experiment": {"file": exp.path.name, "sha256": sha256_file(exp.path)},
                "profile_sha256": sha256_file(exp.rel(exp.cfg["profile"])),
                "rules_sha256": sha256_file(exp.rel(exp.cfg["rules"])),
                "variants_sha256": (sha256_file(exp.rel(exp.cfg["variants"]))
                                    if exp.cfg.get("variants") else None),
                "leakage_checks": {"status": "passed", **prep.leakage},
                "sweep_sha256": sha, "prereg": prereg}
    (out_dir / "run_manifest.json").write_text(dumps(manifest), encoding="utf-8")
    timing = {"elapsed_s": round(time.time() - t_start, 2), "platform": platform.platform(),
              "seconds_total": {k: round(t, 3) for k, t in sorted(timer.items())}}
    (out_dir / "timing.json").write_text(dumps(timing), encoding="utf-8")
    log(f"[{exp.name}] wrote {out_dir} sweep_sha256={sha}")
    if h4:
        log(f"[{exp.name}] D({param}) = {[round(x, 4) for x in h4['D']]}; rho* = "
            f"{h4['rho_star']} CI95 {h4['ci95']} -> rule outcome: {h4['decision']}")
    return out_dir
