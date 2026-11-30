"""Plain-text report of a run directory (`asset-graph report runs/<name>`)."""

from __future__ import annotations

import json
from pathlib import Path

HEADER = (
    "Synthetic truth graph results (합성 진리 그래프 기준). These numbers describe synthetic\n"
    "environments only and are not risk estimates for any real organization."
)


def render(run_dir: Path) -> str:
    run_dir = Path(run_dir)
    res = json.loads((run_dir / "results.json").read_text(encoding="utf-8"))
    man = json.loads((run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    cfg = res["config"]
    envs = res["environments"]
    used = [e for e in envs if "methods" in e]
    lines = [HEADER, ""]
    lines.append(f"run: {cfg['name']}  profile={cfg['profile']}  truth={cfg['truth_model']}  "
                 f"t0={cfg['t0'][:10]}  delta={cfg['delta_days']}d")
    lines.append(f"environments: {len(used)} used / {len(envs)} generated "
                 f"(excluded: {len(envs) - len(used)})  "
                 f"K={cfg['budget_K']}  M_eval={cfg['M_eval']}")
    if used:
        def mean(key):
            return sum(e["meta"][key] for e in used) / len(used)
        n_inst = sum(e["meta"]["counts"]["vuln_instances"] for e in used) / len(used)
        lines.append(f"mean f_on={mean('f_on'):.3f}  share_L1={mean('share_L1'):.3f}  "
                     f"share_L2={mean('share_L2'):.3f}  "
                     f"cvss_missing={mean('cvss_missing_share'):.3f}  instances/env={n_inst:.0f}")
        # review M-03: pooled over environments
        r = [e["meta"]["on_path_rate"] for e in used]
        n_p, n_m = sum(x["n_present"] for x in r), sum(x["n_missing"] for x in r)
        on_p = sum(x["on_path_cvss_present"] for x in r)
        on_m = sum(x["on_path_cvss_missing"] for x in r)
        lines.append(
            f"on-path rate: CVSS present {_ratio(on_p, n_p)}, CVSS missing {_ratio(on_m, n_m)}; "
            f"on-path instances with CVSS {_ratio(on_p, on_p + on_m)}")
    p = res["pool"]
    lines.append(f"pool: {sum(p['sizes'].values())} CVEs, positives in pool "
                 f"{p['positives_in_pool']}/{p['positives_total']}, KEV deletions "
                 f"{p['kev_deleted_total']}  condition={cfg.get('pool_condition', 'all')}")
    ibs = p.get("impact_by_stratum")
    if ibs:
        for k, label in (("L1", "L1 (KEV)"), ("L2", "L2 (later KEV)")):
            total = sum(ibs[k].values())
            parts = ", ".join(f"{t} {n}" for t, n in sorted(ibs[k].items(), key=lambda x: -x[1]))
            lines.append(f"impact types {label}: n={total}: {parts}")
    lines.append("")
    rows = res["summary"]
    first = ["method", "aurrc_mean", "aurrc_sd"]
    rr = sorted((c for c in rows[0] if c.startswith("rr@")), key=lambda c: int(c[3:].split("_")[0]))
    cols = first + rr + sorted(c for c in rows[0] if c.startswith("k"))
    width = {c: max(len(c), *(len(_fmt(r[c])) for r in rows)) for c in cols}
    lines.append("  ".join(c.ljust(width[c]) for c in cols))
    for r in rows:
        lines.append("  ".join(_fmt(r[c]).ljust(width[c]) for c in cols))
    extra = [c for c in rows[0] if c.split("@")[0] in ("P", "WPR", "PCR", "NG")
             and not c.endswith("_excluded")]
    if extra:
        lines.append("")
        lines.append("graph-path metrics (P@k on-path precision, WPR@k wasted patches, "
                     "PCR@k cut entry-target pairs, NG@k vs O-greedy):")
        cols = ["method"] + sorted(extra, key=lambda c: (c.split("@")[0], int(
            c.split("@")[1].split("_")[0])))
        width = {c: max(len(c), *(len(_fmt(r.get(c))) for r in rows)) for c in cols}
        lines.append("  ".join(c.ljust(width[c]) for c in cols))
        for r in rows:
            lines.append("  ".join(_fmt(r.get(c)).ljust(width[c]) for c in cols))
    ex = res.get("oracle_exact")
    if ex:
        lines.append("")
        lines.append(f"O-exact: ran on {ex['n_envs_run']} environments, skipped "
                     f"{ex['n_envs_skipped']}")
        for m in ("B-combo", "G-reach", "G-greedy", "O-greedy"):
            if m in ex.get("ng_exact", {}):
                parts = ", ".join(f"NG_exact@{k}={_fmt(v['ng'])} (n={v['n_used']})"
                                  for k, v in sorted(ex["ng_exact"][m].items()))
                lines.append(f"  {m}: {parts}")
    lines += _stats_lines(res.get("stats") or {})
    lines.append("")
    lines.append(f"results_sha256: {man['results_sha256']}")
    lines.append(f"code: {man['code']}")
    for s in man["data_snapshots"]:
        lines.append(f"data: {s['id']} sha256={s['sha256'][:16]}…")
    return "\n".join(lines) + "\n"


def _ci(x) -> str:
    def one(v):
        return f"{v:.4f}" if isinstance(v, int | float) else str(v)
    return f"[{one(x[0])}, {one(x[1])}]"


def _stats_lines(stats: dict) -> list[str]:
    if not stats or "paired_aurrc" not in stats:
        return []
    label = stats.get("label", "exploratory")
    out = ["", f"statistics ({label}, environments={stats['n_envs']}):"]
    if label != "confirmatory":
        out.append("  H1/H3-form rules below are applied to this run's data for reference; they "
                   "are not the pre-registered confirmatory tests (DESIGN.md §2).")
    dec = stats.get("decomposition")
    if dec:
        out.append(f"  delta_filter (G-reach - B-combo, AURRC): HL {dec['delta_filter']['hl']:.4f} "
                   f"BCa95 {_ci(dec['delta_filter']['bca95'])}")
        out.append(f"  delta_order (G-greedy - G-reach, AURRC): HL {dec['delta_order']['hl']:.4f} "
                   f"BCa95 {_ci(dec['delta_order']['bca95'])}")
    h1 = stats.get("h1")
    if h1:
        out.append(f"  H1-form test {h1['a']} - {h1['b']} at k={h1['k']}, margin {h1['margin']}: "
                   f"HL {h1['hl']:.4f}, one-sided LB95 {h1['lb95']:.4f}, Wilcoxon p {h1['p']:.3g}"
                   f" (x3 family {h1['p_family_adjusted']:.3g}) -> rule outcome: {h1['decision']}")
        out.append(f"    sd of d {h1['sd']:.4f}; N for 80% power at this HL: "
                   f"{h1['n_required_power80'] or 'none (HL <= margin)'}")
    h3 = stats.get("h3")
    if h3:
        eff = ", ".join(f"{k} {h3[k]['mean']:.4f} {_ci(h3[k]['ci95'])}"
                        for k in ("ME_reach", "ME_privesc", "ME_hop", "IE_reach_privesc"))
        out.append(f"  H3-form factor effects (AURRC): {eff} -> rule outcome: {h3['decision']}")
    out.append("  paired AURRC differences (HL, BCa95, Cliff's delta):")
    for k, v in stats["paired_aurrc"].items():
        note = " (percentile CI)" if "ci_method" in v else ""
        out.append(f"    {k}: {v['hl']:.4f} {_ci(v['bca95'])}{note} delta={v['cliffs_delta']:.3f}")
    return out


def _ratio(a: int, b: int) -> str:
    return f"{a}/{b} = {a / b:.3f}" if b else f"{a}/0"


def _fmt(v) -> str:
    if isinstance(v, float):
        return f"{v:.4f}"
    return "-" if v is None else str(v)
