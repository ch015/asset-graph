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
    lines.append("")
    lines.append(f"results_sha256: {man['results_sha256']}")
    lines.append(f"code: {man['code']}")
    for s in man["data_snapshots"]:
        lines.append(f"data: {s['id']} sha256={s['sha256'][:16]}…")
    return "\n".join(lines) + "\n"


def _ratio(a: int, b: int) -> str:
    return f"{a}/{b} = {a / b:.3f}" if b else f"{a}/0"


def _fmt(v) -> str:
    if isinstance(v, float):
        return f"{v:.4f}"
    return "-" if v is None else str(v)
