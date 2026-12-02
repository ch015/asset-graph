"""Command line.

Triage (use on your own environment): triage | feeds | collect-k8s | context-template.
Research (synthetic benchmark): fetch | synth | run | sweep | report | label-sample |
label-score.

Exit codes: 0 success; 1 a `triage --fail-on` condition matched; 2 bad input or usage
(including files that cannot be read or written); 3 a data feed could not be downloaded or
verified; 4 internal error (a bug: please report it with the printed traceback).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

import asset_graph

EXIT_FAIL_ON, EXIT_INPUT, EXIT_FEED, EXIT_INTERNAL = 1, 2, 3, 4
FORMATS = ("md", "html", "json", "csv", "graphml")

NOTICE = (
    "Use on real environments only if you own them or have explicit permission. "
    "This tool models attack paths for defensive prioritization and contains no exploit code."
)


def _fetch(args) -> int:
    from asset_graph.ingest.manifest import fetch, load_manifest

    manifest = load_manifest(Path(args.manifest))
    data_dir = Path(args.data_dir) if args.data_dir else Path(args.manifest).parent / "raw"
    fetch(manifest, data_dir, kinds=args.kind or None)
    return 0


def _synth(args) -> int:
    from asset_graph.eval.runner import environment, load_experiment, prepare

    prep = prepare(load_experiment(Path(args.experiment)))
    env = environment(prep, int(args.seed))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{env.meta['profile']}-seed{env.seed}"
    (out / f"{stem}.world.json").write_text(
        json.dumps(env.world.to_json(), sort_keys=True, indent=1) + "\n", encoding="utf-8")
    (out / f"{stem}.meta.json").write_text(
        json.dumps(env.meta, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out / stem}.world.json and .meta.json "
          f"(instances={env.meta['counts']['vuln_instances']}, f_on={env.meta['f_on']:.3f})")
    return 0


def _run(args) -> int:
    from asset_graph.eval.report import render
    from asset_graph.eval.runner import run

    out_dir = run(Path(args.experiment), Path(args.out), resume=args.resume)
    print()
    print(render(out_dir), end="")
    return 0


def _sweep(args) -> int:
    from asset_graph.eval.runner import sweep

    sweep(Path(args.experiment), Path(args.out))
    return 0


def _label_sample(args) -> int:
    from asset_graph.eval.runner import load_experiment, prepare
    from asset_graph.labeling import draw_sample, write_forms

    prep = prepare(load_experiment(Path(args.experiment)))
    sample = draw_sample(prep.signals, int(args.per_type), int(args.seed))
    write_forms(prep.signals, sample, Path(args.out))
    print(f"wrote {len(sample)} samples to {args.out} (give raters labeling-form.csv only)")
    return 0


def _label_score(args) -> int:
    from asset_graph.labeling import score

    print(json.dumps(score(Path(args.key), Path(args.rater_a), Path(args.rater_b)),
                     indent=1, sort_keys=True))
    return 0


def _report(args) -> int:
    from asset_graph.eval.report import render

    print(render(Path(args.run_dir)), end="")
    return 0


FAIL_ON = ("none", "any", "on-path", "kev", "kev-on-path", "cut-set")


def _fails(result: dict, cond: str) -> int:
    items = result["items"]
    test = {"none": lambda i: False, "any": lambda i: True,
            "on-path": lambda i: i["on_path"], "kev": lambda i: i["kev"],
            "kev-on-path": lambda i: i["kev"] and i["on_path"],
            "cut-set": lambda i: i["in_cut_set"]}[cond]
    return sum(1 for i in items if test(i))


def _triage(args) -> int:
    from asset_graph.triage import InputError, build, feeds, output

    formats = {x.strip() for x in args.format.split(",") if x.strip()}
    bad = formats - set(FORMATS)
    if bad or not formats:
        raise InputError(f"--format: unknown {sorted(bad)}; use a comma list of "
                         f"{', '.join(FORMATS)}")
    out = Path(args.out)
    if out.exists() and not out.is_dir():
        raise InputError(f"--out {out}: exists and is not a directory")
    inp = build.Inputs(scans=[Path(x) for x in args.scan], k8s=[Path(x) for x in args.k8s],
                       context=Path(args.context) if args.context else None,
                       aws_iam=Path(args.aws_iam) if args.aws_iam else None)
    feeds_dir = Path(args.feeds_dir) if args.feeds_dir else feeds.default_dir()
    log = (lambda *a, **k: None) if args.quiet else (
        lambda *a, **k: print(*a, file=sys.stderr, **k))
    if args.update_feeds and not args.offline:
        feeds.update(feeds_dir, log=log)
    result = build.run_triage(inp, feeds_dir, args.offline, args.method, args.seed, log,
                              paths=None if args.paths < 0 else args.paths)
    written = output.write_all(result, out, formats)
    feeds.copy_lock(feeds_dir, out)
    c = result["counts"]
    print(f"ranked {c['findings_cve']} vulnerability instances ({c['cves']} CVEs) on "
          f"{c['workloads']} workloads; {c['on_path_instances']} on a path to a crown jewel; "
          f"cut set {len(result['cut_set'])}; {result['timing_s']['total']:.1f}s")
    for w in result["warnings"]:
        print(f"warning: {w}", file=sys.stderr)
    for it in result["items"][:args.show]:
        print(f"{it['rank']:>4}  {it['cve']:<16} {it['package'][:28]:<28} "
              f"{'KEV ' if it['kev'] else '    '}{'PATH ' if it['on_path'] else '     '}"
              f"hops={'-' if it['hops'] is None else it['hops']:<3} {it['workload']}")
    print("wrote " + ", ".join(str(p) for p in written))
    n = _fails(result, args.fail_on)
    if n:
        print(f"--fail-on {args.fail_on}: {n} matching instance(s)", file=sys.stderr)
        return EXIT_FAIL_ON
    return 0


def _feeds(args) -> int:
    from asset_graph.triage import feeds

    d = Path(args.feeds_dir) if args.feeds_dir else feeds.default_dir()
    if args.action == "update":
        feeds.update(d, cve_bulk=args.cve_bulk)
    else:
        lock = feeds.read_lock(d)
        print(json.dumps(lock, indent=1, sort_keys=True))
    return 0


def _collect_k8s(args) -> int:
    from asset_graph.triage.collect import collect

    rep = collect(Path(args.out), args.kubeconfig, args.context, args.kubectl)
    print(f"wrote {args.out} (server {rep.get('server_version')})")
    return 0


def _context_template(args) -> int:
    from asset_graph.triage.template import template

    print(template([Path(x) for x in args.scan], [Path(x) for x in args.k8s]), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="asset-graph", description=NOTICE,
        epilog="exit codes: 0 ok, 1 --fail-on matched, 2 bad input/usage, 3 data feed error, "
               "4 internal error")
    p.add_argument("--version", action="version", version=asset_graph.__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser(
        "triage", help="rank your vulnerabilities by attack paths (your own data)",
        description="Rank the vulnerabilities in your scans by the attack paths your "
                    "inventory allows, and write reports. " + NOTICE)
    t.add_argument("--scan", action="extend", nargs="+", default=[], required=True,
                   metavar="FILE",
                   help="Grype JSON, Trivy JSON, CycloneDX JSON or SPDX 2.x JSON, one per "
                        "image (several files or a shell glob after one --scan, or repeat it)")
    t.add_argument("--k8s", action="extend", nargs="+", default=[], metavar="FILE",
                   help="`kubectl get ... -o json` output or `asset-graph collect-k8s` output")
    t.add_argument("--context", metavar="FILE",
                   help="context YAML: crown jewels, exposure, zones (see README)")
    t.add_argument("--aws-iam", metavar="FILE",
                   help="`aws iam get-account-authorization-details` output (optional)")
    t.add_argument("--method", default="G-exposure-hop",
                   help="prioritization method (default G-exposure-hop; any research method)")
    t.add_argument("--seed", type=int, default=0, help="seed for randomized methods")
    t.add_argument("--out", default="asset-graph-report", help="output directory")
    t.add_argument("--format", default="md,html,json,csv,graphml",
                   help="comma list of md, html, json, csv, graphml")
    t.add_argument("--feeds-dir", help="feeds directory (default ~/.cache/asset-graph/feeds)")
    t.add_argument("--update-feeds", action="store_true",
                   help="download current KEV/EPSS first (network)")
    t.add_argument("--offline", action="store_true",
                   help="no network: use cached feeds if present, else scanner values only")
    t.add_argument("--fail-on", default="none", choices=FAIL_ON,
                   help="exit 1 if any ranked instance matches (for CI)")
    t.add_argument("--paths", type=int, default=500,
                   help="write the attack path for the top N items (default 500; -1 = all)")
    t.add_argument("--show", type=int, default=10, help="rows to print (default 10)")
    t.add_argument("--quiet", action="store_true", help="no progress messages on stderr")
    t.set_defaults(func=_triage)

    fe = sub.add_parser("feeds", help="download or show the KEV/EPSS/CVE data used by triage")
    fe.add_argument("action", choices=["update", "show"])
    fe.add_argument("--feeds-dir", help="default ~/.cache/asset-graph/feeds")
    fe.add_argument("--cve-bulk", action="store_true",
                    help="also download the full cvelistV5 daily archive (~0.7 GB)")
    fe.set_defaults(func=_feeds)

    ck = sub.add_parser("collect-k8s",
                        help="read-only `kubectl get` of the objects triage uses (no Secrets)")
    ck.add_argument("--out", required=True)
    ck.add_argument("--kubeconfig")
    ck.add_argument("--context", help="kubeconfig context to use")
    ck.add_argument("--kubectl", default="kubectl", help="kubectl executable")
    ck.set_defaults(func=_collect_k8s)

    ct = sub.add_parser("context-template",
                        help="print a starter context YAML listing the workloads found")
    ct.add_argument("--scan", action="extend", nargs="+", default=[], metavar="FILE",
                    help="scan or SBOM files (as for triage)")
    ct.add_argument("--k8s", action="extend", nargs="+", default=[], metavar="FILE",
                    help="Kubernetes object files (as for triage)")
    ct.set_defaults(func=_context_template)

    f = sub.add_parser("fetch", help="download data snapshots listed in a manifest (network)")
    f.add_argument("--manifest", required=True)
    f.add_argument("--data-dir", help="default: <manifest dir>/raw")
    f.add_argument("--kind", action="append", choices=["kev", "epss", "cve5"])
    f.set_defaults(func=_fetch)

    s = sub.add_parser("synth", help="generate one synthetic environment")
    s.add_argument("--experiment", required=True, help="experiment YAML (data, profile, rules)")
    s.add_argument("--seed", required=True, type=int)
    s.add_argument("--out", default="envs")
    s.set_defaults(func=_synth)

    r = sub.add_parser("run", help="run an experiment and print the report")
    r.add_argument("experiment")
    r.add_argument("--out", default="runs")
    r.add_argument("--resume", action="store_true",
                   help="reuse finished environments from <out>/<name>/checkpoint/ "
                        "(same experiment file and clean commit only)")
    r.set_defaults(func=_run)

    sw = sub.add_parser("sweep", help="run a noise sweep (rho*, DESIGN.md §7.5)")
    sw.add_argument("experiment")
    sw.add_argument("--out", default="runs")
    sw.set_defaults(func=_sweep)

    ls = sub.add_parser("label-sample", help="draw the impact-type labeling sample (§6.3)")
    ls.add_argument("--experiment", required=True)
    ls.add_argument("--per-type", default=50, type=int)
    ls.add_argument("--seed", default=0, type=int)
    ls.add_argument("--out", default="runs/labeling")
    ls.set_defaults(func=_label_sample)

    lsc = sub.add_parser("label-score", help="score two filled labeling forms")
    lsc.add_argument("--key", required=True)
    lsc.add_argument("--rater-a", required=True)
    lsc.add_argument("--rater-b", required=True)
    lsc.set_defaults(func=_label_score)

    rp = sub.add_parser("report", help="print the report of a run directory")
    rp.add_argument("run_dir")
    rp.set_defaults(func=_report)
    return p


def main(argv: list[str] | None = None) -> int:
    from asset_graph.triage import FeedError, InputError

    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except InputError as e:
        print(f"asset-graph: input error: {e}", file=sys.stderr)
        return EXIT_INPUT
    except FeedError as e:
        print(f"asset-graph: data feed error: {e}", file=sys.stderr)
        return EXIT_FEED
    except OSError as e:  # unreadable input, unwritable output, disk full
        print(f"asset-graph: input error: {e}", file=sys.stderr)
        return EXIT_INPUT
    except Exception as e:  # noqa: BLE001 - never let a bug look like --fail-on (exit 1)
        traceback.print_exc(file=sys.stderr)
        print(f"asset-graph: internal error ({type(e).__name__}: {e}); please report it",
              file=sys.stderr)
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
