"""Command line: asset-graph fetch | synth | run | sweep | report | label-sample | label-score."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import asset_graph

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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="asset-graph", description=NOTICE)
    p.add_argument("--version", action="version", version=asset_graph.__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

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
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
