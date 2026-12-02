"""Markdown report escaping (v0.3 implementation review m-05)."""

from __future__ import annotations

import json

import triage_fixtures as fx
from asset_graph.triage import build, output

QUIET = {"log": lambda *a: None}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p

# ----------------------------------------------------------------------------- m-05

def test_markdown_report_escapes_html_from_inputs(tmp_path):
    f = fx.write_all(tmp_path / "in")
    r = build.run_triage(build.Inputs(scans=[f["httpd"]]), tmp_path / "nf", offline=True,
                         **QUIET)
    evil = "<img src=x onerror=alert(1)>"
    r["items"][0]["package"] = evil
    r["items"][0]["image"] = "a`b" + evil
    r["fix_groups"][0]["package"] = evil
    r["warnings"].append(evil)
    md = output.render_md(r)
    assert "<img" not in md and "&lt;img" in md

