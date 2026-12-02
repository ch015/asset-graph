"""Exit-code contract: 1 only for --fail-on (v0.3 implementation review M-06)."""

from __future__ import annotations

import triage_fixtures as fx
from asset_graph import cli
from asset_graph.cli import main
from asset_graph.triage import build, feeds


def _base(tmp_path):
    f = fx.write_all(tmp_path / "in")
    return ["triage", "--scan", str(f["httpd"]), "--offline", "--quiet",
            "--feeds-dir", str(tmp_path / "nofeeds")]


def test_unknown_format_is_a_usage_error_before_any_work(tmp_path, monkeypatch, capsys):
    called = []
    monkeypatch.setattr(feeds, "update", lambda *a, **k: called.append("update"))
    monkeypatch.setattr(build, "run_triage", lambda *a, **k: called.append("run"))
    argv = _base(tmp_path) + ["--out", str(tmp_path / "o"), "--format", "md,pdf"]
    argv.remove("--offline")
    rc = main(argv + ["--update-feeds"])
    assert rc == 2
    assert called == []
    assert "pdf" in capsys.readouterr().err


def test_out_path_that_is_a_file_is_an_input_error(tmp_path, capsys):
    (tmp_path / "afile").write_text("x", encoding="utf-8")
    rc = main(_base(tmp_path) + ["--out", str(tmp_path / "afile")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "afile" in err


def test_unexpected_exception_is_an_internal_error_not_1(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr(build, "run_triage", boom)
    rc = main(_base(tmp_path) + ["--out", str(tmp_path / "o")])
    assert rc == cli.EXIT_INTERNAL == 4
    assert "internal error" in capsys.readouterr().err


def test_corrupt_feeds_lock_is_a_feed_error(tmp_path):
    fd = fx.feeds_dir(tmp_path / "feeds")
    (fd / "feeds.lock.json").write_text("{not json", encoding="utf-8")
    argv = _base(tmp_path) + ["--out", str(tmp_path / "o")]
    argv[argv.index("--feeds-dir") + 1] = str(fd)
    argv.remove("--offline")
    assert main(argv) == 3


def test_kubernetes_object_without_a_name_is_an_input_error(tmp_path):
    import json
    p = tmp_path / "k.json"
    p.write_text(json.dumps({"kind": "List", "items": [
        {"kind": "Deployment", "metadata": {"namespace": "x"}, "spec": {}}]}), encoding="utf-8")
    argv = _base(tmp_path) + ["--out", str(tmp_path / "o"), "--k8s", str(p)]
    assert main(argv) == 2
