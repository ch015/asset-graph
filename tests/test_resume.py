"""Checkpoint and resume of long experiment runs (v0.3)."""

from __future__ import annotations

import json

import pytest

from asset_graph.eval import runner
from test_end_to_end import _small_experiment

CLEAN = {"commit": "0" * 40, "dirty": False}


def _quiet(*_):
    return None


def test_resume_after_interruption_gives_same_results(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "_git_commit", lambda cwd: CLEAN)
    exp = _small_experiment(tmp_path)
    full = runner.run(exp, tmp_path / "full", log=_quiet)

    real = runner.evaluate_env
    calls = {"n": 0}

    def crash_on_third(prep, env, timer=None):
        calls["n"] += 1
        if calls["n"] == 3:
            raise KeyboardInterrupt
        return real(prep, env, timer)

    monkeypatch.setattr(runner, "evaluate_env", crash_on_third)
    with pytest.raises(KeyboardInterrupt):
        runner.run(exp, tmp_path / "part", log=_quiet)
    ck = tmp_path / "part" / runner.load_experiment(exp).name / runner.CHECKPOINT_DIR
    assert sorted(p.name for p in ck.glob("seed-*.json")) == ["seed-0.json", "seed-1.json"]

    monkeypatch.setattr(runner, "evaluate_env", real)
    calls["n"] = 0
    resumed = runner.run(exp, tmp_path / "part", log=_quiet, resume=True)
    assert (resumed / "results.json").read_bytes() == (full / "results.json").read_bytes()
    timing = json.loads((resumed / "timing.json").read_text())
    assert timing["environments_resumed"] == 2


def test_resume_refuses_other_code_or_dirty_tree(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "_git_commit", lambda cwd: CLEAN)
    exp = _small_experiment(tmp_path)
    runner.run(exp, tmp_path / "r", log=_quiet)
    monkeypatch.setattr(runner, "_git_commit", lambda cwd: {"commit": "1" * 40, "dirty": False})
    with pytest.raises(RuntimeError, match="checkpoint does not match"):
        runner.run(exp, tmp_path / "r", log=_quiet, resume=True)
    monkeypatch.setattr(runner, "_git_commit", lambda cwd: {**CLEAN, "dirty": True})
    with pytest.raises(RuntimeError, match="checkpoint does not match"):
        runner.run(exp, tmp_path / "r", log=_quiet, resume=True)


def test_run_without_resume_discards_old_checkpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "_git_commit", lambda cwd: CLEAN)
    exp = _small_experiment(tmp_path)
    out = runner.run(exp, tmp_path / "r", log=_quiet)
    stale = out / runner.CHECKPOINT_DIR / "seed-99.json"
    stale.write_text("{}", encoding="utf-8")
    runner.run(exp, tmp_path / "r", log=_quiet)
    assert not stale.exists()
