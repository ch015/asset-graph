"""Read-only Kubernetes collection (v0.3 implementation review m-07, m-08)."""

from __future__ import annotations

import json

import pytest

from asset_graph.triage import collect

QUIET = {"log": lambda *a: None}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p

# ----------------------------------------------------------------------------- m-07, m-08

def test_collector_drops_plain_env_values_and_last_applied(tmp_path, monkeypatch):
    class P:
        def __init__(self, out="", rc=0, err=""):
            self.stdout, self.returncode, self.stderr = out, rc, err

    pod = {"kind": "Pod", "metadata": {"name": "a", "namespace": "n", "annotations": {
        "kubectl.kubernetes.io/last-applied-configuration": '{"env":"PASSWORD=hunter2"}',
        "keep": "yes"}, "managedFields": [{"manager": "kubectl"}]},
        "spec": {"containers": [{"name": "c", "image": "x", "env": [
            {"name": "PASSWORD", "value": "hunter2"},
            {"name": "FROM_SECRET", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]}]}}

    def fake_run(argv, capture_output, text, timeout, check):
        if "version" in argv:
            return P("{}")
        res = argv[argv.index("get") + 1]
        return P(json.dumps({"items": [pod] if res == "pods" else []}))

    monkeypatch.setattr(collect.subprocess, "run", fake_run)
    monkeypatch.setattr(collect.shutil, "which", lambda x: "/usr/bin/kubectl")
    collect.collect(tmp_path / "c.json", log=lambda *a: None)
    text = (tmp_path / "c.json").read_text()
    assert "hunter2" not in text and "managedFields" not in text
    doc = json.loads(text)
    env = doc["items"][0]["spec"]["containers"][0]["env"]
    assert env[0] == {"name": "PASSWORD", "value": collect.REDACTED}
    assert env[1]["valueFrom"]["secretKeyRef"]["name"] == "s"  # references are kept
    assert doc["items"][0]["metadata"]["annotations"] == {"keep": "yes"}


def test_read_only_guard_checks_the_command_line_itself(monkeypatch):
    ran = []
    monkeypatch.setattr(collect.subprocess, "run", lambda argv, **k: ran.append(argv))
    # the label says "get" but the command line deletes: refuse, never run
    with pytest.raises(ValueError, match="refusing"):
        collect._run(["kubectl", "--context", "x", "delete", "pod", "a"], "get", 1)
    with pytest.raises(ValueError, match="refusing"):
        collect._run(["kubectl", "get", "--raw=/api/v1/x"], "get", 1)
    assert ran == []

