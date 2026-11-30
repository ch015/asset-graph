"""Regression tests for the v0.2 implementation review, m-02, m-03, m-04: pre-registration guard and documents.

Each test fails on commit cd07187 (the reviewed code) and passes after the fix,
unless its docstring says it guards existing behaviour.
"""

from __future__ import annotations

import subprocess

import pytest
import yaml

from conftest import ROOT


def _git(repo, *args, **kw):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True,
                          **kw)

def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "")
    (repo / "f.txt").write_text("x\n")
    _git(repo, "add", "f.txt")
    _git(repo, "commit", "-q", "-m", "init")
    return repo

def _confirm_exp(tmp_path):
    from test_sweep import _exp

    p = _exp(tmp_path)
    cfg = yaml.safe_load(p.read_text())
    cfg["stats"] = {"label": "confirmatory"}
    p.write_text(yaml.safe_dump(cfg))
    return p

def test_m02_unsigned_tag_is_refused(tmp_path):
    from asset_graph.eval.runner import load_experiment, require_prereg

    repo = _repo(tmp_path)
    _git(repo, "tag", "prereg-v1")  # lightweight, unsigned
    with pytest.raises(RuntimeError, match="signed"):
        require_prereg(load_experiment(_confirm_exp(tmp_path)), repo)

def test_m02_signed_tag_passes_only_with_matching_hashes(tmp_path):
    from asset_graph.eval.runner import load_experiment, require_prereg

    repo = _repo(tmp_path)
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    pub = (tmp_path / "key.pub").read_text().strip()
    (tmp_path / "allowed").write_text(f"t {pub}\n")
    _git(repo, "config", "gpg.format", "ssh")
    _git(repo, "config", "user.signingkey", str(key))
    _git(repo, "config", "gpg.ssh.allowedSignersFile", str(tmp_path / "allowed"))
    hashes = repo / "docs" / "prereg" / "prereg-v1.sha256"
    hashes.parent.mkdir(parents=True)
    import hashlib
    digest = hashlib.sha256((repo / "f.txt").read_bytes()).hexdigest()
    hashes.write_text(f"{digest}  f.txt\n")
    _git(repo, "add", "docs")
    _git(repo, "commit", "-q", "-m", "hashes")
    _git(repo, "tag", "-s", "prereg-v1", "-m", "prereg")
    exp = load_experiment(_confirm_exp(tmp_path))
    out = require_prereg(exp, repo)
    assert out["tag"] == "prereg-v1" and out["hashes_checked"] == 1
    (repo / "f.txt").write_text("changed\n")  # a pre-registered file changed after the tag
    with pytest.raises(RuntimeError, match="f.txt"):
        require_prereg(exp, repo)


# m-03, m-04 (documents) --------------------------------------------------------------------

def test_m03_prereg_timing_is_before_confirmatory_runs():
    design = (ROOT / "DESIGN.md").read_text(encoding="utf-8")
    assert "v0.2 예비 실험 **전에** `docs/prereg/`" not in design
    assert "확증 실험 **전에** `docs/prereg/`" in design

def test_m04_variants_comment_names_the_right_stream():
    text = (ROOT / "rules" / "variants" / "variants-v0.yaml").read_text(encoding="utf-8")
    assert "`rule_mismatch` stream" in text
    assert "drawn per environment from the `noise` stream" not in text

def test_prereg_hash_file_matches_the_files():
    """The machine-readable hash list must agree with the files it names (m-02)."""
    import hashlib

    lines = (ROOT / "docs" / "prereg" / "prereg-v1.sha256").read_text().split("\n")
    entries = [x.split("  ", 1) for x in lines if x.strip()]
    assert len(entries) >= 7
    for digest, path in entries:
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest, path
    md = (ROOT / "docs" / "prereg" / "prereg-v1.md").read_text(encoding="utf-8")
    for digest, path in entries:
        assert f"| `{path}` | `{digest}` |" in md, path
