from __future__ import annotations

import importlib.util

from conftest import ROOT

spec = importlib.util.spec_from_file_location("check_secrets", ROOT / "scripts" / "check_secrets.py")
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


def test_blocks_account_ids_and_keys():
    # strings are assembled at runtime so this file holds no literal secret-shaped text
    key = "AKIA" + "Q" * 16
    arn = "arn:aws:iam::" + "1" * 12 + ":role/x"
    assert cs.scan_text(f"x = '{key}'")
    assert cs.scan_text(arn)
    assert cs.scan_text("account_id: " + "2" * 12)
    assert cs.scan_text("-----BEGIN " + "PRIVATE KEY-----")


def test_allows_hashes_and_plain_numbers():
    assert not cs.scan_text("sha256: " + "a1" * 32)
    assert not cs.scan_text("size: 416983796")
    assert not cs.scan_text("id: 123456789012345")
