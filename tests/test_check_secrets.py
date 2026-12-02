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


def test_allows_only_documented_example_account_ids():
    doc_example = "arn:aws:iam::" + "1111" + "2222" + "3333" + ":role/x"
    other = "arn:aws:iam::" + "1111" + "2222" + "3334" + ":role/x"
    assert not cs.scan_text(doc_example)
    assert cs.scan_text(other)
    # an example ID next to a real-looking one on the same line is still a hit
    assert cs.scan_text(doc_example + " " + other)
    assert cs.scan_text("account_id: " + "9" * 12)
