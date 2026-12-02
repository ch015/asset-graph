"""Block commits that contain cloud account IDs or access-key-shaped strings.

Used by .pre-commit-config.yaml (DESIGN.md §13). It is a narrow guard for
this repository's own data rules, not a general secret scanner; CI also runs
it over every tracked file.

usage: python scripts/check_secrets.py FILE [FILE ...]
exit status 1 if any file matches.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PATTERNS: dict[str, re.Pattern[str]] = {
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    "aws-arn-with-account": re.compile(r"\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:\d{12}:"),
    "aws-account-id-assignment": re.compile(
        r"(?i)\b(?:aws_)?account(?:_id|id| id)?\b\s*[:=]\s*[\"']?\d{12}\b"
    ),
    "private-key-block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}

# Files that document the patterns themselves.
ALLOWLIST = {"scripts/check_secrets.py", "tests/test_check_secrets.py"}
# Account IDs that AWS documentation uses as examples (v0.3 examples and tests use them);
# a line whose only 12-digit numbers are these is not a hit.
EXAMPLE_ACCOUNT_IDS = frozenset({"111122223333", "123456789012"})
_TWELVE = re.compile(r"(?<!\d)\d{12}(?!\d)")


def _only_example_ids(line: str) -> bool:
    ids = set(_TWELVE.findall(line))
    return bool(ids) and ids <= EXAMPLE_ACCOUNT_IDS


def scan_text(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pat in PATTERNS.items():
            if not pat.search(line):
                continue
            if name in ("aws-arn-with-account", "aws-account-id-assignment") and \
                    _only_example_ids(line):
                continue
            hits.append((lineno, name))
    return hits


def main(argv: list[str]) -> int:
    bad = 0
    for arg in argv:
        path = Path(arg)
        if path.as_posix() in ALLOWLIST or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary files are out of scope for this guard
        for lineno, name in scan_text(text):
            print(f"{path}:{lineno}: blocked pattern {name}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
