"""Triage mode (v0.3): "what to patch first" for a user's own environment.

Inputs are files the user already has (scanner JSON, SBOMs, `kubectl get -o json`, a short
context YAML, optionally an AWS IAM authorization export). `build.py` turns them into the
same observed attack graph Ĝ the research methods rank (DESIGN.md §18), `feeds.py` attaches
current KEV / EPSS / CVE JSON 5 data with recorded checksums, and `output.py` writes the
reports. Nothing here reads truth-model data; there is none for a real environment.
"""

class InputError(ValueError):
    """A user input file is missing, malformed or of an unsupported format (exit code 2)."""


class FeedError(RuntimeError):
    """A data feed could not be downloaded or verified (exit code 3)."""
