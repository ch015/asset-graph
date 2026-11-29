"""Graph schema v0 (DESIGN.md §8).

`graph` and `vuln` hold structures both sides may see. `truth.TrueGraph`
carries evaluation-only data and must never reach `prioritize/`
(enforced by tests/test_information_flow.py).
"""
