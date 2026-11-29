"""CVE impact-type classification, rule table v0 (DESIGN.md §6.3).

This is a heuristic. The table is frozen as `IMPACT_RULES_VERSION`; the
two-person independent labeling that measures its error rate (review m-12)
is a human task and is not done by code.

Order of rules (first match wins). v0.1 = "impact-v0.1" (review M-04 added the
`auth_rce` and `client_exec` types and the PR:N local case; impact-v0 dropped
them into `other`):
1. remote_code_exec: AV:N and PR:N and C:H and I:H, or an RCE-type CWE with AV:N
                     (or AV unknown)
2. auth_rce:         AV:N and PR:L and C:H and I:H (needs a low-privilege account)
3. auth_bypass:      AV:N and an authentication/authorization CWE
4. local_privesc:    AV:L and PR in {N, L} and no user interaction and C:H and I:H
5. client_exec:      AV:L and user interaction (v3 UI:R, v4 UI:P/A) and C:H and I:H,
                     or an RCE-type CWE with AV:L and user interaction
6. cred_disclosure:  a credential-exposure CWE, or AV:N and C:H with I:N and A:N
7. dos_only:         A:H with C:N and I:N
8. other             (includes AV:A, AV:P and PR:H; these create no attack edge)
Without a CVSS vector only the CWE parts apply; an unknown AV is allowed by the
CWE-based rules 1 and 3 and fails the vector-based parts. CVSS v2 has no UI
metric, so v2 vectors never match `client_exec`.
"""

from __future__ import annotations

from asset_graph.ingest.cvss import normalized_impact_metrics

IMPACT_RULES_VERSION = "impact-v0.1"
IMPACT_TYPES = (
    "remote_code_exec",
    "auth_rce",
    "auth_bypass",
    "local_privesc",
    "client_exec",
    "cred_disclosure",
    "dos_only",
    "other",
)

RCE_CWES = frozenset({"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-434", "CWE-917"})
AUTH_CWES = frozenset({"CWE-287", "CWE-288", "CWE-306", "CWE-862", "CWE-863", "CWE-639"})
CRED_CWES = frozenset({"CWE-200", "CWE-256", "CWE-312", "CWE-522", "CWE-798", "CWE-532"})


def classify(vector: str | None, cwes: tuple[str, ...] | list[str]) -> str:
    cw = set(cwes)
    m = normalized_impact_metrics(vector) if vector else {}
    av, pr, ui = m.get("AV", ""), m.get("PR", ""), m.get("UI", "")
    c, i, a = m.get("C", ""), m.get("I", ""), m.get("A", "")
    high_ci = c == "H" and i == "H"
    user_action = ui in ("R", "P", "A")
    if (av == "N" and pr == "N" and high_ci) or (cw & RCE_CWES and av in ("N", "")):
        return "remote_code_exec"
    if av == "N" and pr == "L" and high_ci:
        return "auth_rce"
    if cw & AUTH_CWES and av in ("N", ""):
        return "auth_bypass"
    if av == "L" and pr in ("N", "L") and not user_action and high_ci:
        return "local_privesc"
    if av == "L" and user_action and (high_ci or cw & RCE_CWES):
        return "client_exec"
    if cw & CRED_CWES or (av == "N" and c == "H" and i == "N" and a == "N"):
        return "cred_disclosure"
    if a == "H" and c == "N" and i == "N":
        return "dos_only"
    return "other"
