"""Impact-type classifier and the impact -> rule mapping (DESIGN.md §6.3, §8.3)."""

from __future__ import annotations

import yaml

from asset_graph.attack.impact import IMPACT_TYPES, classify
from asset_graph.attack.rules import VULN_IMPACT_RULE, derive
from conftest import ROOT


def test_basic_types():
    assert classify("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ()) == "remote_code_exec"
    assert classify("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", ()) == "local_privesc"
    assert classify("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", ()) == "cred_disclosure"
    assert classify("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", ()) == "dos_only"
    assert classify(None, ("CWE-287",)) == "auth_bypass"
    assert classify(None, ("CWE-79",)) == "other"


def test_authenticated_network_rce_is_not_dropped():
    """Review M-04 (1): AV:N with PR:L and C:H/I:H used to fall through to `other`.

    Example: the t0 vector of CVE-2017-0144 in the real snapshot.
    """
    v = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert classify(v, ()) == "auth_rce"
    assert classify("AV:N/AC:L/Au:S/C:C/I:C/A:C", ()) == "auth_rce"  # CVSS v2, Au:S -> PR:L
    # high privileges required stays out of the attack graph (documented in DESIGN §8.3)
    assert classify("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", ()) == "other"


def test_user_interaction_local_rce_is_not_dropped():
    """Review M-04 (2): AV:L with UI:R and C:H/I:H (file-open RCE) used to be `other`."""
    v = "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    assert classify(v, ("CWE-94",)) == "client_exec"
    assert classify(v, ("CWE-78",)) == "client_exec"
    assert classify(v, ()) == "client_exec"
    v4 = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert classify(v4, ()) == "client_exec"
    # local, no user interaction, no privileges needed: local privilege escalation
    assert classify("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ()) == "local_privesc"
    # physical access is outside the model
    assert classify("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ()) == "other"


def test_every_impact_type_has_a_rule_decision():
    assert set(VULN_IMPACT_RULE) | {"dos_only", "other"} == set(IMPACT_TYPES)


class _W:  # minimal duck-typed world for derive()
    def __init__(self, impact):
        from types import SimpleNamespace as NS
        self.workloads = [NS(id="w", subnet="s", internet_facing=True, run_as=None, stores=["u"])]
        self.entry_weights = {"internet": 1.0}
        self.targets = {}
        self.flows = []
        self.identities = []
        self.instances = [("SYN-2020-0001@c@w", "SYN-2020-0001", "c", "w")]
        self.impact = impact

    def lateral_pairs(self):
        return []


def test_new_types_create_attack_edges():
    for impact, rule in (("auth_rce", "R1"), ("client_exec", "R1")):
        g = derive(_W(impact), {"SYN-2020-0001": impact})
        assert [a.rule for a in g.actions if a.vuln_instance] == [rule]


def test_mapping_is_documented_in_rules_and_design():
    """Review m-05: the code mapping and DESIGN §8.3 / rule metadata must agree."""
    rules = yaml.safe_load((ROOT / "rules" / "attack-rules-v0.yaml").read_text(encoding="utf-8"))
    design = (ROOT / "DESIGN.md").read_text(encoding="utf-8")
    for impact, rule in VULN_IMPACT_RULE.items():
        assert impact in rules["rules"][rule]["description"], (impact, rule)
        assert f"`{impact}` → `{rule}`" in design, (impact, rule)
    for impact in set(IMPACT_TYPES) - set(VULN_IMPACT_RULE):
        assert f"`{impact}` → 간선 없음" in design, impact
