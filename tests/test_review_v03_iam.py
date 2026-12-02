"""AWS IAM escalation is an over-approximation for the listed actions (v0.3 review M-03)."""

from __future__ import annotations

import json

from asset_graph.triage import iam

ACCT = "111122223333"


def _export(users: dict[str, list[dict]]) -> dict:
    return {
        "UserDetailList": [
            {"UserName": n, "Arn": f"arn:aws:iam::{ACCT}:user/{n}", "GroupList": [],
             "AttachedManagedPolicies": [],
             "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": st}}]}
            for n, st in users.items()],
        "GroupDetailList": [{"GroupName": "admins", "GroupPolicyList": [],
                             "AttachedManagedPolicies": []}],
        "RoleDetailList": [{"RoleName": "admin", "Arn": f"arn:aws:iam::{ACCT}:role/admin",
                            "AssumeRolePolicyDocument": {"Statement": []},
                            "RolePolicyList": [{"PolicyName": "a", "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "Action": "*",
                                               "Resource": "*"}]}}],
                            "AttachedManagedPolicies": []}],
        "Policies": [],
    }


def _load(tmp_path, users):
    p = tmp_path / "iam.json"
    p.write_text(json.dumps(_export(users)), encoding="utf-8")
    return iam.load(p)


def test_escalation_actions_count_whatever_resource_they_are_scoped_to(tmp_path):
    inv = _load(tmp_path, {
        # can attach AdministratorAccess to itself
        "self-attach": [{"Effect": "Allow", "Action": "iam:AttachUserPolicy",
                         "Resource": f"arn:aws:iam::{ACCT}:user/self-attach"}],
        # can add itself to the admins group (group ARNs were never probed)
        "group-join": [{"Effect": "Allow", "Action": "iam:AddUserToGroup",
                        "Resource": f"arn:aws:iam::{ACCT}:group/admins"}],
        # can pass the admin role to a Lambda function it creates
        "pass-admin": [{"Effect": "Allow", "Action": "iam:PassRole",
                        "Resource": f"arn:aws:iam::{ACCT}:role/admin"},
                       {"Effect": "Allow", "Action": "lambda:CreateFunction",
                        "Resource": "*"}],
        # nothing relevant
        "reader": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    })
    for u in ("self-attach", "group-join", "pass-admin"):
        assert f"aws:user/{u}" in inv.escalates, u
    assert "aws:user/reader" not in inv.escalates


def test_passrole_without_a_compute_action_is_not_escalation(tmp_path):
    inv = _load(tmp_path, {"p": [{"Effect": "Allow", "Action": "iam:PassRole",
                                  "Resource": "*"}]})
    assert "aws:user/p" not in inv.escalates
