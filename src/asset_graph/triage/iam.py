"""AWS IAM from `aws iam get-account-authorization-details` (a file the user exports).

This module never calls AWS. Produce the input yourself with read-only credentials:

    aws iam get-account-authorization-details --output json > iam.json

Mapping (DESIGN.md §18.2), an over-approximation within its action list:
- users and roles are identities `aws:user/<name>` / `aws:role/<name>`; the account
  administrator is `aws:admin`;
- Allow statements of inline, attached managed (default version) and group policies count;
  Deny statements, NotResource, permission boundaries, SCPs and conditions are ignored, so
  the tool may show a path that AWS would block;
- privilege escalation (edge to `aws:admin`): an Allow of one of `PRIVESC_ACTIONS` (IAM
  actions known to let an identity raise its own privileges), or of iam:PassRole together
  with a compute action in `PASSROLE_COMPUTE`, on any resource. The resource is not checked
  (review v0.3 M-03: probing placeholder ARNs missed policies scoped to the identity's own
  ARN, a group, or the admin role). Escalation through an action not in these lists is not
  modeled, so a real path can still be missing;
- assume role: the role's trust policy names the identity, or names the account root and
  the identity's policy allows sts:AssumeRole on the role; an OIDC trust with a
  `:sub` condition `system:serviceaccount:<ns>:<name>` lets that Kubernetes
  ServiceAccount assume the role (IRSA);
- data read: an identity reads a crown jewel when it is allowed one of the jewel's read
  actions on the jewel's ARN.
"""

from __future__ import annotations

import fnmatch
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from asset_graph.triage import InputError
from asset_graph.triage.k8s import sa_id

AWS_ADMIN = "aws:admin"
PRIVESC_ACTIONS = (
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:CreateAccessKey",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
    "iam:PutRolePolicy", "iam:AddUserToGroup", "iam:UpdateAssumeRolePolicy",
)
PASSROLE_COMPUTE = ("ec2:RunInstances", "lambda:CreateFunction", "cloudformation:CreateStack",
                    "glue:CreateDevEndpoint", "ecs:RunTask", "sagemaker:CreateNotebookInstance")
DEFAULT_READ_ACTIONS = {
    "s3": ["s3:GetObject"],
    "dynamodb": ["dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query"],
    "secretsmanager": ["secretsmanager:GetSecretValue"],
    "ssm": ["ssm:GetParameter", "ssm:GetParameters"],
    "kms": ["kms:Decrypt"],
    "rds": ["rds-db:connect"],
}


@dataclass
class IamIdentity:
    id: str
    arn: str
    kind: str  # user | role
    statements: list[dict] = field(default_factory=list)
    trust: dict | None = None


@dataclass
class IamInventory:
    account: str
    identities: dict[str, IamIdentity]
    escalates: dict[str, str] = field(default_factory=dict)
    assume: dict[str, set[str]] = field(default_factory=dict)  # assumer -> roles
    warnings: list[str] = field(default_factory=list)


def _doc(d) -> dict:
    if isinstance(d, str):
        d = json.loads(urllib.parse.unquote(d))
    return d or {}


def _statements(doc) -> list[dict]:
    st = _doc(doc).get("Statement") or []
    return [st] if isinstance(st, dict) else list(st)


def _as_list(x) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _match(pattern: str, value: str, ci: bool) -> bool:
    if ci:
        return fnmatch.fnmatchcase(value.lower(), pattern.lower())
    return fnmatch.fnmatchcase(value, pattern)


def allows(statements: list[dict], action: str, resource: str) -> bool:
    for s in statements:
        if s.get("Effect") != "Allow":
            continue
        if "Action" in s:
            act = any(_match(a, action, True) for a in _as_list(s["Action"]))
        elif "NotAction" in s:
            act = not any(_match(a, action, True) for a in _as_list(s["NotAction"]))
        else:
            act = False
        if not act:
            continue
        res = _as_list(s.get("Resource", "*")) if "NotResource" not in s else ["*"]
        if any(_match(r, resource, False) for r in res):
            return True
    return False


def allows_action(statements: list[dict], action: str) -> bool:
    """An Allow statement covers `action` on some resource (the resource is not checked)."""
    for s in statements:
        if s.get("Effect") != "Allow":
            continue
        if "Action" in s and any(_match(a, action, True) for a in _as_list(s["Action"])):
            return True
        if "NotAction" in s and not any(_match(a, action, True)
                                        for a in _as_list(s["NotAction"])):
            return True
    return False


def load(path: Path) -> IamInventory:
    p = Path(path)
    if not p.is_file():
        raise InputError(f"{p}: file not found")
    try:
        doc = json.loads(p.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise InputError(f"{p}: not valid JSON ({e})") from None
    if not isinstance(doc, dict) or not ({"UserDetailList", "RoleDetailList"} & set(doc)):
        raise InputError(f"{p}: expected the output of "
                         "`aws iam get-account-authorization-details`")
    try:
        return _parse(doc)
    except (KeyError, TypeError, ValueError) as e:
        raise InputError(f"{p}: malformed IAM export ({type(e).__name__}: {e})") from None


def _parse(doc: dict) -> IamInventory:
    managed: dict[str, list[dict]] = {}
    for pol in doc.get("Policies") or []:
        for v in pol.get("PolicyVersionList") or []:
            if v.get("IsDefaultVersion"):
                managed[pol["Arn"]] = _statements(v.get("Document"))

    def attached(entity) -> list[dict]:
        out = []
        for a in entity.get("AttachedManagedPolicies") or []:
            out += managed.get(a["PolicyArn"], [])
        return out

    groups = {}
    for g in doc.get("GroupDetailList") or []:
        st = attached(g)
        for ip in g.get("GroupPolicyList") or []:
            st += _statements(ip.get("PolicyDocument"))
        groups[g["GroupName"]] = st
    idents: dict[str, IamIdentity] = {}
    account = ""
    for u in doc.get("UserDetailList") or []:
        st = attached(u)
        for ip in u.get("UserPolicyList") or []:
            st += _statements(ip.get("PolicyDocument"))
        for gname in u.get("GroupList") or []:
            st += groups.get(gname, [])
        iid = f"aws:user/{u['UserName']}"
        idents[iid] = IamIdentity(iid, u["Arn"], "user", st)
        account = account or u["Arn"].split(":")[4]
    for r in doc.get("RoleDetailList") or []:
        st = attached(r)
        for ip in r.get("RolePolicyList") or []:
            st += _statements(ip.get("PolicyDocument"))
        iid = f"aws:role/{r['RoleName']}"
        idents[iid] = IamIdentity(iid, r["Arn"], "role", st,
                                  _doc(r.get("AssumeRolePolicyDocument")))
        account = account or r["Arn"].split(":")[4]
    inv = IamInventory(account, idents)
    for iid, ident in idents.items():
        if allows(ident.statements, "*", "*"):
            inv.escalates[iid] = "allowed every action"
            continue
        for a in PRIVESC_ACTIONS:
            if allows_action(ident.statements, a):
                inv.escalates[iid] = f"allowed {a}"
                break
        else:
            if allows_action(ident.statements, "iam:PassRole"):
                for c in PASSROLE_COMPUTE:
                    if allows_action(ident.statements, c):
                        inv.escalates[iid] = f"allowed iam:PassRole and {c}"
                        break
    by_arn = {i.arn: i.id for i in idents.values()}
    for rid, role in idents.items():
        if role.kind != "role" or not role.trust:
            continue
        for s in _statements(role.trust):
            if s.get("Effect") != "Allow":
                continue
            actions = [a.lower() for a in _as_list(s.get("Action"))]
            principal = s.get("Principal") or {}
            if principal == "*":
                principal = {"AWS": "*"}
            for arn in _as_list(principal.get("AWS")):
                if arn in by_arn:
                    inv.assume.setdefault(by_arn[arn], set()).add(rid)
                elif arn == "*" or re.fullmatch(r"(arn:aws[\w-]*:iam::)?\d{12}(:root)?", arn):
                    acct = re.search(r"\d{12}", arn)
                    if arn == "*":
                        inv.warnings.append(f"{rid}: trust policy allows any AWS principal")
                    for other in idents.values():
                        if other.id == rid:
                            continue
                        if (acct is None or acct.group(0) == account) and allows(
                                other.statements, "sts:AssumeRole", role.arn):
                            inv.assume.setdefault(other.id, set()).add(rid)
            if principal.get("Federated") and any("assumerolewithwebidentity" in a
                                                  for a in actions):
                for cond in (s.get("Condition") or {}).values():
                    for key, vals in cond.items():
                        if not key.endswith(":sub"):
                            continue
                        for v in _as_list(vals):
                            m = re.fullmatch(r"system:serviceaccount:([^:]+):([^:]+)", v)
                            if m:
                                inv.assume.setdefault(sa_id(m.group(1), m.group(2)),
                                                      set()).add(rid)
    return inv


def readers(inv: IamInventory, arn: str, actions: list[str] | None = None) -> set[str]:
    service = arn.split(":")[2] if arn.count(":") >= 5 else ""
    acts = actions or DEFAULT_READ_ACTIONS.get(service)
    if not acts:
        raise InputError(f"crown jewel {arn}: give `actions` (no default read actions for "
                         f"service {service!r})")
    resources = [arn] + ([arn.rstrip("/") + "/*"] if service == "s3" else [])
    return {i.id for i in inv.identities.values()
            if any(allows(i.statements, a, r) for a in acts for r in resources)}
