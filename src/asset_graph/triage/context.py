"""The context file: what scanners and Kubernetes objects cannot tell (DESIGN.md §18.2).

Everything is optional. A minimal file names the crown jewels:

    version: 1
    crown_jewels:
      - id: customer-db
        value: 10                          # relative importance (> 0)
        hosts: ["data/StatefulSet/db"]     # code execution on these workloads reaches it
        k8s_secrets: ["data/db-credentials"]   # whoever may read this Secret reaches it
        aws_arns: ["arn:aws:s3:::example-reports"]  # whoever may read this resource
        readers: ["db:app-user"]           # identities that read it (any id)

Other keys:

    entry_points:            # attacker starting points and their weights (default internet: 1)
      internet: 1.0
      phish: {"aws:user/alice": 0.2}     # a phished user's privileges
      leak: {"aws:user/ci-bot": 0.1}     # a leaked key's privileges
    exposure:
      internet_facing: ["web/Deployment/*", "vm/billing"]   # glob over workload ids
      not_internet_facing: ["*/Service-less/*"]
    credentials:             # a Secret or host file holding an identity's credentials
      - k8s_secret: app/db-credentials
        identity: db:app-user
      - workload: vm/billing
        identity: aws:user/billing-batch
    workloads:               # hosts outside Kubernetes (VMs, bare metal, managed services)
      - id: vm/billing
        zone: dmz
        internet_facing: true
        images: ["registry.example/billing:1.4"]   # scan targets running there
        run_as: aws:role/billing                     # identity its code runs as
    zones:
      kubernetes: k8s        # zone name used for all Kubernetes workloads (default k8s)
      flows: [[dmz, k8s], [k8s, db]]   # zone -> zone reachability; same zone always reaches
      isolated: [db]         # zones whose members do not reach each other
    scans_without_workload: own      # own (default) | drop

Unknown keys are errors, so a typo does not silently change the graph.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from asset_graph.triage import InputError

_TOP = {"version", "crown_jewels", "entry_points", "exposure", "credentials", "workloads",
        "zones", "scans_without_workload"}
_JEWEL = {"id", "value", "hosts", "k8s_secrets", "aws_arns", "aws_actions", "readers",
          "description"}
_WORKLOAD = {"id", "zone", "internet_facing", "images", "run_as", "description"}


@dataclass
class Jewel:
    id: str
    value: float
    hosts: list[str] = field(default_factory=list)
    k8s_secrets: list[str] = field(default_factory=list)
    aws_arns: list[str] = field(default_factory=list)
    aws_actions: list[str] | None = None
    readers: list[str] = field(default_factory=list)


@dataclass
class ExtraWorkload:
    id: str
    zone: str
    internet_facing: bool
    images: list[str]
    run_as: str | None


@dataclass
class Context:
    jewels: list[Jewel] = field(default_factory=list)
    entry_internet: float = 1.0
    phish: dict[str, float] = field(default_factory=dict)
    leak: dict[str, float] = field(default_factory=dict)
    internet_facing: list[str] = field(default_factory=list)
    not_internet_facing: list[str] = field(default_factory=list)
    credentials: list[dict] = field(default_factory=list)
    workloads: list[ExtraWorkload] = field(default_factory=list)
    k8s_zone: str = "k8s"
    flows: list[tuple[str, str]] = field(default_factory=list)
    isolated: set[str] = field(default_factory=set)
    scans_without_workload: str = "own"
    source: str = "(none)"


def _strs(x, where: str) -> list[str]:
    if x is None:
        return []
    if isinstance(x, str):
        return [x]
    if not isinstance(x, list) or not all(isinstance(i, str) for i in x):
        raise InputError(f"{where}: expected a list of strings")
    return list(x)


def _weights(x, where: str) -> dict[str, float]:
    if x is None:
        return {}
    if not isinstance(x, dict):
        raise InputError(f"{where}: expected a mapping identity -> weight")
    out = {}
    for k, v in x.items():
        try:
            out[str(k)] = float(v)
        except (TypeError, ValueError):
            raise InputError(f"{where}.{k}: weight must be a number") from None
        if out[str(k)] < 0:
            raise InputError(f"{where}.{k}: weight must be >= 0")
    return out


def load(path: Path | None) -> Context:
    if path is None:
        return Context()
    p = Path(path)
    if not p.is_file():
        raise InputError(f"{p}: file not found")
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise InputError(f"{p}: not valid YAML ({e})") from None
    if not isinstance(doc, dict):
        raise InputError(f"{p}: expected a mapping at the top level")
    try:
        ctx = parse(doc)
    except InputError as e:
        raise InputError(f"{p}: {e}") from None
    ctx.source = str(p)
    return ctx


def parse(doc: dict) -> Context:
    unknown = set(doc) - _TOP
    if unknown:
        raise InputError(f"unknown keys {sorted(unknown)} (allowed: {sorted(_TOP)})")
    if doc.get("version", 1) != 1:
        raise InputError(f"version {doc.get('version')!r} is not supported (use 1)")
    ctx = Context()
    seen = set()
    for i, j in enumerate(doc.get("crown_jewels") or []):
        where = f"crown_jewels[{i}]"
        if not isinstance(j, dict) or "id" not in j:
            raise InputError(f"{where}: needs an id")
        bad = set(j) - _JEWEL
        if bad:
            raise InputError(f"{where}: unknown keys {sorted(bad)}")
        jid = str(j["id"])
        if jid in seen:
            raise InputError(f"{where}: duplicate id {jid!r}")
        seen.add(jid)
        try:
            value = float(j.get("value", 1.0))
        except (TypeError, ValueError):
            raise InputError(f"{where}.value: must be a number") from None
        if value <= 0:
            raise InputError(f"{where}.value: must be > 0")
        jw = Jewel(jid, value, _strs(j.get("hosts"), f"{where}.hosts"),
                   _strs(j.get("k8s_secrets"), f"{where}.k8s_secrets"),
                   _strs(j.get("aws_arns"), f"{where}.aws_arns"),
                   _strs(j.get("aws_actions"), f"{where}.aws_actions") or None,
                   _strs(j.get("readers"), f"{where}.readers"))
        for s in jw.k8s_secrets:
            if s.count("/") != 1:
                raise InputError(f"{where}.k8s_secrets: {s!r} must be <namespace>/<name>")
        for a in jw.aws_arns:
            if not a.startswith("arn:"):
                raise InputError(f"{where}.aws_arns: {a!r} is not an ARN")
        ctx.jewels.append(jw)
    ep = doc.get("entry_points") or {}
    if not isinstance(ep, dict) or set(ep) - {"internet", "phish", "leak"}:
        raise InputError("entry_points: allowed keys are internet, phish, leak")
    if "internet" in ep:
        try:
            ctx.entry_internet = float(ep["internet"])
        except (TypeError, ValueError):
            raise InputError("entry_points.internet: must be a number") from None
    ctx.phish = _weights(ep.get("phish"), "entry_points.phish")
    ctx.leak = _weights(ep.get("leak"), "entry_points.leak")
    ex = doc.get("exposure") or {}
    if not isinstance(ex, dict) or set(ex) - {"internet_facing", "not_internet_facing"}:
        raise InputError("exposure: allowed keys are internet_facing, not_internet_facing")
    ctx.internet_facing = _strs(ex.get("internet_facing"), "exposure.internet_facing")
    ctx.not_internet_facing = _strs(ex.get("not_internet_facing"), "exposure.not_internet_facing")
    for i, c in enumerate(doc.get("credentials") or []):
        where = f"credentials[{i}]"
        if not isinstance(c, dict) or "identity" not in c or (
                ("k8s_secret" in c) == ("workload" in c)) or set(c) - {
                "identity", "k8s_secret", "workload"}:
            raise InputError(f"{where}: needs identity and exactly one of k8s_secret, workload")
        ctx.credentials.append({k: str(v) for k, v in c.items()})
    for i, w in enumerate(doc.get("workloads") or []):
        where = f"workloads[{i}]"
        if not isinstance(w, dict) or "id" not in w:
            raise InputError(f"{where}: needs an id")
        bad = set(w) - _WORKLOAD
        if bad:
            raise InputError(f"{where}: unknown keys {sorted(bad)}")
        ctx.workloads.append(ExtraWorkload(str(w["id"]), str(w.get("zone", "default")),
                                           bool(w.get("internet_facing", False)),
                                           _strs(w.get("images"), f"{where}.images"),
                                           w.get("run_as")))
    z = doc.get("zones") or {}
    if not isinstance(z, dict) or set(z) - {"kubernetes", "flows", "isolated"}:
        raise InputError("zones: allowed keys are kubernetes, flows, isolated")
    ctx.k8s_zone = str(z.get("kubernetes", "k8s"))
    for f in z.get("flows") or []:
        if not (isinstance(f, list) and len(f) == 2):
            raise InputError(f"zones.flows: {f!r} must be [from_zone, to_zone]")
        ctx.flows.append((str(f[0]), str(f[1])))
    ctx.isolated = set(_strs(z.get("isolated"), "zones.isolated"))
    sw = doc.get("scans_without_workload", "own")
    if sw not in ("own", "drop"):
        raise InputError("scans_without_workload: use own or drop")
    ctx.scans_without_workload = sw
    return ctx
