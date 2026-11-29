"""Structural world generator (DESIGN.md §6.2 steps 1-10).

`generate` is the v0.1 single-account generator (`small-startup`); its random
draws are unchanged so v0.1 results reproduce. `generate_multi` (v0.2) builds
several accounts with cross-account trust and flows for `mid-enterprise` and
`multi-account-large`. Observation noise (step 12) is in synth/observe.py.
Steps 11 (previous epoch, rho_stale) and 13 (f_on control) are not
implemented; f_on is measured and reported, not controlled.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from asset_graph.synth.pool import Pool, sample_cves


@dataclass
class Workload:
    id: str
    subnet: str
    internet_facing: bool
    run_as: str | None
    components: list[str]
    stores: list[str]  # identity ids whose credentials are stored on this host


@dataclass
class Identity:
    id: str
    kind: str  # user | role | admin
    can_assume: list[str] = field(default_factory=list)  # roles that also trust this identity
    privesc: bool = False
    reads: list[str] = field(default_factory=list)  # data store ids
    admin: str = "role-admin"  # the admin role an R5 privilege-escalation primitive reaches


@dataclass
class World:
    profile: str
    subnets: list[str]
    flows: list[tuple[str, str]]
    workloads: list[Workload]
    identities: list[Identity]
    targets: dict[str, float]  # data store id -> value
    component_cves: dict[str, list[str]]
    instances: list[tuple[str, str, str, str]]  # (instance_id, cve, component, workload)
    entry_weights: dict[str, float]
    forced_internet_facing: bool = False  # no workload drew exposure; the first public one was set
    # explicit workload-level flows (src workload, dst workload). None means "expand the
    # subnet-level `flows`"; the observation transform (synth/observe.py) sets it.
    lateral: list[tuple[str, str]] | None = None

    def lateral_pairs(self) -> list[tuple[str, str]]:
        """Workload pairs allowed by the network, in a fixed order (grouped by source)."""
        if self.lateral is not None:
            return list(self.lateral)
        out = []
        for w in self.workloads:
            for src, dst in self.flows:
                if w.subnet != src:
                    continue
                for w2 in self.workloads:
                    if w2.subnet == dst and w2.id != w.id:
                        out.append((w.id, w2.id))
        return out

    def structural_counts(self) -> dict[str, int]:
        used = {c for w in self.workloads for c in w.components}
        return {
            "subnets": len(self.subnets),
            "workloads": len(self.workloads),
            "components": len(used),
            "vuln_instances": len(self.instances),
            "identities": len(self.identities),
            "credentials": sum(len(w.stores) for w in self.workloads),
            "data_stores": len(self.targets),
        }

    def to_json(self) -> dict:
        return {
            "profile": self.profile,
            "subnets": self.subnets,
            "flows": [list(f) for f in self.flows],
            "workloads": [w.__dict__ for w in self.workloads],
            "identities": [i.__dict__ for i in self.identities],
            "targets": self.targets,
            "component_cves": self.component_cves,
            "instances": [list(i) for i in self.instances],
            "entry_weights": self.entry_weights,
            "lateral": None if self.lateral is None else [list(x) for x in self.lateral],
        }


def generate(profile: dict, pool: Pool, rng: np.random.Generator) -> World:
    # 1-3. subnets and workloads
    subnets = [s["name"] for s in profile["subnets"]]
    workloads: list[Workload] = []
    n = 0
    for s in profile["subnets"]:
        for _ in range(int(s["workloads"])):
            exposed = bool(s.get("internet", False)) and rng.random() < profile["p_internet_facing"]
            workloads.append(Workload(f"wl-{n:03d}", s["name"], exposed, None, [], []))
            n += 1
    forced = not any(w.internet_facing for w in workloads)
    if forced:
        # keep at least one internet entry so the internet entry point is meaningful
        first_public = next(w for w in workloads if any(
            s.get("internet") and s["name"] == w.subnet for s in profile["subnets"]))
        first_public.internet_facing = True
    flows = [tuple(f) for f in profile["flows"]]

    # 4-5. component catalog and CVE assignment from the stratified pool
    n_comp = int(profile["catalog_size"])
    counts = rng.poisson(profile["cves_per_component_mean"], size=n_comp)
    cves = sample_cves(pool, int(counts.sum()), rng)
    component_cves: dict[str, list[str]] = {}
    pos = 0
    for ci in range(n_comp):
        component_cves[f"comp-{ci:03d}"] = cves[pos:pos + int(counts[ci])]
        pos += int(counts[ci])
    comp_ids = sorted(component_cves)
    lo, hi = profile["stack_size"]
    for w in workloads:
        k = int(rng.integers(lo, hi + 1))
        w.components = sorted(rng.choice(comp_ids, size=min(k, n_comp), replace=False).tolist())
    instances = [
        (f"{cve}@{c}@{w.id}", cve, c, w.id)
        for w in workloads for c in w.components for cve in component_cves[c]
    ]

    # 6-7. identities and permissions
    identities: list[Identity] = [Identity("role-admin", "admin")]
    for w in workloads:
        if rng.random() < profile["p_workload_identity"]:
            rid = f"role-{w.id}"
            identities.append(Identity(rid, "role"))
            w.run_as = rid
    for u in range(int(profile["n_users"])):
        identities.append(Identity(f"user-{u:02d}", "user"))
    roles = [i.id for i in identities if i.kind in ("role", "admin")]
    for ident in identities:
        if ident.kind == "admin":
            continue
        for r in roles:
            if r == ident.id:
                continue
            p = profile["p_assume_edge"] / (3.0 if r == "role-admin" else 1.0)
            if rng.random() < p:
                ident.can_assume.append(r)
        ident.privesc = bool(rng.random() < profile["p_privesc_primitive"])

    # 9. targets
    lo_v, hi_v = profile["target_value"]
    targets = {
        f"ds-{t:02d}": round(float(rng.uniform(lo_v, hi_v)), 2)
        for t in range(int(profile["n_targets"]))
    }
    for ident in identities:
        if ident.kind == "admin":
            ident.reads = sorted(targets)
        else:
            ident.reads = [t for t in sorted(targets) if rng.random() < profile["p_reads_target"]]

    # 8. secrets stored on hosts
    holders = [i.id for i in identities if i.kind != "admin"]
    for w in workloads:
        if rng.random() < profile["p_secret_on_host"]:
            w.stores = [holders[int(rng.integers(len(holders)))]]

    # 10. entry points
    ew = profile["entry_weights"]
    users = [i.id for i in identities if i.kind == "user"]
    entry_weights = {"internet": float(ew["internet"])}
    for u in users:
        entry_weights[f"phish:{u}"] = float(ew["phished_user"]) / len(users)
    leaked = holders[int(rng.integers(len(holders)))]
    entry_weights[f"leak:{leaked}"] = float(ew["leaked_key"])
    total = sum(entry_weights.values())
    entry_weights = {k: v / total for k, v in entry_weights.items()}

    return World(
        profile=profile["name"],
        subnets=subnets,
        flows=flows,
        workloads=workloads,
        identities=identities,
        targets=targets,
        component_cves=component_cves,
        instances=instances,
        entry_weights=entry_weights,
        forced_internet_facing=forced,
    )


def generate_multi(profile: dict, pool: Pool, rng: np.random.Generator) -> World:
    """Multi-account generator (v0.2): `accounts` copies of the subnet template.

    Per account: subnets and workloads from the template, intra-account flows,
    workload roles, an admin role that reads all of the account's data stores,
    and `targets_per_account` data stores. Organisation-wide: the component
    catalog, users (who may assume roles in any account), cross-account role
    trust (`p_cross_account_trust`) and cross-account app flows
    (`p_cross_account_flow` per ordered account pair and template flow in
    `cross_account_flows`).
    """
    n_acc = int(profile["accounts"])
    subnets: list[str] = []
    workloads: list[Workload] = []
    flows: list[tuple[str, str]] = []
    n = 0
    for a in range(n_acc):
        pre = f"a{a:02d}"
        for s in profile["subnets"]:
            sn = f"{pre}-{s['name']}"
            subnets.append(sn)
            for _ in range(int(s["workloads"])):
                exposed = bool(s.get("internet", False)) and (
                    rng.random() < profile["p_internet_facing"])
                workloads.append(Workload(f"wl-{n:04d}", sn, exposed, None, [], []))
                n += 1
        flows += [(f"{pre}-{x}", f"{pre}-{y}") for x, y in profile["flows"]]
    for a in range(n_acc):
        for b in range(n_acc):
            if a == b:
                continue
            for x, y in profile.get("cross_account_flows", []):
                if rng.random() < profile.get("p_cross_account_flow", 0.0):
                    flows.append((f"a{a:02d}-{x}", f"a{b:02d}-{y}"))
    public = {f"a{a:02d}-{s['name']}" for a in range(n_acc) for s in profile["subnets"]
              if s.get("internet")}
    forced = not any(w.internet_facing for w in workloads)
    if forced:
        next(w for w in workloads if w.subnet in public).internet_facing = True

    n_comp = int(profile["catalog_size"])
    counts = rng.poisson(profile["cves_per_component_mean"], size=n_comp)
    cves = sample_cves(pool, int(counts.sum()), rng)
    component_cves: dict[str, list[str]] = {}
    pos = 0
    for ci in range(n_comp):
        component_cves[f"comp-{ci:04d}"] = cves[pos:pos + int(counts[ci])]
        pos += int(counts[ci])
    comp_ids = sorted(component_cves)
    lo, hi = profile["stack_size"]
    for w in workloads:
        k = int(rng.integers(lo, hi + 1))
        w.components = sorted(rng.choice(comp_ids, size=min(k, n_comp), replace=False).tolist())
    instances = [
        (f"{cve}@{c}@{w.id}", cve, c, w.id)
        for w in workloads for c in w.components for cve in component_cves[c]
    ]

    def acc_of(subnet: str) -> str:
        return subnet.split("-", 1)[0]

    identities: list[Identity] = []
    roles_by_acc: dict[str, list[str]] = {}
    for a in range(n_acc):
        adm = f"role-admin-a{a:02d}"
        identities.append(Identity(adm, "admin", admin=adm))
        roles_by_acc[f"a{a:02d}"] = [adm]
    for w in workloads:
        if rng.random() < profile["p_workload_identity"]:
            acc = acc_of(w.subnet)
            rid = f"role-{w.id}"
            identities.append(Identity(rid, "role", admin=f"role-admin-{acc}"))
            roles_by_acc[acc].append(rid)
            w.run_as = rid
    for u in range(int(profile["n_users"])):
        identities.append(Identity(f"user-{u:03d}", "user", admin="role-admin-a00"))
    acc_of_ident = {r: acc for acc, rs in roles_by_acc.items() for r in rs}
    for ident in identities:
        if ident.kind == "admin":
            continue
        home = acc_of_ident.get(ident.id)
        for acc in sorted(roles_by_acc):
            for r in roles_by_acc[acc]:
                if r == ident.id:
                    continue
                if ident.kind == "user":
                    p = profile["p_assume_edge"] / n_acc
                elif acc == home:
                    p = profile["p_assume_edge"]
                else:
                    p = profile["p_cross_account_trust"]
                if r.startswith("role-admin"):
                    p /= 3.0
                if rng.random() < p:
                    ident.can_assume.append(r)
        ident.privesc = bool(rng.random() < profile["p_privesc_primitive"])

    lo_v, hi_v = profile["target_value"]
    targets: dict[str, float] = {}
    targets_by_acc: dict[str, list[str]] = {}
    for a in range(n_acc):
        acc = f"a{a:02d}"
        targets_by_acc[acc] = []
        for t in range(int(profile["targets_per_account"])):
            tid = f"{acc}-ds-{t:02d}"
            targets[tid] = round(float(rng.uniform(lo_v, hi_v)), 2)
            targets_by_acc[acc].append(tid)
    for ident in identities:
        if ident.kind == "admin":
            ident.reads = list(targets_by_acc[acc_of_ident[ident.id]])
        elif ident.kind == "user":
            ident.reads = [t for t in sorted(targets) if rng.random() < profile["p_reads_target"]
                           / n_acc]
        else:
            own = targets_by_acc[acc_of_ident[ident.id]]
            ident.reads = [t for t in own if rng.random() < profile["p_reads_target"]]

    holders = [i.id for i in identities if i.kind != "admin"]
    for w in workloads:
        if rng.random() < profile["p_secret_on_host"]:
            w.stores = [holders[int(rng.integers(len(holders)))]]

    ew = profile["entry_weights"]
    users = [i.id for i in identities if i.kind == "user"]
    entry_weights = {"internet": float(ew["internet"])}
    for u in users:
        entry_weights[f"phish:{u}"] = float(ew["phished_user"]) / len(users)
    n_leak = int(profile.get("n_leaked_keys", 1))
    leaked = sorted({holders[int(rng.integers(len(holders)))] for _ in range(n_leak)})
    for h in leaked:
        entry_weights[f"leak:{h}"] = float(ew["leaked_key"]) / len(leaked)
    total = sum(entry_weights.values())
    entry_weights = {k: v / total for k, v in entry_weights.items()}

    return World(
        profile=profile["name"], subnets=subnets, flows=flows, workloads=workloads,
        identities=identities, targets=targets, component_cves=component_cves,
        instances=instances, entry_weights=entry_weights, forced_internet_facing=forced,
    )
