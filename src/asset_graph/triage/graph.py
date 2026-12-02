"""Attack graph for a real inventory (DESIGN.md §18.3).

Same fact names, rules and probabilities as the research generator (`attack/rules.py`,
rules/attack-rules-v0.yaml), so every prioritization method runs unchanged. Two additions
for real inventories:

- Network reach goes through hub facts. Each destination workload has a set of workloads
  allowed to reach it (Kubernetes NetworkPolicy, zone flows); destinations with the same
  source set share one hub: `exec_low:src -R8-> net-hub:N -FLOW-> net:dst`. This keeps the
  edge count linear in the number of workloads for a flat network (the research generator
  lists every workload pair). A lateral move therefore counts as two hops in h(v).
- HOST: code execution on a workload that holds a crown jewel reaches that jewel
  (`exec_low:w -HOST-> data:t`, p = 1). The research generator reaches data only through
  identities (R7).
- EXEC: an identity that may run code in workloads (Kubernetes cluster admin: all of them;
  a namespace takeover: that namespace's) reaches code execution there
  (`priv:i -EXEC-> exec_low:w`, p = 1). Review v0.3 M-04: without it a crown jewel given
  only by `hosts` was unreachable through Kubernetes privilege escalation.
- NOSTEP: an instance whose impact type gives no modeled step on its workload (DoS, "other",
  or a credential disclosure where no credentials are stored) still gets an edge from its
  precondition (`net:w`, or `exec_low:w` for a local vector) to a dead-end fact
  `effect:w`. It never lies on a path to a crown jewel, but h(v) is defined, so
  G-exposure-hop orders it by its distance from the entry points instead of putting an
  internet-facing KEV last (review v0.3 M-01).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from asset_graph.attack.rules import VULN_IMPACT_RULE
from asset_graph.model.graph import AttackGraph

# rules/attack-rules-v0.yaml defaults for non-vulnerability edges (tests check they agree),
# plus the two triage-only rules
RULE_P = {"ENTRY": 1.0, "EXPOSE": 1.0, "IMPLY": 1.0, "R2": 0.9, "R3": 0.8, "R4": 0.9,
          "R5": 0.7, "R7": 0.95, "R8": 1.0, "FLOW": 1.0, "HOST": 1.0, "EXEC": 1.0,
          "NOSTEP": 1.0}


@dataclass
class TWorkload:
    id: str
    zone: str
    internet_facing: bool
    run_as: str | None
    stores: list[str] = field(default_factory=list)


@dataclass
class TIdentity:
    id: str
    kind: str  # user | role | admin
    admin: str | None = None  # the admin identity an R5 edge reaches
    privesc: bool = False
    can_assume: set[str] = field(default_factory=set)
    reads: set[str] = field(default_factory=set)
    execs: set[str] = field(default_factory=set)  # workloads it can run code in (EXEC)


def derive_triage(workloads: list[TWorkload], identities: dict[str, TIdentity],
                  targets: dict[str, float], hosts: dict[str, list[str]],
                  sources: dict[str, frozenset[str]], instances: list[tuple[str, str, str]],
                  impact_of: dict[str, str], entries: dict[str, float],
                  local_cves: frozenset[str] = frozenset()) -> AttackGraph:
    """instances: (instance_id, cve, workload_id); sources: dst workload -> allowed sources.

    local_cves: CVEs whose vector needs local access (AV:L/AV:P); their NOSTEP edge starts
    at code execution on the workload instead of network access.
    """
    g = AttackGraph()
    by_id = {w.id: w for w in workloads}
    for e in sorted(entries):
        g.entries[e] = g.fact(f"entry:{e}", "entry")
    for t, v in sorted(targets.items()):
        g.targets[g.fact(f"data:{t}", "data")] = float(v)

    def net(w):
        return g.fact(f"net:{w}", "net")

    def lo(w):
        return g.fact(f"exec_low:{w}", "exec_low")

    def hi(w):
        return g.fact(f"exec_high:{w}", "exec_high")

    def priv(i):
        return g.fact(f"priv:{i}", "priv")

    internet = g.entries.get("internet")
    for e, f in sorted(g.entries.items()):
        if e.startswith(("phish:", "leak:")):
            g.add_action("ENTRY", [f], priv(e.split(":", 1)[1]))
    if internet is not None:
        for w in workloads:
            if w.internet_facing:
                g.add_action("EXPOSE", [internet], net(w.id))
    for inst, cve, wid in instances:
        rule = VULN_IMPACT_RULE.get(impact_of[cve])
        w = by_id[wid]
        if rule == "R1":
            g.add_action("R1", [net(wid)], lo(wid), inst)
        elif rule == "R1c" and w.stores:
            for holder in w.stores:
                g.add_action("R1c", [net(wid)], priv(holder), inst)
        elif rule == "R6":
            g.add_action("R6", [lo(wid)], hi(wid), inst)
        else:
            pre = lo(wid) if cve in local_cves else net(wid)
            g.add_action("NOSTEP", [pre], g.fact(f"effect:{wid}", "effect"), inst)
    for w in workloads:
        if w.run_as:
            g.add_action("R2", [lo(w.id)], priv(w.run_as))
        for holder in w.stores:
            g.add_action("R3", [hi(w.id)], priv(holder))
        g.add_action("IMPLY", [hi(w.id)], lo(w.id))
    groups: dict[frozenset[str], list[str]] = {}
    for dst in sorted(sources):
        if sources[dst]:
            groups.setdefault(sources[dst], []).append(dst)
    for n, (src_set, dsts) in enumerate(sorted(groups.items(), key=lambda kv: kv[1])):
        hub = g.fact(f"net-hub:{n}", "net")
        for src in sorted(src_set):
            g.add_action("R8", [lo(src)], hub)
        for dst in dsts:
            g.add_action("FLOW", [hub], net(dst))
    for t, ws in sorted(hosts.items()):
        for w in ws:
            g.add_action("HOST", [lo(w)], g.fact_index(f"data:{t}"))
    for iid in sorted(identities):
        ident = identities[iid]
        for r in sorted(ident.can_assume):
            if r != iid:
                g.add_action("R4", [priv(iid)], priv(r))
        if ident.privesc and ident.kind != "admin" and ident.admin:
            g.add_action("R5", [priv(iid)], priv(ident.admin))
        for w in sorted(ident.execs):
            if w in by_id:
                g.add_action("EXEC", [priv(iid)], lo(w))
        for t in sorted(ident.reads):
            if t in targets:
                g.add_action("R7", [priv(iid)], g.fact_index(f"data:{t}"))
    return g


# ----------------------------------------------------------------------------- explanations

INF = float("inf")


def shortest_paths(g: AttackGraph):
    """Forward BFS from entries and backward BFS from targets (edge counts).

    Returns (dist_from_entry, parent_action, dist_to_target, next_action). Every rule has a
    single precondition, so a fact path is a chain of actions.
    """
    by_pre = g.actions_by_pre()
    dist = [INF] * len(g.facts)
    parent: list[int | None] = [None] * len(g.facts)
    q: deque[int] = deque()
    for f in sorted(g.entries.values()):
        dist[f] = 0
        q.append(f)
    while q:
        f = q.popleft()
        for ai in by_pre[f]:
            a = g.actions[ai]
            if dist[a.post] == INF:
                dist[a.post] = dist[f] + 1
                parent[a.post] = ai
                q.append(a.post)
    by_post: dict[int, list[int]] = {}
    for ai, a in enumerate(g.actions):
        by_post.setdefault(a.post, []).append(ai)
    tdist = [INF] * len(g.facts)
    nxt: list[int | None] = [None] * len(g.facts)
    q = deque()
    for t in sorted(g.targets):
        tdist[t] = 0
        q.append(t)
    while q:
        f = q.popleft()
        for ai in by_post.get(f, ()):
            for p in g.actions[ai].pre:
                if tdist[p] == INF:
                    tdist[p] = tdist[f] + 1
                    nxt[p] = ai
                    q.append(p)
    return dist, parent, tdist, nxt


def path_through(g: AttackGraph, ai: int, sp) -> list[int] | None:
    """Actions of a shortest entry -> ... -> action ai -> ... -> target chain, or None."""
    dist, parent, tdist, nxt = sp
    a = g.actions[ai]
    pre = a.pre[0]
    if dist[pre] == INF or tdist[a.post] == INF:
        return None
    head = []
    f = pre
    while parent[f] is not None:
        head.append(parent[f])
        f = g.actions[parent[f]].pre[0]
    tail = []
    f = a.post
    while nxt[f] is not None:
        tail.append(nxt[f])
        f = g.actions[nxt[f]].post
    return list(reversed(head)) + [ai] + tail


def fact_label(fid: str) -> str:
    kind, _, rest = fid.partition(":")
    return {
        "entry": "start: " + rest,
        "net": "network access to " + rest,
        "net-hub": "allowed network flow",
        "exec_low": "code execution on " + rest,
        "exec_high": "root/admin execution on " + rest,
        "priv": "privileges of " + rest,
        "data": "crown jewel " + rest,
        "effect": "no further modeled step on " + rest,
    }.get(kind, fid)


def jewels_reachable(g: AttackGraph) -> list[set[int]]:
    """For each fact, the target facts derivable from it (backward BFS from each target)."""
    by_post: dict[int, list[int]] = {}
    for ai, a in enumerate(g.actions):
        by_post.setdefault(a.post, []).append(ai)
    out: list[set[int]] = [set() for _ in g.facts]
    for t in g.targets:
        seen = {t}
        q = deque([t])
        while q:
            f = q.popleft()
            out[f].add(t)
            for ai in by_post.get(f, ()):
                for p in g.actions[ai].pre:
                    if p not in seen:
                        seen.add(p)
                        q.append(p)
    return out

