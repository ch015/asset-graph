"""Graph-based prioritization methods (DESIGN.md §9.3, §9.4). Ĝ and t0 signals only.

Every method returns a full ranking of the observed instances. Shared parts:

- p̂ (§9.3): vulnerability edges p̂ = max(EPSS, kappa * 1[KEV]) (missing EPSS = 0);
  other edges use the defender's per-rule probability from rules/attack-rules-v0.yaml.
- V̂_crit: instances on an entry -> target path of Ĝ_det (every edge present).
- ties and "the rest" follow the B-combo order, whose last key is the common
  tie-break of §9.2.

v0.2 implementation notes (where the design left a choice open):
- h(v) counts actions (edges) on the shortest entry -> precondition path in Ĝ_det;
  an instance whose precondition is unreachable gets h = inf.
- g_priv(v): from the conclusions of v's edges, the forward closure in Ĝ_det
  (each edge assumed to work); value = number of identity-privilege facts plus
  the summed value w_t of target data stores in it, divided by the maximum
  over instances in the environment (0..1).
- G-centrality: action-level Brandes betweenness restricted to entry -> target
  shortest paths, with cost -ln p̂ + 1e-6 per edge (the small hop cost avoids
  zero-cost cycles when p̂ = 1). Sources are weighted by pi_s, targets by w_t.
  Edges with p̂ = 0 are not traversed.
- G-mincut: one minimum cut per (entry s, target t) pair, largest pi_s * w_t
  first (at most `max_pairs` pairs), with unit capacity per vulnerability edge
  and infinite capacity for edges a patch cannot remove. Pairs connected
  through unpatchable edges alone are skipped. Each cut sees the earlier cuts
  as patched; its new instances are appended in B-combo order, then the rest
  in G-reach order.
  The design's capacity -ln(1 - p̂) is not used: with
  kappa = 1 every KEV edge has p̂ = 1 (infinite capacity, never cut) and every
  instance without EPSS has p̂ = 0 (free to cut).
- multi-precondition actions are treated as OR edges from each precondition in
  G-centrality and G-mincut (every rule in rules-v0 has one precondition).
"""

from __future__ import annotations

import heapq
import math
from collections import deque
from collections.abc import Callable

import numpy as np

from asset_graph.model.graph import AttackGraph, on_path_instances, reachable_targets
from asset_graph.model.observed import ObservedGraph
from asset_graph.prioritize.baselines import b_combo
from asset_graph.propagate import Propagator, greedy_select, sample_worlds

KAPPA = 1.0
NOEPSS_TYPE_P = {"remote_code_exec": 0.5, "auth_rce": 0.3, "auth_bypass": 0.3,
                 "client_exec": 0.2, "local_privesc": 0.3, "cred_disclosure": 0.3}
INF = float("inf")


# ----------------------------------------------------------------------------- helpers

def _inst_signal(obs: ObservedGraph) -> dict:
    return {v.instance_id: v.signal for v in obs.vulns}


def p_hat(obs: ObservedGraph, kappa: float = KAPPA, type_p: dict | None = None) -> np.ndarray:
    """Per-action p̂. With `type_p`, vulnerability edges use a fixed value per impact type."""
    sig = _inst_signal(obs)
    out = np.empty(len(obs.graph.actions), dtype=np.float64)
    for ai, a in enumerate(obs.graph.actions):
        if a.vuln_instance is None:
            out[ai] = obs.rule_p.get(a.rule, 1.0)
        else:
            s = sig[a.vuln_instance]
            if type_p is not None:
                out[ai] = type_p.get(s.impact, 0.0)
            else:
                out[ai] = max(s.epss or 0.0, kappa * float(s.kev))
    return np.clip(out, 0.0, 1.0)


def _combo_rank(obs: ObservedGraph) -> tuple[list[str], dict[str, int]]:
    order = b_combo(obs)
    return order, {i: r for r, i in enumerate(order)}


def _filter_first(first: set[str], order: list[str]) -> list[str]:
    return [i for i in order if i in first] + [i for i in order if i not in first]


def hop_distance(g: AttackGraph) -> dict[str, float]:
    """h(v): fewest edges from any entry to the precondition of v's edges in Ĝ_det."""
    by_pre = g.actions_by_pre()
    dist = [INF] * len(g.facts)
    q: deque[int] = deque()
    for f in sorted(g.entries.values()):
        dist[f] = 0.0
        q.append(f)
    while q:
        f = q.popleft()
        for ai in by_pre[f]:
            a = g.actions[ai]
            d = max(dist[p] for p in a.pre)
            if d == INF:
                continue
            if dist[a.post] > d + 1:
                dist[a.post] = d + 1
                q.append(a.post)
    out: dict[str, float] = {}
    for a in g.actions:
        if a.vuln_instance is not None:
            d = max(dist[p] for p in a.pre)
            out[a.vuln_instance] = min(out.get(a.vuln_instance, INF), d)
    return out


def _closure_values(g: AttackGraph, value: np.ndarray) -> np.ndarray | None:
    """For an OR graph (every action has one precondition): for each fact f, the sum of
    `value` over the facts reachable from f (f included). SCC condensation + bitsets.
    Returns None if some action has several preconditions."""
    n = len(g.facts)
    if any(len(a.pre) != 1 for a in g.actions):
        return None
    succ: list[list[int]] = [[] for _ in range(n)]
    for a in g.actions:
        succ[a.pre[0]].append(a.post)
    # iterative Tarjan
    index = [-1] * n
    low = [0] * n
    on = [False] * n
    comp = [-1] * n
    stack: list[int] = []
    order = 0
    n_comp = 0
    for root in range(n):
        if index[root] >= 0:
            continue
        work = [(root, 0)]
        while work:
            v, i = work.pop()
            if i == 0:
                index[v] = low[v] = order
                order += 1
                stack.append(v)
                on[v] = True
            if i < len(succ[v]):
                work.append((v, i + 1))
                w = succ[v][i]
                if index[w] < 0:
                    work.append((w, 0))
                elif on[w]:
                    low[v] = min(low[v], index[w])
                continue
            if low[v] == index[v]:
                while True:
                    w = stack.pop()
                    on[w] = False
                    comp[w] = n_comp
                    if w == v:
                        break
                n_comp += 1
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
    # Tarjan numbers components in reverse topological order: successors first
    words = (n + 63) // 64
    reach = np.zeros((n_comp, words), dtype=np.uint64)
    members: list[list[int]] = [[] for _ in range(n_comp)]
    for v in range(n):
        members[comp[v]].append(v)
    csucc: list[set[int]] = [set() for _ in range(n_comp)]
    for v in range(n):
        for w in succ[v]:
            if comp[w] != comp[v]:
                csucc[comp[v]].add(comp[w])
    one = np.uint64(1)
    for c in range(n_comp):
        for v in members[c]:
            reach[c, v >> 6] |= one << np.uint64(v & 63)
        for d in csucc[c]:
            reach[c] |= reach[d]
    bits = np.unpackbits(reach.view(np.uint8), axis=1, bitorder="little")[:, :n]
    comp_val = bits.astype(np.float64) @ value
    return comp_val[np.array(comp)]


def privesc_gain(g: AttackGraph) -> dict[str, float]:
    """g_priv(v) in [0, 1] (see module notes)."""
    value = np.array([(1.0 if f.kind == "priv" else 0.0) + g.targets.get(i, 0.0)
                      for i, f in enumerate(g.facts)], dtype=np.float64)
    of_inst = g.actions_of_instance()
    raw: dict[str, float] = {}
    fact_val = _closure_values(g, value)
    if fact_val is not None and all(
            len({g.actions[ai].post for ai in acts}) == 1 for acts in of_inst.values()):
        for inst, acts in sorted(of_inst.items()):
            raw[inst] = float(fact_val[g.actions[acts[0]].post])
    else:  # general case: forward closure from the instance's conclusions
        by_pre = g.actions_by_pre()
        for inst, acts in sorted(of_inst.items()):
            have = {g.actions[ai].post for ai in acts}
            q = list(have)
            while q:
                f = q.pop()
                for ai in by_pre[f]:
                    a = g.actions[ai]
                    if a.post not in have and all(p in have for p in a.pre):
                        have.add(a.post)
                        q.append(a.post)
            raw[inst] = float(sum(value[f] for f in have))
    top = max(raw.values(), default=0.0)
    return {i: (v / top if top > 0 else 0.0) for i, v in raw.items()}


# ----------------------------------------------------------------------------- methods

def g_reach(obs: ObservedGraph, rng=None) -> list[str]:
    order, _ = _combo_rank(obs)
    return _filter_first(on_path_instances(obs.graph), order)


def b_exposure(obs: ObservedGraph, rng=None) -> list[str]:
    """§9.2: instances on (observed) internet-facing workloads first, B-combo inside."""
    order, _ = _combo_rank(obs)
    wl = {v.instance_id: v.workload_id for v in obs.vulns}
    return _filter_first({i for i in order if wl[i] in obs.internet_facing}, order)


def g_exposure_hop(obs: ObservedGraph, rng=None) -> list[str]:
    order, rank = _combo_rank(obs)
    h = hop_distance(obs.graph)
    return sorted(order, key=lambda i: (h.get(i, INF), rank[i]))


def factor_score(obs: ObservedGraph, a: int, b: int, c: int, kappa: float = KAPPA
                 ) -> dict[str, float]:
    """score_{a,b,c}(v) of §9.4. p̂_v is the max over v's edges."""
    ph = p_hat(obs, kappa)
    pv: dict[str, float] = {}
    for ai, act in enumerate(obs.graph.actions):
        if act.vuln_instance is not None:
            pv[act.vuln_instance] = max(pv.get(act.vuln_instance, 0.0), float(ph[ai]))
    crit = on_path_instances(obs.graph) if a else set()
    gp = privesc_gain(obs.graph) if b else {}
    h = hop_distance(obs.graph) if c else {}
    out = {}
    for v in obs.vulns:
        i = v.instance_id
        s = pv.get(i, 0.0)
        if a:
            s *= float(i in crit)
        if b:
            s *= 1.0 + gp.get(i, 0.0)
        if c:
            hv = h.get(i, INF)
            s *= 0.0 if hv == INF else 1.0 / (1.0 + hv)
        out[i] = s
    return out


def _factor(a: int, b: int, c: int) -> Callable[..., list[str]]:
    def method(obs: ObservedGraph, rng=None, kappa: float = KAPPA) -> list[str]:
        order, rank = _combo_rank(obs)
        sc = factor_score(obs, a, b, c, kappa)
        return sorted(order, key=lambda i: (-sc[i], rank[i]))
    method.__name__ = f"g_factor_{a}{b}{c}"
    return method


def g_privesc(obs: ObservedGraph, rng=None, kappa: float = KAPPA) -> list[str]:
    """p̂_v * (1 + g_priv(v)), i.e. G-factor[0,1,0]."""
    return _factor(0, 1, 0)(obs, rng, kappa)


def g_centrality(obs: ObservedGraph, rng=None, kappa: float = KAPPA) -> list[str]:
    g = obs.graph
    order, rank = _combo_rank(obs)
    ph = p_hat(obs, kappa)
    cost = [(-math.log(p) + 1e-6) if p > 0 else INF for p in ph]
    by_pre = g.actions_by_pre()
    credit = np.zeros(len(g.actions))
    tw = g.targets
    for entry, s in sorted(g.entries.items()):
        weight = obs.entry_weights.get(entry, 0.0)
        if weight <= 0:
            continue
        dist = {s: 0.0}
        sigma = {s: 1.0}
        preds: dict[int, list[int]] = {}
        done: list[int] = []
        seen: set[int] = set()
        heap = [(0.0, s)]
        while heap:
            d, f = heapq.heappop(heap)
            if f in seen:
                continue
            seen.add(f)
            done.append(f)
            for ai in by_pre[f]:
                c = cost[ai]
                if c == INF:
                    continue
                post = g.actions[ai].post
                nd = d + c
                old = dist.get(post, INF)
                if nd < old - 1e-12:
                    dist[post] = nd
                    sigma[post] = sigma[f]
                    preds[post] = [ai]
                    heapq.heappush(heap, (nd, post))
                elif abs(nd - old) <= 1e-12 and post not in seen:
                    sigma[post] += sigma[f]
                    preds[post].append(ai)
        delta = dict.fromkeys(done, 0.0)
        for f in reversed(done):
            gain = tw.get(f, 0.0) + delta[f]
            for ai in preds.get(f, []):
                pre = next(p for p in g.actions[ai].pre if p in sigma)
                share = sigma[pre] / sigma[f] * gain
                credit[ai] += weight * share
                delta[pre] += share
    score: dict[str, float] = {}
    for ai, a in enumerate(g.actions):
        if a.vuln_instance is not None:
            score[a.vuln_instance] = score.get(a.vuln_instance, 0.0) + float(credit[ai])
    return sorted(order, key=lambda i: (-score.get(i, 0.0), rank[i]))


def _augment(u: int, f: float, sink: int, level: list[int], it: list[int],
             head: list[list[int]], to: list[int], cap: list[float]) -> float:
    if u == sink:
        return f
    while it[u] < len(head[u]):
        e = head[u][it[u]]
        v = to[e]
        if cap[e] > 1e-12 and level[v] == level[u] + 1:
            got = _augment(v, min(f, cap[e]), sink, level, it, head, to, cap)
            if got > 0:
                cap[e] -= got
                cap[e ^ 1] += got
                return got
        it[u] += 1
    return 0.0


def _min_cut(n: int, edges: list[tuple[int, int, float, int]], src: int, sink: int
             ) -> tuple[float, set[int]]:
    """Dinic max flow; returns (cut value, ids of saturated edges crossing the min cut)."""
    head: list[list[int]] = [[] for _ in range(n)]
    to: list[int] = []
    cap: list[float] = []
    for u, v, c, _ in edges:
        head[u].append(len(to))
        to.append(v)
        cap.append(c)
        head[v].append(len(to))
        to.append(u)
        cap.append(0.0)
    flow = 0.0
    while True:
        level = [-1] * n
        level[src] = 0
        q = deque([src])
        while q:
            u = q.popleft()
            for e in head[u]:
                if cap[e] > 1e-12 and level[to[e]] < 0:
                    level[to[e]] = level[u] + 1
                    q.append(to[e])
        if level[sink] < 0:
            break
        it = [0] * n
        while True:
            pushed = _augment(src, INF, sink, level, it, head, to, cap)
            if pushed <= 0:
                break
            flow += pushed
            if flow == INF:
                return INF, set()
    reach = {src}
    q = deque([src])
    while q:
        u = q.popleft()
        for e in head[u]:
            if cap[e] > 1e-12 and to[e] not in reach:
                reach.add(to[e])
                q.append(to[e])
    cut = {eid for k, (u, v, _, eid) in enumerate(edges) if u in reach and v not in reach}
    return flow, cut


def g_mincut(obs: ObservedGraph, rng=None, max_pairs: int = 200) -> list[str]:
    g = obs.graph
    order, rank = _combo_rank(obs)
    patched: set[str] = set()
    ranking: list[str] = []
    big = float(len(g.actions) + 1)  # larger than any cut made of vulnerability edges
    unpatchable = AttackGraph(g.facts, [a for a in g.actions if a.vuln_instance is None],
                              g.entries, g.targets)
    n = len(g.facts)
    src, sink = n, n + 1
    pairs = []
    for entry, s in sorted(g.entries.items()):
        always = reachable_targets(unpatchable, s)
        for t in sorted(g.targets):
            if t not in always:  # otherwise no patch can cut this pair
                pairs.append((-obs.entry_weights.get(entry, 0.0) * g.targets[t], entry, s, t))
    # one cut per (entry, target) pair, largest pi_s * w_t first; later cuts see earlier ones
    for _, _, s, t in sorted(pairs)[:max_pairs]:
        edges = [(src, s, big * 10, -1), (t, sink, big * 10, -1)]
        for ai, a in enumerate(g.actions):
            if a.vuln_instance is not None and a.vuln_instance in patched:
                continue
            c = 1.0 if a.vuln_instance is not None else big
            for p in a.pre:
                edges.append((p, a.post, c, ai))
        value, cut = _min_cut(n + 2, edges, src, sink)
        insts = {g.actions[ai].vuln_instance for ai in cut if ai >= 0} - {None}
        if value <= 0 or not insts:
            continue
        new = sorted(insts, key=lambda i: rank[i])
        ranking += new
        patched |= set(new)
    rest = [i for i in g_reach(obs) if i not in patched]
    return ranking + rest


def _greedy(obs: ObservedGraph, rng, p: np.ndarray, m_sel: int, k_greedy: int) -> list[str]:
    if rng is None:
        raise ValueError("G-greedy needs the select stream")
    order, rank = _combo_rank(obs)
    cands = sorted(on_path_instances(obs.graph), key=lambda i: rank[i])
    if not cands:
        return order
    worlds = sample_worlds(p, obs.entry_weights, m_sel, rng)
    prop = Propagator(obs.graph, worlds)
    picks, fill = greedy_select(prop, cands, rank, k_greedy)
    head = picks + fill
    used = set(head)
    return head + [i for i in order if i not in used]


def g_greedy(obs: ObservedGraph, rng=None, m_sel: int = 512, k_greedy: int = 20,
             kappa: float = KAPPA) -> list[str]:
    return _greedy(obs, rng, p_hat(obs, kappa), m_sel, k_greedy)


def g_greedy_noepss(obs: ObservedGraph, rng=None, m_sel: int = 512, k_greedy: int = 20,
                    type_p: dict | None = None) -> list[str]:
    return _greedy(obs, rng, p_hat(obs, type_p=type_p or NOEPSS_TYPE_P), m_sel, k_greedy)


GRAPH_METHODS: dict[str, Callable[..., list[str]]] = {
    "B-exposure": b_exposure,
    "G-reach": g_reach,
    "G-exposure-hop": g_exposure_hop,
    "G-privesc": g_privesc,
    "G-centrality": g_centrality,
    "G-mincut": g_mincut,
    "G-greedy": g_greedy,
    "G-greedy-noepss": g_greedy_noepss,
}
for _a in (0, 1):
    for _b in (0, 1):
        for _c in (0, 1):
            GRAPH_METHODS[f"G-factor-{_a}{_b}{_c}"] = _factor(_a, _b, _c)

GRAPH_NEEDS_RNG = {"G-greedy": "select", "G-greedy-noepss": "select"}
