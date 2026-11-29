"""Observation noise and rule mismatch (DESIGN.md §6.1, §6.2 step 12, §6.6).

Two transforms separate the defender's view from the truth:

1. `observe(world, noise, rng)` turns the true structural world W* into the
   defender's inventory Ŵ. Each structural relationship is dropped with
   probability rho_miss, and round(count x rho_spur) relationships of the same
   type that do not exist are added uniformly at random. Relationship types:
   internet exposure, workload-to-workload flows, run-as identity, stored
   credentials, role trust (assume), privilege-escalation permission, and
   data-store read permission. The vulnerability inventory (which CVE
   instances exist) is not perturbed: every method, score baselines included,
   ranks the same instance list. rho_stale (previous epoch) is not implemented.

2. `rule_mismatch(...)` makes R* differ from R̂. R_false: round(eta_false x
   |observed attack edges|) observed edges of the rules listed in the variant
   file are blocked in reality and removed from G*. R_hidden: hidden-rule
   edges that the defender's rules cannot produce are added to G* until they
   make up eta_hidden of its attack edges.

Ĝ = R̂(Ŵ) and G* = R*(W*). With all four rates at 0, Ĝ has the same structure
as G* (v0.1 behaviour). Both transforms draw only from the `noise` stream.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import yaml

from asset_graph.model.graph import AttackGraph
from asset_graph.synth.world import World

EDGE_TYPES = ("exposure", "lateral", "run_as", "stores", "assume", "privesc", "reads")
ATTACK_RULES = frozenset({"R1", "R1c", "R2", "R3", "R4", "R5", "R6", "R7", "R8"})


@dataclass(frozen=True)
class Noise:
    rho_miss: float = 0.0
    rho_spur: float = 0.0
    eta_hidden: float = 0.0
    eta_false: float = 0.0

    @classmethod
    def from_cfg(cls, cfg: dict | None) -> Noise:
        cfg = dict(cfg or {})
        unknown = set(cfg) - {"rho_miss", "rho_spur", "eta_hidden", "eta_false"}
        if unknown:
            raise ValueError(f"unknown noise keys {sorted(unknown)} (rho_stale is not implemented)")
        out = cls(**{k: float(v) for k, v in cfg.items()})
        for k, v in out.__dict__.items():
            if not 0.0 <= v < 1.0:
                raise ValueError(f"noise {k}={v} must be in [0, 1)")
        return out

    @property
    def structural_zero(self) -> bool:
        return self.rho_miss == 0.0 and self.rho_spur == 0.0

    @property
    def rules_zero(self) -> bool:
        return self.eta_hidden == 0.0 and self.eta_false == 0.0

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def load_variants(path: Path) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != "variants-v0":
        raise ValueError(f"{path}: expected variants-v0")
    return data


def structural_edges(world: World) -> dict[str, list[tuple]]:
    return {
        "exposure": [(w.id,) for w in world.workloads if w.internet_facing],
        "lateral": world.lateral_pairs(),
        "run_as": [(w.id, w.run_as) for w in world.workloads if w.run_as],
        "stores": [(w.id, h) for w in world.workloads for h in w.stores],
        "assume": [(i.id, r) for i in world.identities for r in i.can_assume],
        "privesc": [(i.id,) for i in world.identities if i.privesc and i.kind != "admin"],
        "reads": [(i.id, t) for i in world.identities for t in i.reads],
    }


def _candidates(world: World, etype: str, existing: set[tuple]) -> list[tuple]:
    wl = [w.id for w in world.workloads]
    roles = [i.id for i in world.identities if i.kind in ("role", "admin")]
    non_admin = [i.id for i in world.identities if i.kind != "admin"]
    if etype == "exposure":
        c = [(w,) for w in wl]
    elif etype == "lateral":
        c = [(a, b) for a in wl for b in wl if a != b]
    elif etype == "run_as":
        has = {e[0] for e in existing}
        c = [(w, r) for w in wl if w not in has for r in roles]
    elif etype == "stores":
        c = [(w, h) for w in wl for h in non_admin]
    elif etype == "assume":
        c = [(i, r) for i in non_admin for r in roles if r != i]
    elif etype == "privesc":
        c = [(i,) for i in non_admin]
    elif etype == "reads":
        c = [(i.id, t) for i in world.identities for t in sorted(world.targets)]
    else:
        raise KeyError(etype)
    return [x for x in c if x not in existing]


def observe(world: World, noise: Noise, rng: np.random.Generator) -> tuple[World, dict]:
    """Ŵ and per-type counts {type: {true, missed, spurious}}."""
    edges = structural_edges(world)
    kept: dict[str, list[tuple]] = {}
    stats: dict[str, dict] = {}
    for etype in EDGE_TYPES:
        es = edges[etype]
        drop = rng.random(len(es)) < noise.rho_miss
        keep = [e for e, d in zip(es, drop, strict=True) if not d]
        n_add = int(round(len(es) * noise.rho_spur))
        added: list[tuple] = []
        if n_add:
            cands = _candidates(world, etype, set(es))
            if etype == "run_as":  # one run-as identity per workload
                picked: dict[str, tuple] = {}
                for j in rng.permutation(len(cands)):
                    w = cands[int(j)][0]
                    if w not in picked:
                        picked[w] = cands[int(j)]
                    if len(picked) == n_add:
                        break
                added = sorted(picked.values())
            else:
                n_add = min(n_add, len(cands))
                added = sorted(cands[int(j)] for j in rng.choice(len(cands), n_add, replace=False))
        kept[etype] = keep + added
        stats[etype] = {"true": len(es), "missed": int(drop.sum()), "spurious": len(added)}
    obs = copy.deepcopy(world)
    exposed = {e[0] for e in kept["exposure"]}
    run_as = {e[0]: e[1] for e in kept["run_as"]}
    stores: dict[str, list[str]] = {}
    for w, h in kept["stores"]:
        stores.setdefault(w, []).append(h)
    for w in obs.workloads:
        w.internet_facing = w.id in exposed
        w.run_as = run_as.get(w.id)
        w.stores = sorted(set(stores.get(w.id, [])))
    assume: dict[str, list[str]] = {}
    for i, r in kept["assume"]:
        assume.setdefault(i, []).append(r)
    privesc = {e[0] for e in kept["privesc"]}
    reads: dict[str, list[str]] = {}
    for i, t in kept["reads"]:
        reads.setdefault(i, []).append(t)
    for ident in obs.identities:
        ident.can_assume = sorted(set(assume.get(ident.id, [])))
        ident.privesc = ident.id in privesc
        ident.reads = sorted(set(reads.get(ident.id, [])))
    obs.lateral = sorted(set(kept["lateral"]))
    return obs, stats


def action_key(g: AttackGraph, ai: int) -> tuple:
    a = g.actions[ai]
    return (a.rule, tuple(sorted(g.facts[p].id for p in a.pre)), g.facts[a.post].id,
            a.vuln_instance)


def _hidden_candidates(world: World, variants: dict) -> list[tuple[str, str, str, str, str]]:
    """(rule, pre fact id, pre kind, post fact id, post kind) for each hidden-rule edge."""
    hidden = variants["hidden"]
    out = []
    flows = set(world.lateral_pairs())
    if "H1" in hidden:  # same-subnet movement the flow inventory does not model
        for w in world.workloads:
            for w2 in world.workloads:
                if w.id != w2.id and w.subnet == w2.subnet and (w.id, w2.id) not in flows:
                    out.append(("H1", f"exec_low:{w.id}", "exec_low", f"net:{w2.id}", "net"))
    if "H2" in hidden:  # undocumented privilege-escalation primitive
        for i in world.identities:
            if i.kind != "admin" and not i.privesc:
                out.append(("H2", f"priv:{i.id}", "priv", f"priv:{i.admin}", "priv"))
    if "H3" in hidden:  # stored credential readable without root
        for w in world.workloads:
            for h in w.stores:
                out.append(("H3", f"exec_low:{w.id}", "exec_low", f"priv:{h}", "priv"))
    return out


def rule_mismatch(g_true: AttackGraph, g_obs: AttackGraph, world: World, variants: dict,
                  noise: Noise, rng: np.random.Generator) -> tuple[AttackGraph, dict]:
    """G* = (R̂ ∖ R_false) ∪ R_hidden applied to W*; returns (G*, realized counts)."""
    false_rules = set(variants["false_rules"])
    n_obs_attack = sum(a.rule in ATTACK_RULES for a in g_obs.actions)
    eligible = [ai for ai, a in enumerate(g_obs.actions) if a.rule in false_rules]
    n_f = min(int(round(noise.eta_false * n_obs_attack)), len(eligible))
    chosen = sorted(int(j) for j in rng.choice(len(eligible), n_f, replace=False)) if n_f else []
    false_keys = {action_key(g_obs, eligible[j]) for j in chosen}

    keep = [ai for ai in range(len(g_true.actions)) if action_key(g_true, ai) not in false_keys]
    n_true_attack = sum(g_true.actions[ai].rule in ATTACK_RULES for ai in keep)
    cands = _hidden_candidates(world, variants)
    want = noise.eta_hidden / (1.0 - noise.eta_hidden) * n_true_attack
    n_h = min(int(round(want)), len(cands))
    hidden = sorted(int(j) for j in rng.choice(len(cands), n_h, replace=False)) if n_h else []

    g = AttackGraph()
    for f in g_true.facts:
        g.fact(f.id, f.kind)
    g.entries = dict(g_true.entries)
    g.targets = dict(g_true.targets)
    for ai in keep:
        a = g_true.actions[ai]
        g.add_action(a.rule, list(a.pre), a.post, a.vuln_instance)
    for j in hidden:
        rule, pre, pre_kind, post, post_kind = cands[j]
        g.add_action(rule, [g.fact(pre, pre_kind)], g.fact(post, post_kind))
    removed_in_truth = len(g_true.actions) - len(keep)
    n_attack = n_true_attack + n_h
    info = {
        "false_edges_chosen": n_f,
        "false_edges_removed_from_truth": removed_in_truth,  # < chosen if a chosen edge is spurious
        "observed_attack_edges": n_obs_attack,
        "eta_false_realized": n_f / n_obs_attack if n_obs_attack else 0.0,
        "hidden_edges": n_h,
        "hidden_candidates": len(cands),
        "true_attack_edges": n_attack,
        "eta_hidden_realized": n_h / n_attack if n_attack else 0.0,
    }
    return g, info
