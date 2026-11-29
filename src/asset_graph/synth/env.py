"""Assemble one synthetic environment: synth(theta, s) -> (G*, Ĝ, meta) (DESIGN.md §6.2)."""

from __future__ import annotations

import copy
from dataclasses import dataclass

from asset_graph.attack.rules import derive
from asset_graph.model.graph import on_path_instances
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.truth import TrueGraph
from asset_graph.model.vuln import ObservedVuln, Signal
from asset_graph.seeds import stream
from asset_graph.synth.observe import Noise, observe, rule_mismatch
from asset_graph.synth.outcome import Outcomes
from asset_graph.synth.pool import Pool
from asset_graph.synth.truth import true_probabilities
from asset_graph.synth.world import World, generate, generate_multi


@dataclass(frozen=True)
class Environment:
    seed: int
    world: World
    true: TrueGraph
    observed: ObservedGraph
    on_path: frozenset[str]  # V_crit on G*_det
    meta: dict


def make_environment(profile: dict, rules: dict, signals: dict[str, Signal], out: Outcomes,
                     pool: Pool, seed: int, noise: Noise | None = None,
                     variants: dict | None = None, truth_model: str | None = None
                     ) -> Environment:
    noise = noise or Noise()
    rng = stream(seed, "synth")
    world = generate_multi(profile, pool, rng) if "accounts" in profile else generate(
        profile, pool, rng)
    used = sorted({cve for _, cve, _, _ in world.instances})
    impact_of = {c: signals[c].impact for c in used}
    g_base = derive(world, impact_of)
    # Ĝ = R̂(Ŵ), G* = R*(W*) (DESIGN.md §6.1). Structural noise uses the `noise` stream and
    # rule mismatch its own stream on R̂(W*), so G* is the same at every rho (paired sweeps)
    nrng = stream(seed, "noise")
    obs_world, noise_stats = (world, None) if noise.structural_zero else observe(
        world, noise, nrng)
    g_obs = copy.deepcopy(g_base) if noise.structural_zero else derive(obs_world, impact_of)
    mismatch = None
    g = g_base
    truth_rules = rules
    if not noise.rules_zero:
        if variants is None:
            raise ValueError("eta_hidden/eta_false need a rules variants file")
        g, mismatch = rule_mismatch(g_base, g_obs, world, variants, noise,
                                    stream(seed, "rule_mismatch"))
        truth_rules = {**rules, **variants["hidden"]}
    truth = dict(profile["truth"])
    if truth_model:
        truth["model"] = truth_model
    cve_of_instance = {i: c for i, c, _, _ in world.instances}
    y = {c: int(c in out.positives) for c in used}
    # deletion rule (a): a CVE removed from KEV before t0+delta keeps its observed
    # KEV(t0) = 1, but its "known exploited" truth component is 0
    kev_truth = {c: bool(signals[c].kev and c not in out.deleted) for c in used}
    # own stream (review m-03): generator changes must not move the truth noise eps_e
    p = true_probabilities(g, truth_rules, truth, signals, y, cve_of_instance, kev_truth,
                           stream(seed, "truth"))
    true = TrueGraph(g, p, dict(world.entry_weights), y, {c: pool.stratum_of[c] for c in used})
    vulns = tuple(
        ObservedVuln(i, c, comp, w, signals[c]) for i, c, comp, w in world.instances
    )
    # Ĝ never shares objects with G* (review m-04): a method that mutates it cannot touch G*
    observed = ObservedGraph(
        graph=g_obs, vulns=vulns,
        internet_facing=frozenset(w.id for w in obs_world.workloads if w.internet_facing),
        entry_weights=dict(world.entry_weights),
        rule_p={r: float(v["p"]) for r, v in sorted(rules.items()) if v["p"] != "vuln"},
    )
    on_path = frozenset(on_path_instances(g))
    on_path_obs = on_path_instances(g_obs)
    n_inst = len(world.instances)
    strata_inst = {"L1": 0, "L2": 0, "L3": 0}
    for _, c, _, _ in world.instances:
        strata_inst[pool.stratum_of[c][:2]] += 1
    meta = {
        "seed": seed,
        "profile": profile["name"],
        "counts": world.structural_counts(),
        "graph": {"facts": len(g.facts), "actions": len(g.actions),
                  "vuln_actions": sum(a.vuln_instance is not None for a in g.actions)},
        "n_cves": len(used),
        "instances_by_stratum": strata_inst,
        "share_L1": strata_inst["L1"] / n_inst if n_inst else 0.0,
        "share_L2": strata_inst["L2"] / n_inst if n_inst else 0.0,
        "cvss_missing_share": (
            sum(signals[c].cvss_score is None for _, c, _, _ in world.instances) / n_inst
            if n_inst else 0.0
        ),
        "kev_deleted_cves": sum(c in out.deleted for c in used),
        # review M-03: how much "CVSS missing" overlaps with "off-path"
        "on_path_rate": _on_path_rate(world, signals, on_path),
        "impact_counts": _impact_counts(world, signals),
        "f_on": len(on_path) / n_inst if n_inst else 0.0,
        # V̂_crit on Ĝ_det and how well it matches V_crit (v0.2)
        "f_on_observed": len(on_path_obs) / n_inst if n_inst else 0.0,
        "on_path_observed_overlap": len(on_path & on_path_obs),
        "truth_model": truth["model"],
        "noise": noise.as_dict(),
        "noise_structural": noise_stats,
        "rule_mismatch": mismatch,
        # review m-11: p_internet_facing is not the realized exposure when this is True
        "forced_internet_facing": world.forced_internet_facing,
        "internet_facing_workloads": sum(w.internet_facing for w in world.workloads),
        # review m-07: realized strata and approximate inclusion probabilities
        "pool_draws": sum(len(v) for v in world.component_cves.values()),
        "cves_by_stratum": {g: sum(pool.stratum_of[c][:2] == g for c in used)
                            for g in ("L1", "L2", "L3")},
        "approx_inclusion_prob": pool.approx_inclusion(
            sum(len(v) for v in world.component_cves.values())),
    }
    return Environment(seed, world, true, observed, on_path, meta)


def _on_path_rate(world: World, signals: dict[str, Signal], on_path: frozenset[str]) -> dict:
    present = [i for i, c, _, _ in world.instances if signals[c].cvss_score is not None]
    missing = [i for i, c, _, _ in world.instances if signals[c].cvss_score is None]

    def rate(xs):
        return sum(i in on_path for i in xs) / len(xs) if xs else None

    return {"cvss_present": rate(present), "cvss_missing": rate(missing),
            "n_present": len(present), "n_missing": len(missing),
            "on_path_cvss_present": sum(i in on_path for i in present),
            "on_path_cvss_missing": sum(i in on_path for i in missing)}


def _impact_counts(world: World, signals: dict[str, Signal]) -> dict[str, int]:
    out: dict[str, int] = {}
    for _, c, _, _ in world.instances:
        out[signals[c].impact] = out.get(signals[c].impact, 0) + 1
    return dict(sorted(out.items()))
