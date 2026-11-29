"""Rule engine v0: derive the AND/OR attack graph from a structural world.

Rules R1-R8 follow DESIGN.md §8.3; their metadata and default probabilities
are in rules/attack-rules-v0.yaml. Each action records its rule so the truth
model can assign p*_e, and vulnerability actions record the instance that
patching removes.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from asset_graph.model.graph import AttackGraph

# impact type -> rule (DESIGN.md §8.3 v0.1 memo). auth_rce and client_exec use
# R1 too: their extra precondition (a low-privilege account, a user or service
# opening attacker content) is not a separate fact in v0.1 and is reflected only
# in a lower truth-model beta_type.
VULN_IMPACT_RULE = {
    "remote_code_exec": "R1",
    "auth_rce": "R1",
    "auth_bypass": "R1",
    "client_exec": "R1",
    "cred_disclosure": "R1c",
    "local_privesc": "R6",
}


def load_rules(path: Path) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data.get("version") != "rules-v0":
        raise ValueError(f"{path}: expected rules-v0")
    return data["rules"]


def derive(world, impact_of: dict[str, str]) -> AttackGraph:
    """Build the attack graph. `world` is a synth.world.World (duck-typed)."""
    g = AttackGraph()
    by_id = {w.id: w for w in world.workloads}

    for entry in sorted(world.entry_weights):
        g.entries[entry] = g.fact(f"entry:{entry}", "entry")
    for t, w in sorted(world.targets.items()):
        g.targets[g.fact(f"data:{t}", "data")] = float(w)

    def net(w):
        return g.fact(f"net:{w}", "net")

    def lo(w):
        return g.fact(f"exec_low:{w}", "exec_low")

    def hi(w):
        return g.fact(f"exec_high:{w}", "exec_high")

    def priv(i):
        return g.fact(f"priv:{i}", "priv")

    # entry points
    internet = g.entries.get("internet")
    for entry, fidx in sorted(g.entries.items()):
        if entry.startswith(("phish:", "leak:")):
            g.add_action("ENTRY", [fidx], priv(entry.split(":", 1)[1]))
    # EXPOSE
    if internet is not None:
        for w in world.workloads:
            if w.internet_facing:
                g.add_action("EXPOSE", [internet], net(w.id))
    # vulnerability rules R1 / R1c / R6, one action per instance (R1c: per stored credential)
    for inst_id, cve, _comp, wid in world.instances:
        rule = VULN_IMPACT_RULE.get(impact_of[cve])
        w = by_id[wid]
        if rule == "R1":
            g.add_action("R1", [net(wid)], lo(wid), inst_id)
        elif rule == "R1c":
            for holder in w.stores:
                g.add_action("R1c", [net(wid)], priv(holder), inst_id)
        elif rule == "R6":
            g.add_action("R6", [lo(wid)], hi(wid), inst_id)
    for w in world.workloads:
        # R2: run-as identity via the instance metadata service
        if w.run_as:
            g.add_action("R2", [lo(w.id)], priv(w.run_as))
        # R3: stored credentials need high-privilege execution
        for holder in w.stores:
            g.add_action("R3", [hi(w.id)], priv(holder))
        # high-privilege execution implies low-privilege execution
        g.add_action("IMPLY", [hi(w.id)], lo(w.id))
        # R8: lateral movement along allowed flows
        for src, dst in world.flows:
            if w.subnet != src:
                continue
            for w2 in world.workloads:
                if w2.subnet == dst and w2.id != w.id:
                    g.add_action("R8", [lo(w.id)], net(w2.id))
    for ident in world.identities:
        for r in ident.can_assume:
            g.add_action("R4", [priv(ident.id)], priv(r))
        if ident.privesc and ident.kind != "admin":
            g.add_action("R5", [priv(ident.id)], priv("role-admin"))
        for t in ident.reads:
            g.add_action("R7", [priv(ident.id)], g.fact_index(f"data:{t}"))
    return g
