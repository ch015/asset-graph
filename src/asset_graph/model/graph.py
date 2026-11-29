"""AND/OR attack graph (DESIGN.md §7.1, §8.3).

Fact nodes are OR nodes: a fact holds if any action concluding it fires.
Action nodes are AND nodes: an action fires if all its precondition facts
hold and the action "works" in the sampled world.

This module carries structure only, no probabilities, so it can be shared
by the true and observed views.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Fact:
    id: str  # e.g. "exec_low:wl-003"
    kind: str  # entry | net | exec_low | exec_high | priv | data


@dataclass(frozen=True)
class Action:
    id: str
    rule: str  # EXPOSE, R1..R8, ENTRY
    pre: tuple[int, ...]  # fact indices (AND)
    post: int  # fact index
    vuln_instance: str | None = None  # patching this instance disables the action


@dataclass
class AttackGraph:
    facts: list[Fact] = field(default_factory=list)
    actions: list[Action] = field(default_factory=list)
    entries: dict[str, int] = field(default_factory=dict)  # entry id -> fact index
    targets: dict[int, float] = field(default_factory=dict)  # fact index -> value w_t
    _index: dict[str, int] = field(default_factory=dict, repr=False)

    def fact(self, fact_id: str, kind: str) -> int:
        idx = self._index.get(fact_id)
        if idx is None:
            idx = len(self.facts)
            self.facts.append(Fact(fact_id, kind))
            self._index[fact_id] = idx
        return idx

    def fact_index(self, fact_id: str) -> int:
        return self._index[fact_id]

    def add_action(
        self, rule: str, pre: list[int], post: int, vuln_instance: str | None = None
    ) -> int:
        aid = f"{rule}#{len(self.actions)}"
        self.actions.append(Action(aid, rule, tuple(sorted(set(pre))), post, vuln_instance))
        return len(self.actions) - 1

    def actions_by_pre(self) -> list[list[int]]:
        """For each fact, the actions that use it as a precondition."""
        out: list[list[int]] = [[] for _ in self.facts]
        for ai, a in enumerate(self.actions):
            for f in a.pre:
                out[f].append(ai)
        return out

    def actions_of_instance(self) -> dict[str, list[int]]:
        out: dict[str, list[int]] = {}
        for ai, a in enumerate(self.actions):
            if a.vuln_instance is not None:
                out.setdefault(a.vuln_instance, []).append(ai)
        return out


def deterministic_closure(g: AttackGraph) -> tuple[set[int], set[int]]:
    """Facts derivable when every action works and every entry is active.

    Returns (derivable facts, enabled actions). Used for G*_det / Ĝ_det.
    """
    by_pre = g.actions_by_pre()
    have: set[int] = set(g.entries.values())
    enabled: set[int] = set()
    queue = list(have)
    # actions with no preconditions (none are generated today, kept for safety)
    for ai, a in enumerate(g.actions):
        if not a.pre and ai not in enabled:
            enabled.add(ai)
            if a.post not in have:
                have.add(a.post)
                queue.append(a.post)
    while queue:
        f = queue.pop()
        for ai in by_pre[f]:
            if ai in enabled:
                continue
            a = g.actions[ai]
            if all(p in have for p in a.pre):
                enabled.add(ai)
                if a.post not in have:
                    have.add(a.post)
                    queue.append(a.post)
    return have, enabled


def on_path_instances(g: AttackGraph) -> set[str]:
    """V_crit (DESIGN.md §7.4): instances with an enabled action that can lead to a target.

    An enabled action is "useful" if its conclusion is a target or a
    precondition of another useful action. Instances with a useful action are
    on some entry -> target path in the deterministic graph.
    """
    _, enabled = deterministic_closure(g)
    by_post: dict[int, list[int]] = {}
    for ai in enabled:
        by_post.setdefault(g.actions[ai].post, []).append(ai)
    useful_facts = set(g.targets)
    useful_actions: set[int] = set()
    stack = list(useful_facts)
    while stack:
        f = stack.pop()
        for ai in by_post.get(f, []):
            if ai in useful_actions:
                continue
            useful_actions.add(ai)
            for p in g.actions[ai].pre:
                if p not in useful_facts:
                    useful_facts.add(p)
                    stack.append(p)
    return {
        g.actions[ai].vuln_instance
        for ai in useful_actions
        if g.actions[ai].vuln_instance is not None
    }


def reachable_targets(g: AttackGraph, start: int, disabled: set[int] = frozenset()) -> set[int]:
    """Targets derivable from one entry fact when every non-disabled action works (PCR@k)."""
    by_pre = g.actions_by_pre()
    have = {start}
    queue = [start]
    while queue:
        f = queue.pop()
        for ai in by_pre[f]:
            if ai in disabled:
                continue
            a = g.actions[ai]
            if a.post not in have and all(p in have for p in a.pre):
                have.add(a.post)
                queue.append(a.post)
    return {t for t in g.targets if t in have}
