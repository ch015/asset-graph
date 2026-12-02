"""Assemble a user's inputs into Ĝ, rank the vulnerability instances and explain them."""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

import asset_graph
from asset_graph.attack.impact import IMPACT_RULES_VERSION, classify
from asset_graph.ingest.cvss import normalized_impact_metrics
from asset_graph.ingest.manifest import sha256_file
from asset_graph.model.graph import on_path_instances
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.vuln import ObservedVuln, Signal
from asset_graph.prioritize.baselines import METHODS as BASE_METHODS
from asset_graph.prioritize.graph import GRAPH_METHODS, hop_distance, mincut_instances
from asset_graph.triage import InputError, context, feeds, iam, k8s, scans
from asset_graph.triage.graph import (
    RULE_P,
    TIdentity,
    TWorkload,
    derive_triage,
    fact_label,
    jewels_reachable,
    path_through,
    shortest_paths,
)
from asset_graph.triage.images import ImageKeys, match_score

METHODS = {**BASE_METHODS, **GRAPH_METHODS}
DEFAULT_METHOD = "G-exposure-hop"
RANDOM_METHODS = {"B-random", "B-cvss-na-random", "G-greedy", "G-greedy-noepss"}
# distribution ratings meaning "not a security problem in practice" (Debian, Ubuntu, Grype)
NEGLIGIBLE = frozenset({"negligible", "unimportant"})


@dataclass
class Inputs:
    scans: list[Path] = field(default_factory=list)
    k8s: list[Path] = field(default_factory=list)
    context: Path | None = None
    aws_iam: Path | None = None


@dataclass
class Image:
    label: str
    keys: ImageKeys
    artifacts: list[scans.Artifact]
    findings: dict[tuple[str, str, str], scans.Finding]  # (vuln, package key, "")

    @property
    def scanned(self) -> bool:
        return any(a.has_vulnerability_data for a in self.artifacts)


def _package_key(f: scans.Finding) -> str:
    """Package identity across scanners: the package URL without qualifiers and subpath
    (Grype says `log4j-core`, Trivy `org.apache.logging.log4j:log4j-core`; both give the
    purl `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`). Review v0.3 m-01."""
    p = (f.purl or "").split("#", 1)[0].split("?", 1)[0]
    if p.startswith("pkg:") and "/" in p:
        return p
    return f"{f.package}@{f.version}"


def _merge_images(artifacts: list[scans.Artifact]) -> list[Image]:
    images: list[Image] = []
    for a in artifacts:
        target = next((im for im in images if match_score(im.keys, a.keys) > 0), None)
        if target is None:
            target = Image(a.keys.label, ImageKeys(), [], {})
            images.append(target)
        target.keys.refs += a.keys.refs
        target.keys.digests |= a.keys.digests
        target.artifacts.append(a)
        for f in a.findings:
            key = (f.vuln_id, _package_key(f), "")
            old = target.findings.get(key)
            if old is None:
                target.findings[key] = f
            else:  # union of what two scanners say
                old.fixed_versions = tuple(sorted(set(old.fixed_versions) | set(f.fixed_versions)))
                old.cvss = old.cvss + tuple(c for c in f.cvss if c not in old.cvss)
                old.cwes = tuple(sorted(set(old.cwes) | set(f.cwes)))
    return images


def _best_image(keys: ImageKeys, images: list[Image]) -> Image | None:
    best, score = None, 0
    for im in images:
        s = match_score(keys, im.keys)
        if s > score:
            best, score = im, s
    return best


def _pick_cvss(f_list: list[scans.Finding]) -> scans.ScannerCvss | None:
    rank = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}
    cands = [c for f in f_list for c in f.cvss]
    if not cands:
        return None
    return max(cands, key=lambda c: (rank.get(c.version, 0), c.source.startswith("nvd"),
                                     c.score))


def make_signals(findings_by_cve: dict[str, list[scans.Finding]], records: dict,
                 fd: feeds.FeedData) -> tuple[dict[str, Signal], dict[str, dict]]:
    """Signal per CVE from the feeds, falling back to what the scanner wrote."""
    sig: dict[str, Signal] = {}
    src: dict[str, dict] = {}
    for cve, fl in sorted(findings_by_cve.items()):
        rec = records.get(cve)
        s: dict = {}
        if rec is not None and rec.cvss_score is not None:
            score, ver, vec, csrc = (rec.cvss_score, rec.cvss_version, rec.cvss_vector,
                                     rec.cvss_source)
            s["cvss"] = "cve5"
        else:
            c = _pick_cvss(fl)
            score, ver, vec, csrc = ((c.score, c.version, c.vector, f"scanner:{c.source}")
                                     if c else (None, None, None, None))
            s["cvss"] = "scanner" if c else "none"
        cwes = tuple(sorted(set(rec.cwes if rec else ()) | {w for f in fl for w in f.cwes}))
        if cve in fd.epss:
            epss, pct = fd.epss[cve]
            s["epss"] = "feed"
        else:
            vals = [f.scanner_epss for f in fl if f.scanner_epss is not None]
            epss, pct = (max(vals), None) if (vals and fd.offline) else (None, None)
            s["epss"] = "scanner" if epss is not None else ("none" if fd.offline else
                                                             "not_in_feed")
        if fd.kev or not fd.offline:
            kev = cve in fd.kev
            s["kev"] = "feed"
        else:
            kev = any(f.scanner_kev for f in fl)
            s["kev"] = "scanner"
        # review v0.3 M-02: a CVSS v2 vector (C:C/I:C/A:C, Au:N) says nothing about remote
        # code execution; classify v2-only CVEs from their CWEs alone
        v2 = str(ver or "").startswith("2")
        sig[cve] = Signal(cve_id=cve, published=(rec.date_published or "")[:10] if rec else "",
                          cvss_score=score, cvss_version=ver, cvss_vector=vec, cvss_source=csrc,
                          cwes=cwes, epss=epss, epss_percentile=pct, kev=kev,
                          impact=classify(None if v2 else vec, cwes))
        s["record"] = "found" if rec is not None else "missing"
        src[cve] = s
    return sig, src


def _glob_any(patterns: list[str], value: str) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


@dataclass
class Model:
    obs: ObservedGraph
    workloads: dict[str, TWorkload]
    workload_info: dict[str, dict]
    images: list[Image]
    inst_info: dict[str, dict]
    not_ranked: list[dict]
    coverage: dict
    warnings: list[str]
    counts: dict
    kev_detail: dict[str, dict] = field(default_factory=dict)


def build_model(inp: Inputs, fd: feeds.FeedData, records_for, log=print) -> tuple[Model, dict]:
    ctx = context.load(inp.context)
    warnings: list[str] = []
    if not inp.scans:
        raise InputError("give at least one scan or SBOM (--scan)")
    artifacts = [scans.load(p) for p in inp.scans]
    images = _merge_images(artifacts)
    inv = None
    if inp.k8s:
        objs, dropped = k8s.load_objects(inp.k8s)
        if dropped:
            warnings.append(f"dropped data of {dropped} Secret object(s) from the Kubernetes "
                            "input without reading it; Secrets are not needed")
        inv = k8s.build_inventory(objs)
    iam_inv = iam.load(inp.aws_iam) if inp.aws_iam else None
    if iam_inv:
        warnings += iam_inv.warnings

    # ---------------------------------------------------------------- workloads
    workloads: dict[str, TWorkload] = {}
    info: dict[str, dict] = {}
    comps: dict[str, list[Image]] = {}
    used_images: set[int] = set()
    unscanned: list[dict] = []
    for w in (inv.workloads if inv else []):
        tw = TWorkload(w.id, ctx.k8s_zone, bool(w.exposed_by),
                       w.service_account if w.token_mounted else None)
        workloads[w.id] = tw
        info[w.id] = {"source": "kubernetes", "exposed_by": list(w.exposed_by),
                      "service_account": w.service_account, "token_mounted": w.token_mounted,
                      "images": list(w.images), "privileged": w.privileged,
                      "secrets": list(w.secrets)}
        comps[w.id] = []
        for img, keys in zip(w.images, w.image_keys, strict=False):
            im = _best_image(keys, images)
            if im is None:
                unscanned.append({"workload": w.id, "image": img})
            else:
                if (match_score(keys, im.keys) == 1 and keys.digests and im.keys.digests):
                    warnings.append(f"{w.id}: image {img} matched the scan of {im.label} by "
                                    "tag only; the running image has a different digest, so "
                                    "the scan may be of another build (rescan the running "
                                    "digest)")
                comps[w.id].append(im)
                used_images.add(id(im))
    for xw in ctx.workloads:
        if xw.id in workloads:
            raise InputError(f"context workload {xw.id!r} duplicates a Kubernetes workload")
        workloads[xw.id] = TWorkload(xw.id, xw.zone, xw.internet_facing, xw.run_as)
        info[xw.id] = {"source": "context", "exposed_by": ["context file"] if xw.internet_facing
                       else [], "images": list(xw.images)}
        comps[xw.id] = []
        for img in xw.images:
            keys = ImageKeys()
            keys.add(img)
            im = _best_image(keys, images) or next(
                (i for i in images if any(a.name == img for a in i.artifacts)), None)
            if im is None:
                unscanned.append({"workload": xw.id, "image": img})
            else:
                comps[xw.id].append(im)
                used_images.add(id(im))
    orphan = [im for im in images if id(im) not in used_images]
    if orphan and ctx.scans_without_workload == "own":
        for im in orphan:
            wid = f"image/{im.label}"
            workloads[wid] = TWorkload(wid, "unassigned", False, None)
            info[wid] = {"source": "scan only", "exposed_by": [], "images": [im.label]}
            comps[wid] = [im]
    if orphan and (inv or ctx.workloads):
        warnings.append(f"{len(orphan)} scanned image(s) match no workload in the inventory; "
                        + ("ranked as standalone hosts without exposure"
                           if ctx.scans_without_workload == "own" else "dropped"))
    # exposure overrides
    for wid, w in workloads.items():
        if _glob_any(ctx.internet_facing, wid):
            w.internet_facing = True
            info[wid]["exposed_by"].append("context file")
        if _glob_any(ctx.not_internet_facing, wid):
            w.internet_facing = False
            info[wid]["exposed_by"] = []
            info[wid]["exposure_overridden"] = True
    if not inv and not ctx.workloads and not ctx.internet_facing:
        warnings.append("no Kubernetes objects and no context file: nothing is known to be "
                        "internet-facing, so there are no attack paths and graph methods fall "
                        "back to the score order (add --k8s or a context file)")

    # ---------------------------------------------------------------- identities
    ids: dict[str, TIdentity] = {}

    def ident(iid: str, kind: str = "role", admin: str | None = None) -> TIdentity:
        if iid not in ids:
            ids[iid] = TIdentity(iid, kind, admin)
        return ids[iid]

    if inv:
        adm = ident(k8s.CLUSTER_ADMIN, "admin")
        adm.execs |= {w.id for w in inv.workloads}  # exec, or a Pod as any ServiceAccount
        for sid, nss in sorted(inv.ns_exec.items()):
            ident(sid, "role", k8s.CLUSTER_ADMIN).execs |= {
                w.id for w in inv.workloads if w.namespace in nss}
        for sid, sa in sorted(inv.service_accounts.items()):
            t = ident(sid, "role", k8s.CLUSTER_ADMIN)
            if sid in inv.escalates:
                t.privesc = True
            t.can_assume |= inv.assume.get(sid, set())
            if sa.get("irsa_role_arn"):
                role = "aws:role/" + sa["irsa_role_arn"].rsplit("/", 1)[-1]
                t.can_assume.add(role)
                ident(role, "role", iam.AWS_ADMIN)
                adm.can_assume.add(sid)  # cluster admin can run pods as any ServiceAccount
    if iam_inv:
        ident(iam.AWS_ADMIN, "admin")
        for iid, i in sorted(iam_inv.identities.items()):
            t = ident(iid, i.kind, iam.AWS_ADMIN)
            if iid in iam_inv.escalates:
                t.privesc = True
        for src, roles in sorted(iam_inv.assume.items()):
            ident(src, "role", k8s.CLUSTER_ADMIN if src.startswith("k8s:") else iam.AWS_ADMIN
                  ).can_assume |= roles
            for r in roles:
                ident(r, "role", iam.AWS_ADMIN)
    hosts: dict[str, list[str]] = {}
    for j in ctx.jewels:
        hosts[j.id] = sorted(w for w in workloads if _glob_any(j.hosts, w))
        if j.hosts and not hosts[j.id]:
            warnings.append(f"crown jewel {j.id}: hosts {j.hosts} match no workload")
        for r in j.readers:
            ident(r).reads.add(j.id)
        for s in j.k8s_secrets:
            if inv is None:
                warnings.append(f"crown jewel {j.id}: k8s_secrets given but no --k8s input")
                continue
            for sid in k8s.secret_readers(inv, s):
                ident(sid, "role", k8s.CLUSTER_ADMIN).reads.add(j.id)
            ident(k8s.CLUSTER_ADMIN, "admin").reads.add(j.id)
            for wid, wi in info.items():
                if s in wi.get("secrets", []):
                    hosts[j.id].append(wid)  # a workload that mounts the Secret holds it
        for arn in j.aws_arns:
            if iam_inv is None:
                warnings.append(f"crown jewel {j.id}: aws_arns given but no --aws-iam input; "
                                "only `readers` reach it")
                continue
            for iid in iam.readers(iam_inv, arn, j.aws_actions):
                ident(iid).reads.add(j.id)
            ident(iam.AWS_ADMIN, "admin").reads.add(j.id)
        hosts[j.id] = sorted(set(hosts[j.id]))
    for j in ctx.jewels:
        if not (hosts[j.id] or j.k8s_secrets or j.aws_arns or j.readers):
            warnings.append(f"crown jewel {j.id}: nothing reaches it (no hosts, k8s_secrets, "
                            "aws_arns or readers matched); fill in the context file")
    if not ctx.jewels:
        warnings.append("no crown jewels in the context file: paths cannot end anywhere, so "
                        "G-reach and the path explanations are empty; G-exposure-hop still "
                        "orders by distance from the internet")
    for c in ctx.credentials:
        ident(c["identity"])
        if "k8s_secret" in c:
            for wid, wi in info.items():
                if c["k8s_secret"] in wi.get("secrets", []):
                    workloads[wid].stores.append(c["identity"])
        else:
            if c["workload"] not in workloads:
                raise InputError(f"credentials: workload {c['workload']!r} not found")
            workloads[c["workload"]].stores.append(c["identity"])
    for w in workloads.values():
        w.stores = sorted(set(w.stores))
        if w.run_as:
            ident(w.run_as, "role", k8s.CLUSTER_ADMIN if w.run_as.startswith("k8s:") else None)
    entries: dict[str, float] = {}
    if any(w.internet_facing for w in workloads.values()) and ctx.entry_internet > 0:
        entries["internet"] = ctx.entry_internet
    for iid, wgt in ctx.phish.items():
        ident(iid)
        entries[f"phish:{iid}"] = wgt
    for iid, wgt in ctx.leak.items():
        ident(iid)
        entries[f"leak:{iid}"] = wgt
    total = sum(entries.values())
    entry_weights = {k: v / total for k, v in entries.items()} if total > 0 else {}

    # ---------------------------------------------------------------- network
    zone_of = {wid: w.zone for wid, w in workloads.items()}
    members: dict[str, set[str]] = {}
    for wid, z in zone_of.items():
        members.setdefault(z, set()).add(wid)
    k8s_ids = {w.id for w in inv.workloads} if inv else set()
    into: dict[str, set[str]] = {}
    for a, b in ctx.flows:
        into.setdefault(b, set()).add(a)
    sources: dict[str, frozenset[str]] = {}
    for wid in workloads:
        z = zone_of[wid]
        from_zones = set(into.get(z, set()))
        if z != "unassigned" and z not in ctx.isolated:
            from_zones.add(z)
        if wid in k8s_ids:
            allowed = inv.allowed_sources.get(wid)
            src = set(k8s_ids) if allowed is None else set(allowed) | {wid}
            if allowed is None or wid in inv.ipblock_ingress:
                src |= {x for zz in from_zones - {ctx.k8s_zone} for x in members.get(zz, ())}
        else:
            src = {x for zz in from_zones for x in members.get(zz, ())}
            if z in ctx.isolated:
                src.discard(wid)
        sources[wid] = frozenset(src)

    # ---------------------------------------------------------------- findings -> instances
    findings_by_cve: dict[str, list[scans.Finding]] = {}
    not_ranked: list[dict] = []
    raw_inst: list[tuple[str, str, str, scans.Finding, Image]] = []
    seen: set[str] = set()
    for wid in sorted(workloads):
        for im in comps[wid]:
            for f in im.findings.values():
                if not f.is_cve:
                    not_ranked.append({"id": f.scanner_id, "package": f.package,
                                       "version": f.version, "workload": wid,
                                       "image": im.label, "severity": f.severity,
                                       "fixed_versions": list(f.fixed_versions)})
                    continue
                inst = f"{f.vuln_id}@{f.component}@{wid}"
                if inst in seen:
                    continue
                seen.add(inst)
                findings_by_cve.setdefault(f.vuln_id, []).append(f)
                raw_inst.append((inst, f.vuln_id, wid, f, im))
    t = time.perf_counter()
    records, rec_status = records_for(sorted(findings_by_cve))
    signals, sig_src = make_signals(findings_by_cve, records, fd)
    log(f"signals for {len(signals)} CVEs in {time.perf_counter() - t:.1f}s")
    impact_of = {c: s.impact for c, s in signals.items()}
    local = frozenset(c for c, s in signals.items() if s.cvss_vector and
                      normalized_impact_metrics(s.cvss_vector).get("AV") in ("L", "P"))
    g = derive_triage(list(workloads.values()), ids, {j.id: j.value for j in ctx.jewels}, hosts,
                      sources, [(i, c, w) for i, c, w, _, _ in raw_inst], impact_of,
                      entry_weights, local)
    vulns = tuple(ObservedVuln(i, c, f.component, w, signals[c]) for i, c, w, f, _ in raw_inst)
    obs = ObservedGraph(graph=g, vulns=vulns,
                        internet_facing=frozenset(w for w, x in workloads.items()
                                                  if x.internet_facing),
                        entry_weights=entry_weights, rule_p=dict(RULE_P))
    inst_info = {i: {"finding": f, "image": im.label, "cve_source": sig_src[c]}
                 for i, c, w, f, im in raw_inst}
    coverage = {"images_without_scan": unscanned,
                "images_with_sbom_only": sorted({im.label for im in images if not im.scanned}),
                "scans_without_workload": sorted(im.label for im in orphan),
                "cve_records": rec_status}
    counts = {"inputs_scans": len(artifacts), "images": len(images),
              "workloads": len(workloads), "internet_facing": len(obs.internet_facing),
              "identities": len(ids), "crown_jewels": len(ctx.jewels),
              "findings_cve": len(raw_inst), "cves": len(signals),
              "findings_not_cve": len(not_ranked), "facts": len(g.facts),
              "actions": len(g.actions), "entry_points": len(entry_weights)}
    if inv:
        counts["k8s_objects"] = inv.counts
    model = Model(obs, workloads, info, images, inst_info, not_ranked, coverage, warnings, counts,
                  {c: fd.kev[c] for c in signals if c in fd.kev})
    return model, {"context": ctx.source}


# ----------------------------------------------------------------------------- ranking

def _negligible(model: Model, inst: str, kev: bool) -> bool:
    return (not kev and model.inst_info[inst]["finding"].severity.strip().lower() in NEGLIGIBLE)


def rank(model: Model, method: str, seed: int = 0) -> list[str]:
    """The method's order, then non-KEV findings the distribution rates negligible moved to
    the end in the same relative order (review v0.3 M-02)."""
    if method not in METHODS:
        raise InputError(f"unknown method {method!r}; choose from {', '.join(sorted(METHODS))}")
    rng = np.random.default_rng(seed) if method in RANDOM_METHODS else None
    order = METHODS[method](model.obs, rng)
    kev = {v.instance_id: v.signal.kev for v in model.obs.vulns}
    low = [i for i in order if _negligible(model, i, kev[i])]
    if not low:
        return order
    lows = set(low)
    return [i for i in order if i not in lows] + low


def explain(model: Model, ranking: list[str], method: str, top_paths: int | None = None
            ) -> dict:
    g = model.obs.graph
    sp = shortest_paths(g)
    on_path = on_path_instances(g)
    hops = hop_distance(g)
    acts = g.actions_of_instance()
    cut = set(mincut_instances(model.obs)) if (g.targets and g.entries) else set()
    sig = {v.instance_id: v for v in model.obs.vulns}
    reach = jewels_reachable(g)
    dist_entry = sp[0]

    def step(a: int, inst: str) -> str:
        act = g.actions[a]
        label = fact_label(g.facts[act.post].id)
        if act.vuln_instance == inst:
            return label + f"  [{sig[inst].cve_id} in {sig[inst].component_id}]"
        if act.vuln_instance is not None:
            o = sig[act.vuln_instance]
            return label + f"  [via {o.cve_id} in {o.component_id}]"
        return label
    items = []
    for r, inst in enumerate(ranking, start=1):
        v = sig[inst]
        s = v.signal
        f = model.inst_info[inst]["finding"]
        h = hops.get(inst, float("inf"))
        path = None
        if inst in on_path and (top_paths is None or r <= top_paths):
            best = None
            for ai in acts.get(inst, []):
                p = path_through(g, ai, sp)
                if p is not None and (best is None or len(p) < len(best)):
                    best = p
            if best is not None:
                path = [fact_label(g.facts[g.actions[best[0]].pre[0]].id)] + [
                    step(a, inst) for a in best]
        jewels = sorted({g.facts[t].id.split(":", 1)[1]
                         for ai in acts.get(inst, [])
                         if dist_entry[g.actions[ai].pre[0]] != float("inf")
                         for t in reach[g.actions[ai].post]})
        kev = s.kev
        reasons = []
        if inst in on_path:
            reasons.append("on a path from an entry point to crown jewel(s) "
                           + ", ".join(jewels))
        if h != float("inf"):
            reasons.append(f"{int(h)} step(s) from an entry point")
        if model.workloads[v.workload_id].internet_facing:
            reasons.append("on an internet-facing workload")
        kd = model.kev_detail.get(v.cve_id, {})
        if kev:
            reasons.append("in CISA KEV (known exploited)"
                           + (f" since {kd['dateAdded']}" if kd.get("dateAdded") else "")
                           + ("; known ransomware use" if str(kd.get("knownRansomwareCampaignUse",
                                                                     "")).lower() == "known"
                              else ""))
        if s.epss is not None and s.epss >= 0.1:
            reasons.append(f"EPSS {s.epss:.3f}")
        if s.cvss_score is not None and s.cvss_score >= 9.0:
            reasons.append(f"CVSS {s.cvss_score:g}")
        if s.impact not in ("dos_only", "other"):
            reasons.append(f"impact type {s.impact}")
        rules = {g.actions[ai].rule for ai in acts.get(inst, [])}
        if rules == {"NOSTEP"}:
            reasons.append(f"no modeled attack step for impact type {s.impact} here (e.g. no "
                           "stored credentials to disclose); ordered by distance from an entry "
                           "point only")
        if not f.fixed_versions:
            reasons.append("no fixed version known (scanner)")
        if _negligible(model, inst, kev):
            reasons.append(f"the distribution rates it {f.severity.lower()} (moved after the "
                           "other items)")
        items.append({
            "rank": r, "instance": inst, "cve": v.cve_id, "scanner_id": f.scanner_id,
            "package": f.package, "version": f.version, "pkg_type": f.pkg_type, "purl": f.purl,
            "fixed_versions": list(f.fixed_versions), "workload": v.workload_id,
            "image": model.inst_info[inst]["image"],
            "internet_facing": model.workloads[v.workload_id].internet_facing,
            "on_path": inst in on_path, "in_cut_set": inst in cut, "reaches_jewels": jewels,
            "hops": None if h == float("inf") else int(h),
            "kev": kev, "kev_date_added": kd.get("dateAdded"),
            "kev_ransomware": kd.get("knownRansomwareCampaignUse"), "epss": s.epss,
            "epss_percentile": s.epss_percentile,
            "cvss": s.cvss_score, "cvss_version": s.cvss_version, "cvss_vector": s.cvss_vector,
            "cvss_source": s.cvss_source, "impact": s.impact, "cwes": list(s.cwes),
            "severity": f.severity, "signal_sources": model.inst_info[inst]["cve_source"],
            "reasons": reasons, "path": path})
    return {"items": items, "on_path": len(on_path), "cut_set": sorted(cut)}


def fix_groups(items: list[dict]) -> list[dict]:
    """One row per (image, package, installed version): the unit a rebuild fixes."""
    groups: dict[tuple[str, str, str], dict] = {}
    for it in items:
        key = (it["image"], it["package"], it["version"])
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"best_rank": it["rank"], "image": it["image"],
                               "package": it["package"], "version": it["version"],
                               "fixed_versions": set(), "cves": set(), "workloads": set(),
                               "kev": False, "on_path": False}
        g["fixed_versions"] |= set(it["fixed_versions"])
        g["cves"].add(it["cve"])
        g["workloads"].add(it["workload"])
        g["kev"] = g["kev"] or it["kev"]
        g["on_path"] = g["on_path"] or it["on_path"]
    out = []
    for g in sorted(groups.values(), key=lambda g: g["best_rank"]):
        out.append({**g, "fixed_versions": sorted(g["fixed_versions"]),
                    "cves": sorted(g["cves"]), "workloads": sorted(g["workloads"])})
    return out


def input_manifest(inp: Inputs) -> list[dict]:
    out = []
    for kind, paths in (("scan", inp.scans), ("k8s", inp.k8s),
                        ("context", [inp.context] if inp.context else []),
                        ("aws_iam", [inp.aws_iam] if inp.aws_iam else [])):
        for p in paths:
            out.append({"kind": kind, "path": str(p), "sha256": sha256_file(Path(p)),
                        "bytes": Path(p).stat().st_size})
    return out


def run_triage(inp: Inputs, feeds_dir: Path, offline: bool, method: str = DEFAULT_METHOD,
               seed: int = 0, log=print, paths: int | None = 500) -> dict:
    """paths: write the attack path for the top `paths` items (None = every on-path item)."""
    t0 = time.perf_counter()
    if method not in METHODS:
        raise InputError(f"unknown method {method!r}; choose from {', '.join(sorted(METHODS))}")
    fd, lock = feeds.load_feeds(feeds_dir, offline)
    if lock is None:
        def records_for(ids):
            return {}, {"mode": "offline", "status": {"not_fetched": len(ids)}}
    else:
        def records_for(ids):
            return feeds.fetch_records(feeds_dir, lock, ids, offline, log)
    t_load = time.perf_counter()
    model, extra = build_model(inp, fd, records_for, log)
    t_build = time.perf_counter()
    ranking = rank(model, method, seed)
    t_rank = time.perf_counter()
    ex = explain(model, ranking, method, top_paths=paths)
    t_explain = time.perf_counter()
    stale = []
    for p in fd.provenance:
        try:
            age = (datetime.now(UTC) - datetime.fromisoformat(
                str(p["taken_at"]).replace("Z", "+00:00"))).days
        except (TypeError, ValueError):
            continue
        if age > 7:
            stale.append(f"{p['feed']} data is {age} days old; run `asset-graph feeds update`")
    warnings = model.warnings + stale
    if fd.offline and lock is None:
        warnings.append("offline without cached feeds: KEV/EPSS/CVSS come from the scanner "
                        "output only (if present)")
    elif fd.offline:
        asof = ", ".join(f"{p['feed']} {p['taken_at']}" for p in fd.provenance[:2])
        warnings.append(f"offline: using cached feeds ({asof}); CVE records only from the "
                        "local cache")
    return {
        "tool": {"name": "asset-graph", "version": asset_graph.__version__,
                 "impact_rules": IMPACT_RULES_VERSION},
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "method": method, "seed": seed if method in RANDOM_METHODS else None,
        "inputs": input_manifest(inp), "context": extra["context"],
        "feeds": fd.provenance, "offline": fd.offline,
        "counts": {**model.counts, "on_path_instances": ex["on_path"]},
        "coverage": model.coverage, "warnings": warnings,
        "items": ex["items"], "fix_groups": fix_groups(ex["items"]),
        "cut_set": ex["cut_set"], "not_ranked": model.not_ranked,
        "timing_s": {"feeds": round(t_load - t0, 3), "build": round(t_build - t_load, 3),
                     "rank": round(t_rank - t_build, 3),
                     "explain": round(t_explain - t_rank, 3),
                     "total": round(t_explain - t0, 3)},
        "_model": model,
    }
