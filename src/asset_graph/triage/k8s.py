"""Kubernetes objects from `kubectl get ... -o json` (read-only input).

What is read and how it maps to the attack graph (DESIGN.md §18.2):

- Workloads: Deployment, StatefulSet, DaemonSet, Job, CronJob, and Pods/ReplicaSets that
  no listed controller owns. Images come from the pod template; image digests come from
  the running Pods' `status.containerStatuses[].imageID` when Pods are included.
- Internet exposure: Services of type LoadBalancer or NodePort, Services with
  `externalIPs`, and Services behind an Ingress or a Gateway API HTTPRoute expose the Pods
  their selector matches. (NodePort counts as exposed; override it in the context file.)
- Network reach: Kubernetes allows all Pod-to-Pod traffic until a NetworkPolicy selects
  the destination Pod for Ingress. Then only the `from` peers of the selecting policies
  (podSelector / namespaceSelector) may reach it. Ports and ipBlock peers are ignored
  (ipBlock is treated as "from outside the cluster"). The policies are read; whether the
  cluster's network plugin enforces them is not checked.
- Identities: each ServiceAccount is an identity. A Pod runs as its ServiceAccount when
  the token is mounted (automountServiceAccountToken, Pod over ServiceAccount, default
  true). RBAC grants that are known privilege-escalation paths (Kubernetes "RBAC good
  practices") become graph edges:
  - cluster-wide escalation -> cluster admin, who can run code in every workload;
  - namespace takeover (create or modify workloads, `pods/exec`/`pods/attach`, ServiceAccount
    tokens, impersonation, creating role bindings, escalate/bind) -> every ServiceAccount
    in that namespace, code execution in its workloads, and its Secrets;
  - secret read -> the crown jewels that are those secrets; a rule with `resourceNames`
    reads only the named Secrets.
  Subjects: ServiceAccounts, the groups `system:serviceaccounts[:<ns>]` and
  `system:authenticated`, and users named `system:serviceaccount:<ns>:<name>`. Rules must
  name the resource's API group (or `*`). Creating a binding is counted as escalation
  without checking which roles the subject could bind (an over-approximation).
- IRSA: the annotation `eks.amazonaws.com/role-arn` lets the ServiceAccount assume that
  AWS role.

Secret objects are never needed. If a file contains them, their `data` and `stringData`
are dropped on load and never stored or printed.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path

from asset_graph.triage import InputError
from asset_graph.triage.images import ImageKeys

WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet",
                  "Pod", "ReplicationController")
CLUSTER_ADMIN = "k8s:cluster-admin"
IRSA_ANNOTATION = "eks.amazonaws.com/role-arn"


def sa_id(ns: str, name: str) -> str:
    return f"k8s:sa:{ns}/{name}"


@dataclass
class K8sWorkload:
    id: str  # "<namespace>/<Kind>/<name>"
    namespace: str
    kind: str
    name: str
    labels: dict[str, str]
    images: list[str]
    image_keys: list[ImageKeys]
    service_account: str
    token_mounted: bool
    secrets: list[str]  # "<namespace>/<secret name>" mounted or referenced
    privileged: bool = False
    exposed_by: list[str] = field(default_factory=list)


@dataclass
class K8sInventory:
    workloads: list[K8sWorkload] = field(default_factory=list)
    namespaces: dict[str, dict[str, str]] = field(default_factory=dict)  # name -> labels
    service_accounts: dict[str, dict] = field(default_factory=dict)  # sa id -> info
    allowed_sources: dict[str, frozenset[str] | None] = field(default_factory=dict)
    ipblock_ingress: set[str] = field(default_factory=set)  # workloads open to ipBlock peers
    escalates: dict[str, str] = field(default_factory=dict)  # sa id -> reason (cluster-wide)
    assume: dict[str, set[str]] = field(default_factory=dict)  # sa id -> identities
    ns_exec: dict[str, set[str]] = field(default_factory=dict)  # sa id -> namespaces taken over
    secret_readers: dict[str, set[str]] = field(default_factory=dict)  # "ns/secret" or "ns/*"
    counts: dict[str, int] = field(default_factory=dict)
    dropped_secret_data: int = 0


# ----------------------------------------------------------------------------- loading

def _items(doc) -> list[dict]:
    if isinstance(doc, list):
        out = []
        for d in doc:
            out += _items(d)
        return out
    if not isinstance(doc, dict):
        return []
    if "items" in doc and isinstance(doc["items"], list):
        return _items(doc["items"])
    if "kind" in doc and "metadata" in doc:
        return [doc]
    return []


def load_objects(paths: list[Path]) -> tuple[list[dict], int]:
    objs: list[dict] = []
    dropped = 0
    for p in paths:
        p = Path(p)
        if not p.is_file():
            raise InputError(f"{p}: file not found")
        try:
            doc = json.loads(p.read_bytes())
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise InputError(f"{p}: not valid JSON ({e}); use `kubectl get ... -o json`") from None
        items = _items(doc)
        if not items:
            raise InputError(f"{p}: no Kubernetes objects found (expected `kubectl get -o json`)")
        for o in items:
            if o.get("kind") == "Secret":
                for k in ("data", "stringData"):
                    if k in o:
                        o.pop(k)
                        dropped += 1
            objs.append(o)
    return objs, dropped


# ----------------------------------------------------------------------------- selectors

def selector_matches(sel: dict | None, labels: dict[str, str]) -> bool:
    """LabelSelector semantics; an empty selector matches everything."""
    if sel is None:
        return False
    for k, v in (sel.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in sel.get("matchExpressions") or []:
        k, op, vals = e.get("key"), e.get("operator"), e.get("values") or []
        if op == "In" and labels.get(k) not in vals:
            return False
        if op == "NotIn" and k in labels and labels[k] in vals:
            return False
        if op == "Exists" and k not in labels:
            return False
        if op == "DoesNotExist" and k in labels:
            return False
    return True


def _pod_spec(o: dict) -> tuple[dict, dict]:
    kind = o["kind"]
    spec = o.get("spec") or {}
    if kind == "Pod":
        return spec, (o.get("metadata") or {}).get("labels") or {}
    if kind == "CronJob":
        tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tpl = spec.get("template") or {}
    return tpl.get("spec") or {}, (tpl.get("metadata") or {}).get("labels") or {}


def _secrets_of(ns: str, ps: dict) -> list[str]:
    out = set()
    for v in ps.get("volumes") or []:
        if (v.get("secret") or {}).get("secretName"):
            out.add(f"{ns}/{v['secret']['secretName']}")
        for src in (v.get("projected") or {}).get("sources") or []:
            if (src.get("secret") or {}).get("name"):
                out.add(f"{ns}/{src['secret']['name']}")
    for c in (ps.get("containers") or []) + (ps.get("initContainers") or []):
        for ef in c.get("envFrom") or []:
            if (ef.get("secretRef") or {}).get("name"):
                out.add(f"{ns}/{ef['secretRef']['name']}")
        for e in c.get("env") or []:
            ref = (e.get("valueFrom") or {}).get("secretKeyRef") or {}
            if ref.get("name"):
                out.add(f"{ns}/{ref['name']}")
    return sorted(out)


# ----------------------------------------------------------------------------- RBAC

_WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs",
              "cronjobs", "replicationcontrollers"}
_API_GROUP = {
    **{r: {""} for r in ("pods", "pods/exec", "pods/attach", "secrets", "serviceaccounts",
                         "serviceaccounts/token", "nodes/proxy", "users", "groups",
                         "replicationcontrollers")},
    **{r: {"apps", "extensions"} for r in ("deployments", "daemonsets", "statefulsets",
                                           "replicasets")},
    **{r: {"batch"} for r in ("jobs", "cronjobs")},
    **{r: {"rbac.authorization.k8s.io"} for r in ("roles", "clusterroles", "rolebindings",
                                                  "clusterrolebindings")},
    "certificatesigningrequests/approval": {"certificates.k8s.io"},
    **{r: {"admissionregistration.k8s.io"} for r in ("mutatingwebhookconfigurations",
                                                     "validatingwebhookconfigurations")},
}

# (verbs, resources) pairs that let a subject gain other identities' privileges.
_ESCALATION = [
    ({"*"}, {"*"}, "all verbs on all resources"),
    ({"escalate", "bind"}, {"roles", "clusterroles"}, "escalate/bind on roles"),
    ({"create", "update", "patch"}, {"rolebindings", "clusterrolebindings"},
     "can create role bindings"),
    ({"impersonate"}, {"users", "groups", "serviceaccounts"}, "impersonation"),
    ({"get", "create"}, {"nodes/proxy"}, "nodes/proxy"),
    ({"update", "patch"}, {"certificatesigningrequests/approval"}, "CSR approval"),
    ({"create", "update", "patch"}, {"mutatingwebhookconfigurations",
                                     "validatingwebhookconfigurations"}, "admission webhooks"),
    ({"get", "list", "watch"}, {"secrets"}, "read secrets cluster-wide"),
    ({"create"}, _WORKLOADS, "create workloads cluster-wide"),
    ({"update", "patch"}, _WORKLOADS - {"pods"}, "modify workloads cluster-wide"),
    ({"create", "get"}, {"pods/exec", "pods/attach"}, "exec into pods cluster-wide"),
    ({"create"}, {"serviceaccounts/token"}, "create service account tokens cluster-wide"),
]
# the same grants inside one namespace take over that namespace
_NS_TAKEOVER = [
    ({"*"}, {"*"}),
    ({"create"}, _WORKLOADS | {"serviceaccounts/token"}),
    ({"update", "patch"}, _WORKLOADS - {"pods"}),
    ({"create", "get"}, {"pods/exec", "pods/attach"}),
    ({"impersonate"}, {"serviceaccounts"}),
    ({"create", "update", "patch"}, {"rolebindings"}),
    ({"escalate", "bind"}, {"roles", "clusterroles"}),
]
_SECRET_READ = ({"get", "list", "watch"}, {"secrets"})


def _grants(rule: dict, verbs: set[str], resources: set[str]) -> bool:
    rv = set(rule.get("verbs") or [])
    rr = set(rule.get("resources") or [])
    verb_ok = "*" in rv or (verbs != {"*"} and bool(rv & verbs))
    if not verb_ok:
        return False
    if resources == {"*"}:
        return "*" in rr
    groups = rule.get("apiGroups")
    for r in resources:
        if "*" not in rr and r not in rr:
            continue
        if groups is None or "*" in groups or set(groups) & _API_GROUP.get(r, {""}):
            return True
    return False


def _subjects(binding: dict, ns_of_binding: str | None, sas: dict[str, dict]) -> set[str]:
    out = set()
    for s in binding.get("subjects") or []:
        kind = s.get("kind")
        if kind == "ServiceAccount":
            out.add(sa_id(s.get("namespace") or ns_of_binding or "default", s["name"]))
        elif kind == "Group":
            name = s.get("name", "")
            if name == "system:serviceaccounts":
                out |= set(sas)
            elif name == "system:authenticated":
                out |= set(sas)  # every ServiceAccount token authenticates
            elif name.startswith("system:serviceaccounts:"):
                ns = name.split(":", 2)[2]
                out |= {i for i, info in sas.items() if info["namespace"] == ns}
        elif kind == "User" and s.get("name", "").startswith("system:serviceaccount:"):
            parts = s["name"].split(":")
            if len(parts) == 4:
                out.add(sa_id(parts[2], parts[3]))
    return out


# ----------------------------------------------------------------------------- inventory

def build_inventory(objs: list[dict]) -> K8sInventory:
    try:
        return _build_inventory(objs)
    except (KeyError, TypeError, AttributeError) as e:
        raise InputError(f"Kubernetes input: an object lacks a required field ({type(e).__name__}"
                         f": {e}); use unmodified `kubectl get -o json` output") from None


def _build_inventory(objs: list[dict]) -> K8sInventory:
    inv = K8sInventory()
    by_kind: dict[str, list[dict]] = {}
    for o in objs:
        by_kind.setdefault(o.get("kind", ""), []).append(o)
    inv.counts = {k: len(v) for k, v in sorted(by_kind.items())}

    for o in by_kind.get("Namespace", []):
        md = o.get("metadata") or {}
        labels = dict(md.get("labels") or {})
        labels.setdefault("kubernetes.io/metadata.name", md["name"])
        inv.namespaces[md["name"]] = labels
    for o in by_kind.get("ServiceAccount", []):
        md = o.get("metadata") or {}
        ns = md.get("namespace", "default")
        inv.service_accounts[sa_id(ns, md["name"])] = {
            "namespace": ns, "name": md["name"],
            "automount": o.get("automountServiceAccountToken"),
            "irsa_role_arn": (md.get("annotations") or {}).get(IRSA_ANNOTATION)}

    # workloads: controllers first, then pods/replicasets not owned by a listed controller
    listed = {}
    for kind in WORKLOAD_KINDS:
        for o in by_kind.get(kind, []):
            md = o.get("metadata") or {}
            listed[md.get("uid") or f"{kind}/{md.get('namespace')}/{md['name']}"] = o

    def top_owner(o: dict) -> dict:
        seen = 0
        while seen < 5:
            refs = [r for r in (o.get("metadata") or {}).get("ownerReferences") or []
                    if r.get("controller", True) and r.get("uid") in listed]
            if not refs:
                return o
            o = listed[refs[0]["uid"]]
            seen += 1
        return o

    pods_of: dict[str, list[dict]] = {}
    for o in by_kind.get("Pod", []):
        top = top_owner(o)
        pods_of.setdefault(id(top), []).append(o)
    tops = []
    for kind in WORKLOAD_KINDS:
        for o in by_kind.get(kind, []):
            if top_owner(o) is o:
                tops.append(o)
    for o in tops:
        md = o.get("metadata") or {}
        ns = md.get("namespace", "default")
        ps, labels = _pod_spec(o)
        containers = ps.get("containers") or []
        images = [c.get("image", "") for c in containers if c.get("image")]
        sa_name = ps.get("serviceAccountName") or ps.get("serviceAccount") or "default"
        sid = sa_id(ns, sa_name)
        sa_auto = inv.service_accounts.get(sid, {}).get("automount")
        auto = ps.get("automountServiceAccountToken")
        mounted = auto if auto is not None else (sa_auto if sa_auto is not None else True)
        keys = []
        status_ids: dict[str, list[str]] = {}
        for pod in pods_of.get(id(o), []) + ([o] if o["kind"] == "Pod" else []):
            for cs in (pod.get("status") or {}).get("containerStatuses") or []:
                status_ids.setdefault(cs.get("name", ""), []).extend(
                    [cs.get("imageID", ""), cs.get("image", "")])
        for c in containers:
            k = ImageKeys()
            k.add(c.get("image"))
            for x in status_ids.get(c.get("name", ""), []):
                k.add(x or None)
            keys.append(k)
        priv = any(((c.get("securityContext") or {}).get("privileged")) for c in containers)
        inv.workloads.append(K8sWorkload(
            id=f"{ns}/{o['kind']}/{md['name']}", namespace=ns, kind=o["kind"], name=md["name"],
            labels=dict(labels), images=images, image_keys=keys, service_account=sid,
            token_mounted=bool(mounted), secrets=_secrets_of(ns, ps), privileged=bool(priv)))
        inv.service_accounts.setdefault(sid, {"namespace": ns, "name": sa_name,
                                              "automount": None, "irsa_role_arn": None})
    for ns in {w.namespace for w in inv.workloads}:
        inv.namespaces.setdefault(ns, {"kubernetes.io/metadata.name": ns})

    _exposure(inv, by_kind)
    _network(inv, by_kind)
    _rbac(inv, by_kind)
    return inv


def _workloads_selected(inv: K8sInventory, ns: str, selector: dict | None) -> list[K8sWorkload]:
    if not selector:
        return []
    sel = {"matchLabels": selector} if "matchLabels" not in selector else selector
    return [w for w in inv.workloads if w.namespace == ns and selector_matches(sel, w.labels)]


def _exposure(inv: K8sInventory, by_kind: dict[str, list[dict]]) -> None:
    services = {}
    for o in by_kind.get("Service", []):
        md = o.get("metadata") or {}
        services[(md.get("namespace", "default"), md["name"])] = o

    def expose(ns: str, svc_name: str, why: str) -> None:
        svc = services.get((ns, svc_name))
        if svc is None:
            return
        for w in _workloads_selected(inv, ns, (svc.get("spec") or {}).get("selector")):
            w.exposed_by.append(why)

    for (ns, name), o in sorted(services.items()):
        spec = o.get("spec") or {}
        t = spec.get("type", "ClusterIP")
        if t in ("LoadBalancer", "NodePort"):
            expose(ns, name, f"Service {ns}/{name} type {t}")
        elif spec.get("externalIPs"):
            expose(ns, name, f"Service {ns}/{name} externalIPs")
    for o in by_kind.get("Ingress", []):
        md = o.get("metadata") or {}
        ns = md.get("namespace", "default")
        spec = o.get("spec") or {}
        backends = []
        if (spec.get("defaultBackend") or {}).get("service"):
            backends.append(spec["defaultBackend"]["service"]["name"])
        for r in spec.get("rules") or []:
            for p in (r.get("http") or {}).get("paths") or []:
                if (p.get("backend") or {}).get("service"):
                    backends.append(p["backend"]["service"]["name"])
        for b in sorted(set(backends)):
            expose(ns, b, f"Ingress {ns}/{md['name']}")
    for o in by_kind.get("HTTPRoute", []):
        md = o.get("metadata") or {}
        ns = md.get("namespace", "default")
        for r in (o.get("spec") or {}).get("rules") or []:
            for b in r.get("backendRefs") or []:
                if b.get("kind", "Service") == "Service":
                    expose(b.get("namespace", ns), b["name"], f"HTTPRoute {ns}/{md['name']}")


def _network(inv: K8sInventory, by_kind: dict[str, list[dict]]) -> None:
    """allowed_sources[w] = None (no ingress policy: anyone) or the set of workload ids."""
    selecting: dict[str, list[dict]] = {w.id: [] for w in inv.workloads}
    for o in by_kind.get("NetworkPolicy", []):
        md = o.get("metadata") or {}
        ns = md.get("namespace", "default")
        spec = o.get("spec") or {}
        types = spec.get("policyTypes") or (["Ingress"] + (["Egress"] if "egress" in spec else []))
        if "Ingress" not in types:
            continue
        for w in inv.workloads:
            if w.namespace == ns and selector_matches(spec.get("podSelector") or {}, w.labels):
                selecting[w.id].append(o)
    for w in inv.workloads:
        pols = selecting[w.id]
        if not pols:
            inv.allowed_sources[w.id] = None
            continue
        allowed: set[str] = set()
        for pol in pols:
            ns = pol["metadata"].get("namespace", "default")
            for rule in (pol.get("spec") or {}).get("ingress") or []:
                peers = rule.get("from")
                if not peers:  # a rule without `from` allows every source
                    allowed |= {x.id for x in inv.workloads}
                    inv.ipblock_ingress.add(w.id)
                    continue
                for peer in peers:
                    if "ipBlock" in peer:
                        inv.ipblock_ingress.add(w.id)
                        continue
                    nsel, psel = peer.get("namespaceSelector"), peer.get("podSelector")
                    for src in inv.workloads:
                        if nsel is not None:
                            if not selector_matches(nsel, inv.namespaces.get(src.namespace, {})):
                                continue
                        elif src.namespace != ns:
                            continue
                        if psel is not None and not selector_matches(psel, src.labels):
                            continue
                        allowed.add(src.id)
        allowed.discard(w.id)
        inv.allowed_sources[w.id] = frozenset(allowed)


def _rbac(inv: K8sInventory, by_kind: dict[str, list[dict]]) -> None:
    roles: dict[tuple[str | None, str], list[dict]] = {}
    for o in by_kind.get("ClusterRole", []):
        roles[(None, o["metadata"]["name"])] = o.get("rules") or []
    for o in by_kind.get("Role", []):
        md = o["metadata"]
        roles[(md.get("namespace", "default"), md["name"])] = o.get("rules") or []
    bindings = []  # (scope namespace or None, rules, subjects, label)
    for o in by_kind.get("ClusterRoleBinding", []):
        ref = o.get("roleRef") or {}
        bindings.append((None, roles.get((None, ref.get("name")), []),
                         _subjects(o, None, inv.service_accounts), ref.get("name"),
                         o["metadata"]["name"]))
    for o in by_kind.get("RoleBinding", []):
        md = o["metadata"]
        ns = md.get("namespace", "default")
        ref = o.get("roleRef") or {}
        key = (None, ref.get("name")) if ref.get("kind") == "ClusterRole" else (ns, ref.get("name"))
        bindings.append((ns, roles.get(key, []), _subjects(o, ns, inv.service_accounts),
                         ref.get("name"), md["name"]))
    ns_sas: dict[str, set[str]] = {}
    for sid, info in inv.service_accounts.items():
        ns_sas.setdefault(info["namespace"], set()).add(sid)
    for scope, rules, subjects, role_name, bname in bindings:
        for sid in sorted(subjects):
            inv.service_accounts.setdefault(sid, {"namespace": sid.split(":", 2)[2].split("/")[0],
                                                  "name": sid.rsplit("/", 1)[1],
                                                  "automount": None, "irsa_role_arn": None})
            if scope is None and role_name == "cluster-admin":
                inv.escalates.setdefault(sid, f"bound to cluster-admin ({bname})")
            for rule in rules:
                named = bool(rule.get("resourceNames"))
                if scope is None:
                    for verbs, res, why in _ESCALATION:
                        if res == _SECRET_READ[1] and named:
                            continue  # reads only the named Secrets (below)
                        if _grants(rule, verbs, res):
                            inv.escalates.setdefault(sid, f"{why} ({bname} -> {role_name})")
                elif any(_grants(rule, v, r) for v, r in _NS_TAKEOVER):
                    inv.assume.setdefault(sid, set()).update(ns_sas.get(scope, set()) - {sid})
                    inv.ns_exec.setdefault(sid, set()).add(scope)
                    inv.secret_readers.setdefault(f"{scope}/*", set()).add(sid)
                if _grants(rule, *_SECRET_READ):
                    for n in rule.get("resourceNames") or ["*"]:
                        inv.secret_readers.setdefault(f"{scope or '*'}/{n}", set()).add(sid)


def secret_readers(inv: K8sInventory, secret: str) -> set[str]:
    """ServiceAccounts allowed to read Secret "<ns>/<name>" (cluster admin added by caller)."""
    ns, name = secret.split("/", 1)
    out: set[str] = set()
    for key, sids in inv.secret_readers.items():
        kns, kname = key.split("/", 1)
        if kns in ("*", ns) and fnmatch.fnmatchcase(name, kname if kname != "*" else "*"):
            out |= sids
    return out
