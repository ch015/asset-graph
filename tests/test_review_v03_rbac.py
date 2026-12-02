"""Kubernetes RBAC reading (v0.3 implementation review M-05)."""

from __future__ import annotations

from asset_graph.triage import k8s


def _inv(*objs):
    base = [
        {"kind": "Namespace", "metadata": {"name": "search"}},
        {"kind": "ServiceAccount", "metadata": {"name": "solr", "namespace": "search"}},
        {"kind": "ServiceAccount", "metadata": {"name": "indexer", "namespace": "search"}},
        {"kind": "ServiceAccount", "metadata": {"name": "other", "namespace": "misc"}},
    ]
    return k8s.build_inventory(base + list(objs))


def _crb(name, role, subjects):
    return {"kind": "ClusterRoleBinding", "metadata": {"name": name},
            "roleRef": {"kind": "ClusterRole", "name": role}, "subjects": subjects}


def _rb(name, ns, role, subjects, kind="Role"):
    return {"kind": "RoleBinding", "metadata": {"name": name, "namespace": ns},
            "roleRef": {"kind": kind, "name": role}, "subjects": subjects}


SOLR = [{"kind": "ServiceAccount", "name": "solr", "namespace": "search"}]
SOLR_ID = "k8s:sa:search/solr"


def test_resource_names_limit_secret_reads_to_those_secrets():
    inv = _inv({"kind": "ClusterRole", "metadata": {"name": "read-one-secret"},
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                           "resourceNames": ["unrelated-config"]}]},
               _crb("solr-read-one", "read-one-secret", SOLR))
    assert SOLR_ID not in inv.escalates
    assert k8s.secret_readers(inv, "search/unrelated-config") == {SOLR_ID}
    assert SOLR_ID not in k8s.secret_readers(inv, "search/solr-admin")


def test_pods_exec_in_a_namespace_takes_over_its_workloads():
    inv = _inv({"kind": "Role", "metadata": {"name": "exec", "namespace": "search"},
                "rules": [{"apiGroups": [""], "resources": ["pods/exec"],
                           "verbs": ["create", "get"]}]},
               _rb("solr-exec", "search", "exec", SOLR))
    assert inv.assume.get(SOLR_ID) == {"k8s:sa:search/indexer"}
    assert inv.ns_exec.get(SOLR_ID) == {"search"}


def test_workload_update_in_a_namespace_is_a_takeover():
    inv = _inv({"kind": "Role", "metadata": {"name": "deployer", "namespace": "search"},
                "rules": [{"apiGroups": ["apps"], "resources": ["deployments"],
                           "verbs": ["patch"]}]},
               _rb("solr-deploy", "search", "deployer", SOLR))
    assert inv.ns_exec.get(SOLR_ID) == {"search"}


def test_namespaced_binding_creation_or_escalate_is_a_takeover():
    for rule in ({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"],
                  "verbs": ["create"]},
                 {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"],
                  "verbs": ["escalate"]}):
        inv = _inv({"kind": "Role", "metadata": {"name": "r", "namespace": "search"},
                    "rules": [rule]}, _rb("b", "search", "r", SOLR))
        assert inv.ns_exec.get(SOLR_ID) == {"search"}, rule
        assert SOLR_ID in k8s.secret_readers(inv, "search/solr-admin"), rule


def test_system_authenticated_group_covers_every_service_account():
    inv = _inv({"kind": "ClusterRole", "metadata": {"name": "launch"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
               _crb("everyone", "launch", [{"kind": "Group", "name": "system:authenticated"}]))
    assert {"k8s:sa:search/solr", "k8s:sa:search/indexer", "k8s:sa:misc/other"} <= set(
        inv.escalates)


def test_api_group_must_match_the_resource():
    # "pods" in the metrics API group is read-only metrics, not the core Pod resource
    inv = _inv({"kind": "ClusterRole", "metadata": {"name": "metrics"},
                "rules": [{"apiGroups": ["metrics.k8s.io"], "resources": ["pods"],
                           "verbs": ["create", "get"]}]},
               _crb("m", "metrics", SOLR))
    assert SOLR_ID not in inv.escalates


def test_cluster_wide_pod_exec_escalates():
    inv = _inv({"kind": "ClusterRole", "metadata": {"name": "exec-all"},
                "rules": [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}]},
               _crb("x", "exec-all", SOLR))
    assert "exec" in inv.escalates[SOLR_ID]
