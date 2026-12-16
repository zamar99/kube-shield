"""Clearly-labelled demo cluster. It feeds the REAL scanners with fictional objects; nothing here is a finding
from a real cluster, and scans made against it are stored with source='demo'."""
from __future__ import annotations

import copy
import time
from typing import Dict, List, Optional

from .kube import Fetch, RESOURCES

TS = "2026-01-10T09:00:00Z"
DENIED = {"webhooks"}  # the demo identity cannot read these, to show 'Not assessed'


def _meta(name, ns=None, labels=None, **extra):
    m = {"name": name, "creationTimestamp": TS, "uid": "demo-" + name, "labels": labels or {}}
    if ns:
        m["namespace"] = ns
    m.update(extra)
    return m


def pod(ns, name, image, owner=None, sc=None, psc=None, spec=None, env=None, resources=None, node="node-1", ports=None, phase="Running", status_extra=None):
    c = {"name": name.split("-")[0], "image": image}
    if sc is not None:
        c["securityContext"] = sc
    if env:
        c["env"] = env
    if resources is not False:
        c["resources"] = resources or {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}}
    if ports:
        c["ports"] = ports
    pspec = {"containers": [c], "nodeName": node, "serviceAccountName": "default"}
    if psc is not None:
        pspec["securityContext"] = psc
    pspec.update(spec or {})
    refs = [{"kind": "ReplicaSet", "name": owner + "-7d9f8b6c4d", "controller": True}] if owner else []
    status = {"phase": phase, "containerStatuses": [{"name": c["name"], "ready": phase == "Running", "restartCount": 0}]}
    status.update(status_extra or {})
    return {"metadata": _meta(name, ns, {"app": owner} if owner else None, ownerReferences=refs), "spec": pspec, "status": status}


HARDENED = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "runAsUser": 10001,
            "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}}


def build() -> Dict[str, list]:
    namespaces = [
        {"metadata": _meta("default"), "status": {"phase": "Active"}},
        {"metadata": _meta("kube-system"), "status": {"phase": "Active"}},
        {"metadata": _meta("kube-public"), "status": {"phase": "Active"}},
        {"metadata": _meta("kube-node-lease"), "status": {"phase": "Active"}},
        {"metadata": _meta("shop", labels={"team": "storefront"}), "status": {"phase": "Active"}},
        {"metadata": _meta("payments", labels={"pod-security.kubernetes.io/enforce": "restricted", "team": "payments"}), "status": {"phase": "Active"}},
        {"metadata": _meta("monitoring", labels={"team": "platform"}), "status": {"phase": "Active"}},
        {"metadata": _meta("staging", labels={"pod-security.kubernetes.io/enforce": "privileged"}), "status": {"phase": "Active"}},
    ]
    pods: List[dict] = [
        pod("kube-system", "coredns-0", "registry.k8s.io/coredns/coredns:v1.11.3", "coredns", sc=HARDENED),
        pod("default", "legacy-app-0", "nginx:latest", "legacy-app", spec={"hostNetwork": True}),
        pod("shop", "web-0", "docker.io/library/nginx:latest", "web", sc={"privileged": True}, resources=False,
            env=[{"name": "DB_PASSWORD", "value": "demo-only-credential"}, {"name": "LOG_LEVEL", "value": "info"}],
            spec={"volumes": [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}], "hostPID": True}),
        pod("shop", "api-0", "ghcr.io/example/api:1.8.2", "api", sc={"runAsUser": 0, "capabilities": {"add": ["SYS_ADMIN"]}},
            env=[{"name": "API_KEY", "valueFrom": {"secretKeyRef": {"name": "api", "key": "key"}}}], node="node-2"),
        pod("shop", "worker-0", "ghcr.io/example/worker@sha256:" + "a" * 64, "worker", sc=HARDENED, psc={"runAsNonRoot": True}),
        pod("payments", "ledger-0", "registry.example.com/ledger@sha256:" + "b" * 64, "ledger", sc=HARDENED,
            spec={"serviceAccountName": "ledger", "automountServiceAccountToken": False}, node="node-2"),
        pod("monitoring", "grafana-0", "grafana/grafana:11.0.0", "grafana", node="node-3", ports=[{"containerPort": 3000, "hostPort": 3000}]),
        pod("monitoring", "crashy-0", "busybox:1.36", "crashy", node="node-3", phase="Running",
            status_extra={"containerStatuses": [{"name": "crashy", "ready": False, "restartCount": 14, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}),
        pod("staging", "test-0", "alpine", "test", sc={}, node="node-1"),
    ]
    nodes = []
    for i, (ready, pressure) in enumerate([(True, False), (True, False), (True, True)], 1):
        conds = [{"type": "Ready", "status": "True" if ready else "False"}, {"type": "DiskPressure", "status": "True" if pressure else "False"}]
        nodes.append({"metadata": _meta(f"node-{i}", labels={"cloud.google.com/gke-nodepool": "demo-pool"}),
                      "spec": {"providerID": f"gce://demo/zone/node-{i}"},
                      "status": {"conditions": conds, "allocatable": {"cpu": "2", "memory": "8Gi"},
                                 "nodeInfo": {"kubeletVersion": "v1.31.4-gke.100", "containerRuntimeVersion": "containerd://1.7.2", "osImage": "Container-Optimized OS"}}})
    rb = lambda name, role, subjects, ns=None, kind="ClusterRoleBinding": {"metadata": _meta(name, ns), "roleRef": {"kind": "ClusterRole", "name": role, "apiGroup": "rbac.authorization.k8s.io"}, "subjects": subjects}  # noqa: E731
    return {
        "namespaces": namespaces, "pods": pods, "nodes": nodes, "controlplane": [],
        "clusterrolebindings": [
            rb("dev-admins", "cluster-admin", [{"kind": "Group", "name": "dev-team"}]),
            rb("ci-bot-admin", "cluster-admin", [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "staging"}]),
            rb("system:node", "system:node", [{"kind": "Group", "name": "system:nodes"}]),
            rb("public-reader", "view", [{"kind": "Group", "name": "system:unauthenticated"}]),
        ],
        "rolebindings": [rb("default-edit", "edit", [{"kind": "ServiceAccount", "name": "default", "namespace": "shop"}], "shop", "RoleBinding")],
        "clusterroles": [{"metadata": _meta("ops-all"), "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
                         {"metadata": _meta("secret-reader"), "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]},
                         {"metadata": _meta("deployer"), "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind", "escalate"]}]}],
        "roles": [], "serviceaccounts": [{"metadata": _meta("default", "shop")}, {"metadata": _meta("ledger", "payments")}],
        "services": [
            {"metadata": _meta("web", "shop"), "spec": {"type": "LoadBalancer", "selector": {"app": "web"}, "ports": [{"port": 80}]}},
            {"metadata": _meta("admin", "shop"), "spec": {"type": "NodePort", "selector": {"app": "api"}, "ports": [{"port": 8080, "nodePort": 31080}]}},
            {"metadata": _meta("proxy", "monitoring"), "spec": {"type": "ClusterIP", "selector": {"app": "grafana"}, "externalIPs": ["203.0.113.10"], "ports": [{"port": 80}]}},
            {"metadata": _meta("dashboard", "kube-system"), "spec": {"type": "NodePort", "ports": [{"port": 443, "nodePort": 30443}]}},
        ],
        "ingresses": [{"metadata": _meta("shop", "shop"), "spec": {"rules": [{"host": "shop.example.com"}]}}],
        "networkpolicies": [{"metadata": _meta("allow-all", "monitoring"), "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}},
                            {"metadata": _meta("default-deny", "payments"), "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}],
        "configmaps": [{"metadata": _meta("app-config", "shop"), "data": {"DB_PASSWORD": "demo-only-credential", "LOG_FORMAT": "json"}}],
        "secrets": [{"metadata": {"namespace": "shop", "name": "legacy-token"}, "type": "kubernetes.io/service-account-token"},
                    {"metadata": {"namespace": "shop", "name": "api"}, "type": "Opaque"}],
        "persistentvolumes": [{"metadata": _meta("pv-local"), "spec": {"hostPath": {"path": "/mnt/data"}, "accessModes": ["ReadWriteOnce"]}, "status": {"phase": "Bound"}},
                              {"metadata": _meta("pv-shared"), "spec": {"accessModes": ["ReadWriteMany"], "claimRef": {"name": "shared"}}, "status": {"phase": "Released"}}],
        "persistentvolumeclaims": [], "storageclasses": [{"metadata": _meta("standard"), "provisioner": "pd.csi.storage.gke.io"}],
        "webhooks": [],
    }


# (namespace, pod, container, previous instance) -> log text. All values are fictional.
LOGS = {
    ("shop", "web-0", "web", False): "starting nginx\nupstream auth header: Authorization: Bearer demo0only0token0value0123456789\nGET /health 200\n",
    ("shop", "api-0", "api", False): "api listening on :8080\nconnecting to postgres://app:demo-only-credential@db:5432/shop\n"
                                     "aws client ready key=" + "AKIA" + "IOSFODNN7EXAMPLE" + "\n",
    ("monitoring", "crashy-0", "crashy", True): "boot failed\nconfig dump: db_password=demo-only-credential retries=3\n",
    ("payments", "ledger-0", "ledger", False): "password: incorrect for user alice\ntoken expired, refreshing\n"
                                               "loaded secret=payments/ledger-db\nsession_id=abc123def456 request_id=9f8e7d\n",
}


class DemoKube:
    live = False
    demo = True

    def pod_metrics(self, namespace: str) -> list:
        """Fictional usage that drifts a little, so the demo charts have something to draw."""
        step = int(time.time() // 15)
        return [{"metadata": {"name": p["metadata"]["name"]}, "containers": [{"name": p["spec"]["containers"][0]["name"], "usage": {
            "cpu": f"{20 + (step * 7 + i * 13) % 60}m", "memory": f"{64 + i * 24 + (step * 3 + i) % 20}Mi"}}]}
            for i, p in enumerate(self.data["pods"]) if p["metadata"]["namespace"] == namespace]

    def __init__(self):
        self.data = build()

    def list(self, kind: str, namespaces: Optional[list] = None) -> Fetch:
        if kind in DENIED:
            return Fetch(denied=True, error="demo identity is not allowed to read this resource")
        items = copy.deepcopy(self.data.get(kind, []))
        if RESOURCES[kind][1] and namespaces is not None:
            items = [i for i in items if i["metadata"].get("namespace") in namespaces]
        return Fetch(items=items)

    def version(self):
        return {"gitVersion": "v1.31.4-gke.100", "platform": "linux/amd64"}

    def health(self):
        return "[+]ping ok\n[+]etcd ok\n[+]informer-sync ok\nreadyz check passed\n"

    def node_config(self, node):
        raise PermissionError("nodes/proxy is forbidden for the demo identity")

    def logs(self, namespace, pod, container, lines, limit_bytes, previous=False):
        return LOGS.get((namespace, pod, container, previous), "ready\n")

    def can_i(self, verb, resource, all_namespaces=True):
        return not (resource.startswith("validatingwebhook") or resource == "nodes/proxy")
