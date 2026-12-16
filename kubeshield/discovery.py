"""Cluster, namespace and pod discovery for the UI (read-only)."""
from __future__ import annotations

import time
from calendar import timegm
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

PERMISSION_PROBES = [  # (verb, resource, what it enables)
    ("list", "namespaces", "Namespace discovery and namespace checks"), ("list", "pods", "Workload, image, secret and node checks"),
    ("list", "nodes", "Node checks and version skew"), ("list", "services", "Network exposure checks"),
    ("list", "ingresses.networking.k8s.io", "Ingress TLS check"), ("list", "networkpolicies.networking.k8s.io", "Network isolation checks"),
    ("list", "serviceaccounts", "Service account checks"), ("list", "roles.rbac.authorization.k8s.io", "RBAC role checks"),
    ("list", "rolebindings.rbac.authorization.k8s.io", "RBAC binding checks"), ("list", "clusterroles.rbac.authorization.k8s.io", "RBAC cluster role checks"),
    ("list", "clusterrolebindings.rbac.authorization.k8s.io", "RBAC cluster binding checks"), ("list", "configmaps", "ConfigMap credential check"),
    ("list", "secrets", "Secret metadata checks (values are never read)"), ("get", "pods/log", "Credential detection in container logs"), ("list", "persistentvolumes", "Storage checks"),
    ("list", "persistentvolumeclaims", "Storage checks"), ("list", "storageclasses.storage.k8s.io", "Storage encryption check"),
    ("list", "validatingwebhookconfigurations.admissionregistration.k8s.io", "Admission controller detection"),
    ("get", "nodes/proxy", "Kubelet configuration checks"),
    ("list", "pods.metrics.k8s.io", "CPU and memory on the Monitoring page"),
]


def age_seconds(ts: str) -> Optional[int]:
    try:
        return max(0, int(time.time() - timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))))
    except (TypeError, ValueError):
        return None


def detect_provider(version: dict, nodes: list) -> str:
    git = (version or {}).get("gitVersion", "")
    labels = {}
    for n in nodes[:3]:
        labels.update(n["metadata"].get("labels") or {})
    ids = " ".join((n.get("spec") or {}).get("providerID", "") for n in nodes[:3])
    if "-gke" in git or "cloud.google.com/gke-nodepool" in labels or ids.startswith("gce://"):
        return "GKE (Google Cloud)"
    if "kubernetes.azure.com/cluster" in labels or ids.startswith("azure://"):
        return "AKS (Azure)"
    if "-eks-" in git or "eks.amazonaws.com/nodegroup" in labels or ids.startswith("aws://"):
        return "EKS (AWS)"
    if "minikube.k8s.io/name" in labels:
        return "Minikube (local)"
    if "+k3s" in git:
        return "k3s"
    if ids.startswith("kind://") or "kind" in (nodes[0]["metadata"]["name"] if nodes else ""):
        return "kind (local)"
    return "Unknown / self-managed"


def overview(kube) -> dict:
    version = kube.version()
    nodes = kube.list("nodes")
    namespaces = kube.list("namespaces")
    try:
        health = [l for l in kube.health().splitlines() if l.startswith("[")]
        failing = [l for l in health if l.startswith("[-]")]
        health_info = {"available": True, "checks": len(health), "failing": [l[3:].split()[0] for l in failing]}
    except Exception:
        health_info = {"available": False, "checks": 0, "failing": []}
    rows = []
    for n in nodes.items:
        conds = {c["type"]: c["status"] for c in n["status"].get("conditions", [])}
        info = n["status"].get("nodeInfo", {})
        rows.append({"name": n["metadata"]["name"], "ready": conds.get("Ready") == "True",
                     "roles": sorted(k.split("/")[1] for k in (n["metadata"].get("labels") or {}) if k.startswith("node-role.kubernetes.io/")),
                     "kubelet": info.get("kubeletVersion"), "os": info.get("osImage"), "runtime": info.get("containerRuntimeVersion"),
                     "pressure": [t for t in ("MemoryPressure", "DiskPressure", "PIDPressure") if conds.get(t) == "True"],
                     "cpu": n["status"].get("allocatable", {}).get("cpu"), "memory": n["status"].get("allocatable", {}).get("memory")})
    return {"version": version.get("gitVersion"), "platform": version.get("platform"),
            "provider": detect_provider(version, nodes.items),
            "nodes": {"total": len(rows), "ready": sum(r["ready"] for r in rows), "items": rows, "denied": nodes.denied},
            "namespaces": {"total": len(namespaces.items), "denied": namespaces.denied}, "health": health_info}


def namespaces(kube) -> dict:
    ns = kube.list("namespaces")
    pods = kube.list("pods")
    counts = {}
    for p in pods.items:
        counts[p["metadata"]["namespace"]] = counts.get(p["metadata"]["namespace"], 0) + 1
    rows = []
    for n in ns.items:
        meta = n["metadata"]
        labels = meta.get("labels") or {}
        rows.append({"name": meta["name"], "phase": n.get("status", {}).get("phase", "Active"), "pods": None if pods.denied else counts.get(meta["name"], 0),
                     "age": age_seconds(meta.get("creationTimestamp")), "labels": labels,
                     "psa_enforce": labels.get("pod-security.kubernetes.io/enforce"), "annotations": len(meta.get("annotations") or {})})
    return {"items": sorted(rows, key=lambda r: r["name"]), "denied": ns.denied, "pods_denied": pods.denied, "error": ns.error if ns.denied else ""}


def pod_status(pod: dict) -> str:
    for st in pod.get("status", {}).get("containerStatuses", []) + pod.get("status", {}).get("initContainerStatuses", []):
        w = (st.get("state") or {}).get("waiting")
        if w and w.get("reason"):
            return w["reason"]
        t = (st.get("state") or {}).get("terminated")
        if t and t.get("reason") not in (None, "Completed"):
            return t["reason"]
    if pod["metadata"].get("deletionTimestamp"):
        return "Terminating"
    return pod.get("status", {}).get("phase", "Unknown")


def pod_row(pod: dict) -> dict:
    statuses = pod.get("status", {}).get("containerStatuses", [])
    return {"name": pod["metadata"]["name"], "namespace": pod["metadata"]["namespace"], "status": pod_status(pod),
            "ready": f"{sum(1 for s in statuses if s.get('ready'))}/{len(pod['spec'].get('containers', []))}",
            "restarts": sum(s.get("restartCount", 0) for s in statuses), "node": pod["spec"].get("nodeName"),
            "age": age_seconds(pod["metadata"].get("creationTimestamp")),
            "images": [c.get("image") for c in pod["spec"].get("containers", [])]}


def pods(kube, namespace: str, query: str = "", status: str = "", offset: int = 0, limit: int = 25) -> dict:
    f = kube.list("pods", [namespace])
    if f.denied:
        return {"denied": True, "items": [], "total": 0, "statuses": []}
    rows = [pod_row(p) for p in f.items]
    statuses = sorted({r["status"] for r in rows})
    q = query.lower()
    if q:
        rows = [r for r in rows if q in r["name"].lower() or any(q in i.lower() for i in r["images"]) or q in (r["node"] or "").lower()]
    if status:
        rows = [r for r in rows if r["status"] == status]
    rows.sort(key=lambda r: r["name"])
    return {"denied": False, "total": len(rows), "items": rows[offset:offset + limit], "statuses": statuses, "offset": offset, "limit": limit}


def permissions(kube) -> list:
    def probe(item):
        verb, resource, why = item
        try:
            allowed = kube.can_i(verb, resource, all_namespaces=resource != "nodes/proxy" and not resource.startswith(("namespaces", "nodes", "clusterrole", "persistentvolumes", "storageclasses", "validating")))
        except Exception:
            allowed = None
        return {"verb": verb, "resource": "pod metrics" if "metrics" in resource else resource.split(".")[0], "allowed": allowed, "enables": why}
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(probe, PERMISSION_PROBES))
