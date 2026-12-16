"""Live views of one namespace: a service map and CPU/memory/restart history. Read-only; history is kept in memory."""
from __future__ import annotations

import re
import threading
import time
from collections import deque

from .discovery import pod_status
from .kube import KubeError, Unauthorized
from .registry import owner_of

SAMPLES = 240  # one hour at the default 15 s interval
_QUANTITY = re.compile(r"^([0-9.]+(?:e[0-9]+)?)([a-zA-Z]*)$")
_UNITS = {"": 1, "n": 1e-9, "u": 1e-6, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
          "Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40}


def quantity(text) -> float:
    """A Kubernetes quantity ('250m', '128Mi', '1') as a plain number; 0 if unreadable."""
    m = _QUANTITY.match(str(text or ""))
    return float(m.group(1)) * _UNITS[m.group(2)] if m and m.group(2) in _UNITS else 0.0


def _resources(pod: dict) -> dict:
    """Summed requests/limits. A total is None when any container leaves it unset (there is no bound)."""
    out = {}
    for key, side, res in (("cpu_request", "requests", "cpu"), ("cpu_limit", "limits", "cpu"),
                           ("mem_request", "requests", "memory"), ("mem_limit", "limits", "memory")):
        values = [((c.get("resources") or {}).get(side) or {}).get(res) for c in pod["spec"].get("containers", [])]
        out[key] = sum(quantity(v) for v in values) if values and all(values) else None
    return out


def pod_info(pod: dict) -> dict:
    statuses = pod.get("status", {}).get("containerStatuses", [])
    total = len(pod["spec"].get("containers", []))
    ready = sum(1 for s in statuses if s.get("ready"))
    kind, name = owner_of(pod)
    status = pod_status(pod)
    return {"name": pod["metadata"]["name"], "kind": kind, "workload": name, "status": status, "ready": ready, "containers": total,
            "healthy": status == "Succeeded" or (status == "Running" and ready == total),
            "restarts": sum(s.get("restartCount", 0) for s in statuses)}


def snapshot(kube, namespace: str) -> dict:
    fetched = kube.list("pods", [namespace])
    if fetched.denied or fetched.error:
        return {"denied": True, "error": fetched.error or "Not allowed to list pods.", "pods": [], "metrics": False, "metrics_error": ""}
    usage, problem = {}, ""
    try:
        for item in kube.pod_metrics(namespace):
            usage[item["metadata"]["name"]] = (sum(quantity(c["usage"].get("cpu")) for c in item.get("containers", [])),
                                               sum(quantity(c["usage"].get("memory")) for c in item.get("containers", [])))
    except Unauthorized:
        raise
    except (KubeError, ValueError, KeyError) as e:
        code = getattr(e, "code", "")
        problem = ("Not allowed to read pod metrics." if code == "denied" else
                   "The metrics API is not available. Install metrics-server to see CPU and memory.")
    pods = []
    for p in fetched.items:
        cpu, mem = usage.get(p["metadata"]["name"], (None, None))
        pods.append({**pod_info(p), **_resources(p), "cpu": cpu, "memory": mem})
    return {"denied": False, "error": "", "pods": sorted(pods, key=lambda p: p["name"]), "metrics": not problem, "metrics_error": problem}


def totals(snap: dict) -> dict:
    pods = snap["pods"]
    measured = [p for p in pods if p["cpu"] is not None]
    return {"pods": len(pods), "healthy": sum(p["healthy"] for p in pods), "restarts": sum(p["restarts"] for p in pods),
            # None, not 0, when nothing was measured: a chart must show a gap rather than invent a value
            "cpu": sum(p["cpu"] for p in measured) if measured else None,
            "memory": sum(p["memory"] for p in measured) if measured else None}


class Monitor:
    def __init__(self, interval: int):
        self.interval, self.history, self.latest = interval, {}, {}
        self.lock = threading.Lock()

    def view(self, conn, namespace: str) -> dict:
        """Latest snapshot plus history. Takes a new sample when the last one is older than the interval."""
        key = (conn.cluster_id, namespace)
        with self.lock:  # one sample at a time, however many tabs are open
            taken, snap = self.latest.get(key, (0.0, None))
            if snap is None or time.monotonic() - taken >= self.interval - 1:
                snap = snapshot(conn.collector, namespace)
                self.latest[key] = (time.monotonic(), snap)
                if not snap["denied"]:
                    self.history.setdefault(key, deque(maxlen=SAMPLES)).append({"t": int(time.time()), **totals(snap)})
            return {"namespace": namespace, "interval": self.interval, **snap, "totals": totals(snap), "history": list(self.history.get(key, []))}


def topology(kube, namespace: str) -> dict:
    """Ingress -> Service -> workload, with how many pods are ready behind each."""
    fetched = {kind: kube.list(kind, [namespace]) for kind in ("pods", "services", "ingresses")}
    workloads, labels = {}, {}
    for pod in fetched["pods"].items:
        info = pod_info(pod)
        if info["status"] == "Succeeded":
            continue
        wid = f"{info['kind']}/{info['workload']}"
        w = workloads.setdefault(wid, {"id": wid, "kind": info["kind"], "name": info["workload"], "pods": [], "healthy": 0, "restarts": 0})
        w["pods"].append(info)
        w["healthy"] += info["healthy"]
        w["restarts"] += info["restarts"]
        labels.setdefault(wid, []).append((pod["metadata"].get("labels") or {}, info["healthy"]))
    services = []
    for s in fetched["services"].items:
        spec = s.get("spec", {})
        selector = spec.get("selector") or {}
        targets, total, ready = [], 0, 0
        for wid, pods in labels.items():
            hits = [healthy for lab, healthy in pods if selector and all(lab.get(k) == v for k, v in selector.items())]
            if hits:
                targets.append(wid)
                total += len(hits)
                ready += sum(hits)
        state = "external" if not selector else "down" if not ready else "degraded" if ready < total else "ok"
        services.append({"name": s["metadata"]["name"], "type": spec.get("type", "ClusterIP"),
                         "ports": [p.get("port") for p in spec.get("ports", [])], "targets": targets, "pods": total, "ready": ready, "state": state})
    ingresses = []
    for i in fetched["ingresses"].items:
        spec = i.get("spec", {})
        hosts, backends = [], []
        if (spec.get("defaultBackend") or {}).get("service"):
            backends.append(spec["defaultBackend"]["service"]["name"])
        for rule in spec.get("rules") or []:
            if rule.get("host"):
                hosts.append(rule["host"])
            backends += [p["backend"]["service"]["name"] for p in (rule.get("http") or {}).get("paths", []) if p.get("backend", {}).get("service")]
        ingresses.append({"name": i["metadata"]["name"], "hosts": hosts, "tls": bool(spec.get("tls")), "services": sorted(set(backends))})
    return {"namespace": namespace, "denied": [k for k, f in fetched.items() if f.denied or f.error],
            "ingresses": sorted(ingresses, key=lambda x: x["name"]), "services": sorted(services, key=lambda x: x["name"]),
            "workloads": sorted(workloads.values(), key=lambda x: x["id"])}
