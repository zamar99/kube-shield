"""Check registry, the context checks run in, and shared workload helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 3, "low": 1, "info": 0}
STATUSES = ("passed", "failed", "not_assessed", "error", "skipped")
CATEGORIES = {
    "cluster": "Cluster configuration", "rbac": "RBAC & identity", "workload": "Workload & pod security",
    "network": "Network security", "images": "Container images", "secrets": "Secrets & configuration",
    "nodes": "Nodes & infrastructure", "storage": "Storage", "compliance": "Policy & compliance",
}


class NotAssessed(Exception):
    """The check could not be evaluated. It is never reported as passed."""

    def __init__(self, reason: str, missing: Sequence[tuple] = ()):
        super().__init__(reason)
        self.reason, self.missing = reason, list(missing)


class CheckError(Exception):
    """Unexpected failure while evaluating a check."""


@dataclass
class Violation:
    kind: str
    name: str
    namespace: str = ""
    evidence: str = ""
    container: str = ""


@dataclass
class Fix:
    text: str
    yaml: str = ""
    commands: List[str] = field(default_factory=list)
    impact: str = ""


@dataclass
class Check:
    id: str
    category: str
    title: str
    severity: str
    description: str
    why: str
    impact: str
    standards: List[str]
    fix: Fix
    fn: Callable
    needs: List[str] = field(default_factory=list)
    confidence: str = "high"
    verified: bool = True  # evidence comes straight from the API object, not inferred


REGISTRY: Dict[str, Check] = {}


def check(id, category, title, severity, needs=(), standards=(), why="", impact="", description="",
          fix: Optional[Fix] = None, confidence="high", verified=True):
    def wrap(fn):
        assert id not in REGISTRY and severity in SEVERITIES and category in CATEGORIES, id
        REGISTRY[id] = Check(id, category, title, severity, description or title, why, impact,
                             list(standards), fix or Fix("See the linked standard."), fn, list(needs),
                             confidence, verified)
        return fn
    return wrap


class CheckCtx:
    """What a check sees: scoped, permission-aware access to cluster data."""

    def __init__(self, snapshot, namespaces: Optional[Sequence[str]], settings, stop: Callable[[], bool] = lambda: False):
        self.snap, self.namespaces, self.settings, self.stop = snapshot, namespaces, settings, stop
        self.evaluated = 0
        self.partial: List[str] = []

    @property
    def scoped(self) -> bool:
        """True when the identity can only see one namespace, so cluster objects are expected to be unreadable."""
        return bool(getattr(self.snap, "namespace", None))

    def in_scope(self, namespace: str) -> bool:
        return self.namespaces is None or namespace in self.namespaces

    def items(self, kind: str, optional: bool = False) -> list:
        f = self.snap.list(kind, self.namespaces if kind not in ("controlplane",) else None)
        if f.denied:
            if optional:
                self.partial.append(f"{kind}: permission denied")
                return []
            raise NotAssessed(f"Permission denied listing {kind}.", [("list", kind)])
        if f.unsupported:
            if optional:
                return []
            raise NotAssessed(f"The cluster does not serve {kind}.")
        if f.error:
            if optional:
                self.partial.append(f"{kind}: {f.error}")
                return []
            raise CheckError(f.error)
        self.partial.extend(f.partial)
        items = f.items
        if kind == "namespaces":
            items = [n for n in items if self.in_scope(n["metadata"]["name"])]
        return items

    # ---- workloads: one entry per owning controller, not per pod replica
    def workloads(self) -> List[dict]:
        pods = self.items("pods")  # every caller records data gaps (partial notes), even when the list below is cached

        def build():
            seen, out = set(), []
            for pod in pods:
                if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
                    continue
                meta = pod["metadata"]
                kind, name = owner_of(pod)
                key = (meta.get("namespace", ""), kind, name)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"kind": kind, "name": name, "namespace": meta.get("namespace", ""),
                            "spec": pod.get("spec", {}), "meta": meta, "pod": pod})
            return out
        return self.snap.memo(("workloads", tuple(sorted(self.namespaces)) if self.namespaces else None), build)


def owner_of(pod: dict):
    meta = pod["metadata"]
    ref = next((r for r in meta.get("ownerReferences", []) if r.get("controller")), None)
    if not ref:
        return "Pod", meta["name"]
    if ref["kind"] == "ReplicaSet":
        return "Deployment", re.sub(r"-[a-z0-9]{5,10}$", "", ref["name"])
    return ref["kind"], ref["name"]


def containers(spec: dict, init: bool = True) -> Iterable[dict]:
    yield from spec.get("containers", [])
    if init:
        yield from spec.get("initContainers", [])
    yield from spec.get("ephemeralContainers", [])


def sc(container: dict) -> dict:
    return container.get("securityContext") or {}


def psc(spec: dict) -> dict:
    return spec.get("securityContext") or {}


def violation(w: dict, evidence: str, container: str = "") -> Violation:
    return Violation(w["kind"], w["name"], w["namespace"], evidence, container)


_UNITS = {"n": 1e-9, "u": 1e-6, "m": 1e-3, "": 1, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15,
          "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50}


def parse_quantity(q) -> float:
    m = re.fullmatch(r"([0-9.]+)([a-zA-Z]*)", str(q))
    if not m or m.group(2) not in _UNITS:
        raise ValueError(q)
    return float(m.group(1)) * _UNITS[m.group(2)]
