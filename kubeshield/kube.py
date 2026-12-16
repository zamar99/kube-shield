"""Read-only kubectl wrapper.

Safety properties enforced here (and tested):
  * only `get`, `version` and `auth can-i` are ever executed, so nothing can mutate a cluster;
  * the kubeconfig is always passed explicitly, ~/.kube/config and $KUBECONFIG are never used;
  * Secret objects are only read through a jsonpath that emits name/namespace/type, so values never
    enter this process.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .redact import redact

NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_N = r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?"
# The only API paths `get --raw` may request. Anything else (for example /api/v1/secrets) is refused.
RAW_PATHS = re.compile(rf"/version|/readyz\?verbose|/api/v1/nodes/{_N}/proxy/configz|"
                       rf"/apis/metrics\.k8s\.io/v1beta1/namespaces/{_N}/pods|"
                       rf"/api/v1/namespaces/{_N}/pods/{_N}/log\?container={_N}&tailLines=\d{{1,6}}&limitBytes=\d{{1,9}}(&previous=true)?")

# kind -> (kubectl resource, namespaced)
RESOURCES = {
    "namespaces": ("namespaces", False),
    "nodes": ("nodes", False),
    "pods": ("pods", True),
    "services": ("services", True),
    "ingresses": ("ingresses.networking.k8s.io", True),
    "networkpolicies": ("networkpolicies.networking.k8s.io", True),
    "serviceaccounts": ("serviceaccounts", True),
    "roles": ("roles.rbac.authorization.k8s.io", True),
    "rolebindings": ("rolebindings.rbac.authorization.k8s.io", True),
    "clusterroles": ("clusterroles.rbac.authorization.k8s.io", False),
    "clusterrolebindings": ("clusterrolebindings.rbac.authorization.k8s.io", False),
    "persistentvolumes": ("persistentvolumes", False),
    "persistentvolumeclaims": ("persistentvolumeclaims", True),
    "storageclasses": ("storageclasses.storage.k8s.io", False),
    "configmaps": ("configmaps", True),
    "secrets": ("secrets", True),  # metadata only, see _secret_meta
    "webhooks": ("validatingwebhookconfigurations.admissionregistration.k8s.io", False),
    "controlplane": ("pods", False),  # kube-system pods labelled tier=control-plane
}
SECRET_JSONPATH = 'jsonpath={range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{"|"}{.type}{"\\n"}{end}'


class KubeError(Exception):
    code = "error"


class Denied(KubeError):
    code = "denied"


class Unauthorized(KubeError):
    code = "credentials_expired"


class Unreachable(KubeError):
    code = "unreachable"


class Unsupported(KubeError):
    code = "unsupported"


def classify(stderr: str) -> KubeError:
    s = stderr.lower()
    msg = redact(stderr.strip().splitlines()[-1] if stderr.strip() else "kubectl failed")[:300]
    if "forbidden" in s:
        return Denied(msg)
    if any(x in s for x in ("unauthorized", "you must be logged in", "token has expired",
                            "provide credentials", "invalid bearer token", "credentials have expired")):
        return Unauthorized(msg)
    if any(x in s for x in ("doesn't have a resource type", "could not find the requested resource",
                            "no matches for kind", "not found")) and "namespace" not in s[:40]:
        return Unsupported(msg)
    if any(x in s for x in ("unable to connect", "dial tcp", "i/o timeout", "deadline exceeded",
                            "connection refused", "no such host", "timeout", "tls:", "x509")):
        return Unreachable(msg)
    return KubeError(msg)


@dataclass
class Fetch:
    items: list = field(default_factory=list)
    denied: bool = False
    unsupported: bool = False
    error: str = ""
    partial: List[str] = field(default_factory=list)  # human notes, e.g. namespaces we could not read


class Kube:
    """Live cluster access via kubectl."""

    live = True
    namespace: Optional[str] = None  # set when access is limited to one namespace (in-cluster install)

    def __init__(self, kubeconfig: str, context: Optional[str] = None, kubectl: str = "kubectl",
                 timeout: int = 30, max_parallel: int = 4, cache_dir: Optional[str] = None):
        self.kubeconfig, self.context, self.kubectl = kubeconfig, context, kubectl
        self.timeout, self.max_parallel = timeout, max_parallel
        self.cache_dir = cache_dir
        self._sem = threading.Semaphore(max_parallel)
        self._ns_cache = None

    # ------------------------------------------------------------------ execution
    @staticmethod
    def guard(args: Sequence[str]) -> None:
        if not args or not (args[0] in ("get", "version") or tuple(args[:2]) == ("auth", "can-i")):
            raise KubeError("Blocked: only read-only kubectl operations are allowed.")
        if any(a in ("-f", "--filename", "--edit", "-w", "--watch") for a in args):
            raise KubeError("Blocked kubectl flag.")
        if any(a.startswith("--raw") for a in args):
            if not (len(args) == 3 and tuple(args[:2]) == ("get", "--raw") and RAW_PATHS.fullmatch(args[2])):
                raise KubeError("Blocked: that raw API path is not on the read allow-list.")
        if args[0] == "get":
            names = [a for a in args[1:] if not a.startswith("-")]
            if names and any(part.split(".")[0] in ("secret", "secrets") for part in names[0].split(",")) and SECRET_JSONPATH not in args:
                raise KubeError("Blocked: Secret contents are never read.")

    def _env(self) -> Dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE") and k != "KUBECONFIG"}
        if self.cache_dir:
            env["KUBECACHEDIR"] = self.cache_dir
        return env

    def run(self, *args: str, timeout: Optional[int] = None, ok_codes=(0,)) -> str:
        self.guard(args)
        cmd = [self.kubectl, "--kubeconfig", self.kubeconfig, f"--request-timeout={self.timeout}s"]
        if self.context:
            cmd += ["--context", self.context]
        cmd += list(args)
        last: Optional[KubeError] = None
        for attempt in range(3):
            with self._sem:
                try:
                    done = subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=self._env(),
                                          timeout=timeout or self.timeout + 10)
                except FileNotFoundError:
                    raise KubeError("kubectl was not found. Install kubectl or use the Docker image.")
                except subprocess.TimeoutExpired:
                    last = Unreachable("kubectl timed out.")
                    time.sleep(0.5 * (attempt + 1))
                    continue
            if done.returncode in ok_codes:
                return done.stdout
            last = classify(done.stderr)
            transient = isinstance(last, Unreachable) or "serviceunavailable" in done.stderr.lower().replace(" ", "")
            if not transient:
                break
            time.sleep(0.5 * (attempt + 1))
        raise last or KubeError("kubectl failed")

    # ------------------------------------------------------------------ collection
    def _fetch(self, args: Sequence[str]) -> Fetch:
        try:
            out = self.run(*args)
        except Denied as e:
            return Fetch(denied=True, error=str(e))
        except Unsupported as e:
            return Fetch(unsupported=True, error=str(e))
        except Unauthorized:
            raise
        except KubeError as e:
            return Fetch(error=str(e))
        if args[-1].startswith("jsonpath="):
            rows = [line.split("|") for line in out.splitlines() if line.count("|") == 2]
            return Fetch(items=[{"metadata": {"namespace": r[0], "name": r[1]}, "type": r[2]} for r in rows])
        try:
            return Fetch(items=json.loads(out).get("items", []))
        except ValueError:
            return Fetch(error="Unexpected response from kubectl.")

    def _args(self, kind: str, scope: Sequence[str]) -> List[str]:
        resource = RESOURCES[kind][0]
        out = ["get", resource, *scope, "--chunk-size=500"]
        return out + ["-o", SECRET_JSONPATH if kind == "secrets" else "json"]

    def namespace_names(self) -> List[str]:
        if self._ns_cache is None:
            f = self.list("namespaces")
            self._ns_cache = [i["metadata"]["name"] for i in f.items] if f.items else []
        return self._ns_cache

    def list(self, kind: str, namespaces: Optional[Sequence[str]] = None) -> Fetch:
        resource, namespaced = RESOURCES[kind]
        if self.namespace:
            if kind == "namespaces":  # a Role can `get` its own namespace, never list them
                return self._own_namespace()
            if namespaced and namespaces is None:
                namespaces = [self.namespace]
        if kind == "controlplane":
            return self._fetch(["get", "pods", "-n", "kube-system", "-l", "tier=control-plane", "-o", "json"])
        if not namespaced:
            return self._fetch(self._args(kind, []))
        if namespaces is None:
            fetched = self._fetch(self._args(kind, ["-A"]))
            if not fetched.denied:
                return fetched
            names = self.namespace_names()  # cluster-wide list denied: try namespace by namespace
            if not names:
                return fetched
            return self._per_namespace(kind, names)
        return self._per_namespace(kind, list(namespaces))

    def _own_namespace(self) -> Fetch:
        try:
            return Fetch(items=[json.loads(self.run("get", "namespace", self.namespace, "-o", "json"))])
        except Denied as e:
            return Fetch(denied=True, error=str(e))
        except Unauthorized:
            raise
        except (KubeError, ValueError) as e:
            return Fetch(error=str(e))

    def pod_metrics(self, namespace: str) -> list:
        """CPU and memory use per pod from metrics-server (raises if the metrics API is not there)."""
        if not NAME_RE.match(namespace):
            raise KubeError("Invalid namespace.")
        return json.loads(self.run("get", "--raw", f"/apis/metrics.k8s.io/v1beta1/namespaces/{namespace}/pods")).get("items", [])

    def _per_namespace(self, kind: str, names: Sequence[str]) -> Fetch:
        names = [n for n in names if NAME_RE.match(n)]
        with ThreadPoolExecutor(self.max_parallel) as pool:
            results = list(pool.map(lambda n: self._fetch(self._args(kind, ["-n", n])), names))
        items = [i for r in results for i in r.items]
        denied = [n for n, r in zip(names, results) if r.denied]
        errors = [n for n, r in zip(names, results) if r.error and not r.denied]
        if names and len(denied) == len(names):
            return Fetch(denied=True, error=f"Permission denied in all {len(names)} namespaces.")
        partial = []
        if denied:
            partial.append(f"{kind}: permission denied in namespaces {', '.join(denied[:10])}")
        if errors:
            partial.append(f"{kind}: could not read namespaces {', '.join(errors[:10])}")
        return Fetch(items=items, partial=partial)

    def version(self) -> dict:
        return json.loads(self.run("get", "--raw", "/version"))

    def health(self) -> str:
        return self.run("get", "--raw", "/readyz?verbose", ok_codes=(0, 1))

    def node_config(self, node: str) -> dict:
        if not NAME_RE.match(node):
            raise KubeError("Invalid node name.")
        return json.loads(self.run("get", "--raw", f"/api/v1/nodes/{node}/proxy/configz")).get("kubeletconfig", {})

    def logs(self, namespace: str, pod: str, container: str, lines: int, limit_bytes: int, previous: bool = False) -> str:
        if not all(NAME_RE.match(x) for x in (namespace, pod, container)):
            raise KubeError("Invalid pod or container name.")
        path = f"/api/v1/namespaces/{namespace}/pods/{pod}/log?container={container}&tailLines={int(lines)}&limitBytes={int(limit_bytes)}"
        return self.run("get", "--raw", path + ("&previous=true" if previous else ""))

    def can_i(self, verb: str, resource: str, all_namespaces: bool = True) -> Optional[bool]:
        args = ["auth", "can-i", verb, resource] + (["-n", self.namespace] if self.namespace else ["--all-namespaces"] if all_namespaces else [])
        out = self.run(*args, ok_codes=(0, 1)).strip().lower()
        return True if out.startswith("yes") else False if out.startswith("no") else None


class Snapshot:
    """Memoises collector results for the life of one scan so every check shares one API call."""

    def __init__(self, source):
        self.source, self._memo, self._lock = source, {}, threading.Lock()
        self._locks: Dict[tuple, threading.Lock] = {}

    def list(self, kind: str, namespaces=None) -> Fetch:
        key = (kind, tuple(sorted(namespaces)) if namespaces is not None else None)
        with self._lock:
            gate = self._locks.setdefault(key, threading.Lock())
        with gate:  # single flight: concurrent checks wait for the first fetch
            if key not in self._memo:
                self._memo[key] = self.source.list(kind, namespaces)
            return self._memo[key]

    def memo(self, key, producer):
        with self._lock:
            gate = self._locks.setdefault(("memo", key), threading.Lock())
        with gate:
            if ("memo", key) not in self._memo:
                self._memo[("memo", key)] = producer()
            return self._memo[("memo", key)]

    def __getattr__(self, name):  # version(), health(), node_config() pass straight through
        return getattr(self.source, name)


def _cluster_uid(self) -> str:
    try:
        return self.run("get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}").strip()
    except Unauthorized:
        raise
    except KubeError:
        return ""


Kube.cluster_uid = _cluster_uid
