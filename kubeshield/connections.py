"""Connection lifecycle: kubeconfig, GKE and AKS (via the host agent) and demo mode.

Credential handling rules:
  * credentials live only in a 0700 temp directory and in memory, never in the database or any API response;
  * the directory is deleted on disconnect, replacement, process exit and SIGTERM;
  * cloud tokens are short-lived and refreshed through the host agent before they expire.
"""
from __future__ import annotations

import atexit
import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .demo import DemoKube
from .hostcli import HostCLIError, LocalHost
from .kube import NAME_RE, Kube, KubeError, Unauthorized
from .redact import redact

ALLOWED_USER_KEYS = {"token", "username", "password", "client-certificate-data", "client-key-data", "as", "as-groups", "as-user-extra", "as-uid"}
MAX_KUBECONFIG = 1024 * 1024
HELP = {
    "exec": "uses an exec credential plugin (for example gke-gcloud-auth-plugin). Use the Google Cloud (GKE) or Azure (AKS) connection method.",
    "auth-provider": "uses a legacy auth-provider plugin. Use the Google Cloud (GKE) or Azure (AKS) connection method.",
    "file": "references files on disk. Flatten it first: kubectl config view --raw --minify --flatten > kubeconfig.yaml",
}


class ConnectError(Exception):
    def __init__(self, message: str, code: str = "connect_failed", status: int = 400):
        super().__init__(message)
        self.code, self.status = code, status


# The agent is on this machine: an HTTP(S)_PROXY in the environment must not receive its bearer token.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class AgentClient:
    """Talks to kubeshield_agent.py on the host. Same interface as LocalHost."""

    def __init__(self, url: str, token: str):
        self.url, self.token = url, token

    def _call(self, path: str, body: Optional[dict] = None, timeout: int = 120):
        if not self.token:
            raise HostCLIError("No agent token configured. Set KUBESHIELD_AGENT_TOKEN (the agent prints it at start).", "agent_not_configured")
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
                                     method="POST" if body is not None else "GET")
        try:
            with DIRECT.open(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read())
            except ValueError:
                err = {}
            if e.code == 401:
                raise HostCLIError("The agent rejected the token. Copy the token printed by the agent into KUBESHIELD_AGENT_TOKEN.", "agent_unauthorized")
            raise HostCLIError(err.get("error", "The agent reported an error."), err.get("code", "failed"))
        except (urllib.error.URLError, OSError, ValueError):
            raise HostCLIError(f"The host agent is not reachable at {self.url}. Start it with: python agent/kubeshield_agent.py", "agent_unreachable")

    def status(self):
        return self._call("/v1/status", timeout=60)

    def list_clusters(self, provider, params):
        return self._call("/v1/clusters", {"provider": provider, **params})["clusters"]

    def credentials(self, provider, params):
        return self._call("/v1/credentials", {"provider": provider, **params})


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _kubectl_json(settings, *args, kubeconfig: str) -> dict:
    """`kubectl config view` helper used only for kubeconfig inspection (no cluster access)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE")}
    done = subprocess.run([settings.kubectl_bin, "--kubeconfig", kubeconfig, "config", "view", *args, "-o", "json"],
                          capture_output=True, text=True, timeout=20, env=env)
    if done.returncode:
        raise ConnectError("This does not look like a valid kubeconfig: " + redact(done.stderr.strip()[:200]))
    return json.loads(done.stdout)


def _problem(user: dict, cluster: dict) -> Optional[str]:
    if "exec" in user:
        return HELP["exec"]
    if "auth-provider" in user:
        return HELP["auth-provider"]
    if set(user) - ALLOWED_USER_KEYS or "certificate-authority" in cluster:
        return HELP["file"]
    return None


class Connection:
    def __init__(self, settings, kube, name, method, provider, context, tmpdir, demo=False, refresher=None, expires_at=None, details=None):
        self.settings, self.collector, self.name = settings, kube, name
        self.method, self.provider, self.context = method, provider, context
        self.tmpdir, self.demo, self.refresher, self.expires_at = tmpdir, demo, refresher, expires_at
        self.details = details or {}
        self.id = uuid.uuid4().hex[:10]
        self.connected_at = time.time()
        self.cluster_id = "demo" if demo else (kube.cluster_uid() or hashlib.sha1(f"{name}|{context}".encode()).hexdigest()[:12])
        self._lock = threading.Lock()

    def ensure_fresh(self) -> None:
        if not self.refresher or not self.expires_at or self.expires_at - time.time() > 300:
            return
        with self._lock:
            if self.expires_at - time.time() > 300:
                return
            try:
                creds = self.refresher()
            except HostCLIError as e:
                raise ConnectError("Credentials expired and could not be refreshed: " + str(e), "credentials_expired", 401)
            _write_private(Path(self.collector.kubeconfig), json.dumps(cloud_kubeconfig(creds)))
            self.expires_at = creds["expires_at"]

    def info(self) -> dict:  # never includes tokens, certificates or file paths
        return {"id": self.id, "name": self.name, "method": self.method, "provider": self.provider, "context": self.context,
                "demo": self.demo, "cluster_id": self.cluster_id, "connected_at": int(self.connected_at),
                "credentials_expire_in": int(self.expires_at - time.time()) if self.expires_at else None, "details": self.details}

    def close(self) -> None:
        if self.tmpdir:
            shutil.rmtree(self.tmpdir, ignore_errors=True)
            self.tmpdir = None


def cloud_kubeconfig(creds: dict) -> dict:
    try:
        base64.b64decode(creds["ca"], validate=True)
    except Exception:
        raise ConnectError("The agent returned an invalid certificate.")
    return {"apiVersion": "v1", "kind": "Config", "current-context": "ks", "preferences": {},
            "clusters": [{"name": "ks", "cluster": {"server": creds["server"], "certificate-authority-data": creds["ca"]}}],
            "users": [{"name": "ks", "user": {"token": creds["token"]}}],
            "contexts": [{"name": "ks", "context": {"cluster": "ks", "user": "ks"}}]}


class ConnectionManager:
    def __init__(self, settings):
        self.settings, self.current = settings, None
        self._lock = threading.Lock()
        self.host = LocalHost() if settings.host_cli == "direct" else AgentClient(settings.agent_url, settings.agent_token)
        atexit.register(self.disconnect)
        for sig in (signal.SIGTERM, signal.SIGHUP) if hasattr(signal, "SIGHUP") else (signal.SIGTERM,):
            try:
                signal.signal(sig, lambda *_: (self.disconnect(), os._exit(0)))
            except ValueError:  # not the main thread (tests)
                pass

    # ------------------------------------------------------------ kubeconfig
    def inspect_kubeconfig(self, text: str) -> dict:
        if not isinstance(text, str) or not text.strip():
            raise ConnectError("Choose a kubeconfig file or paste its contents.")
        if len(text) > MAX_KUBECONFIG:
            raise ConnectError("The kubeconfig is larger than 1 MiB.")
        tmp = self.settings.private_tempdir("ks-inspect-")
        try:
            path = Path(tmp) / "config"
            _write_private(path, text)
            data = _kubectl_json(self.settings, kubeconfig=str(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        users = {u["name"]: u.get("user") or {} for u in data.get("users") or []}
        clusters = {c["name"]: c.get("cluster") or {} for c in data.get("clusters") or []}
        contexts, warnings = [], []
        for c in data.get("contexts") or []:
            ctx = c.get("context") or {}
            user, cluster = users.get(ctx.get("user"), {}), clusters.get(ctx.get("cluster"), {})
            problem = None if cluster and ctx.get("user") in users else "references a missing cluster or user."
            problem = problem or _problem(user, cluster)
            contexts.append({"name": c["name"], "cluster": ctx.get("cluster"), "user": ctx.get("user"), "namespace": ctx.get("namespace"),
                             "usable": problem is None, "problem": problem,
                             "insecure_tls": bool(cluster.get("insecure-skip-tls-verify"))})
        if not contexts:
            raise ConnectError("The kubeconfig contains no contexts.")
        return {"contexts": contexts, "current": data.get("current-context"), "warnings": warnings}

    def connect_kubeconfig(self, text: str, context: Optional[str]) -> Connection:
        info = self.inspect_kubeconfig(text)
        names = {c["name"]: c for c in info["contexts"]}
        context = context or info["current"] or next(iter(names))
        if context not in names:
            raise ConnectError("Unknown context.")
        if not names[context]["usable"]:
            raise ConnectError(f"Context '{context}' {names[context]['problem']}")
        tmp = self.settings.private_tempdir("ks-conn-")
        try:
            src = Path(tmp) / "source"
            _write_private(src, text)
            # keep ONLY the selected context's credentials
            env = {k: v for k, v in os.environ.items() if not k.startswith("KUBE")}
            done = subprocess.run([self.settings.kubectl_bin, "--kubeconfig", str(src), "config", "view", "--raw", "--minify", "--flatten",
                                   "--context", context, "-o", "json"], capture_output=True, text=True, timeout=20, env=env)
            if done.returncode:
                raise ConnectError("Could not extract the selected context: " + redact(done.stderr.strip()[:200]))
            src.unlink()
            path = Path(tmp) / "kubeconfig"
            _write_private(path, done.stdout)
            kube = Kube(str(path), None, self.settings.kubectl_bin, self.settings.kubectl_timeout, self.settings.max_parallel, cache_dir=str(Path(tmp) / "cache"))
            return self._finish(kube, names[context]["cluster"] or context, "kubeconfig", None, context, tmp, details={"namespace_default": names[context].get("namespace"),
                                                                                                                      "insecure_tls": names[context]["insecure_tls"]})
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise

    # ------------------------------------------------------------ cloud
    def host_status(self) -> dict:
        try:
            return {"reachable": True, **self.host.status(), "mode": self.settings.host_cli}
        except HostCLIError as e:
            return {"reachable": False, "error": str(e), "code": e.code, "mode": self.settings.host_cli}

    def list_cloud_clusters(self, provider: str, params: dict):
        try:
            return self.host.list_clusters(provider, params)
        except HostCLIError as e:
            raise ConnectError(str(e), e.code)

    def connect_cloud(self, provider: str, params: dict) -> Connection:
        def fetch():
            return self.host.credentials(provider, params)
        try:
            creds = fetch()
        except HostCLIError as e:
            raise ConnectError(str(e), e.code, 401 if e.code == "not_authenticated" else 400)
        tmp = self.settings.private_tempdir("ks-conn-")
        try:
            path = Path(tmp) / "kubeconfig"
            _write_private(path, json.dumps(cloud_kubeconfig(creds)))
            kube = Kube(str(path), None, self.settings.kubectl_bin, self.settings.kubectl_timeout, self.settings.max_parallel, cache_dir=str(Path(tmp) / "cache"))
            conn = self._finish(kube, creds["name"], provider, "GKE (Google Cloud)" if provider == "gke" else "AKS (Azure)", None, tmp,
                                refresher=fetch, expires_at=creds["expires_at"], details=creds.get("details"))
            return conn
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise

    # ------------------------------------------------------------ shared
    def _finish(self, kube, name, method, provider, context, tmp, **kw) -> Connection:
        try:
            kube.version()
            if kube.can_i("list", "namespaces") is None:
                raise ConnectError("The cluster did not answer an authorization check.")
        except Unauthorized:
            raise ConnectError("The cluster rejected the credentials (expired or invalid).", "credentials_expired", 401)
        except KubeError as e:
            raise ConnectError(f"Could not reach the cluster: {e}", getattr(e, "code", "unreachable"))
        conn = Connection(self.settings, kube, name, method, provider, context, tmp, **kw)
        with self._lock:
            old, self.current = self.current, conn
        if old:
            old.close()
        return conn

    def connect_in_cluster(self) -> Connection:
        """The pod's own service account. kubectl re-reads tokenFile each call, so token rotation just works."""
        sa = Path(self.settings.sa_dir)
        host, port = os.environ.get("KUBERNETES_SERVICE_HOST"), os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        try:
            namespace = (sa / "namespace").read_text().strip()
        except OSError:
            namespace = ""
        if not (self.settings.in_cluster and host and NAME_RE.match(namespace)):
            raise ConnectError("KubeShield is not running inside a cluster with a service account.", "not_in_cluster")
        tmp = self.settings.private_tempdir("ks-conn-")
        try:
            server = f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"
            path = Path(tmp) / "kubeconfig"
            _write_private(path, json.dumps({
                "apiVersion": "v1", "kind": "Config", "current-context": "in-cluster",
                "clusters": [{"name": "in", "cluster": {"server": server, "certificate-authority": str(sa / "ca.crt")}}],
                "users": [{"name": "sa", "user": {"tokenFile": str(sa / "token")}}],
                "contexts": [{"name": "in-cluster", "context": {"cluster": "in", "user": "sa", "namespace": namespace}}]}))
            kube = Kube(str(path), None, self.settings.kubectl_bin, self.settings.kubectl_timeout, self.settings.max_parallel, cache_dir=str(Path(tmp) / "cache"))
            kube.namespace = namespace
            return self._finish(kube, f"namespace {namespace}", "in-cluster", None, "in-cluster", tmp, details={"namespace": namespace})
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise

    def connect_demo(self) -> Connection:
        conn = Connection(self.settings, DemoKube(), "demo-cluster (fictional)", "demo", "DEMO DATA", "demo", None, demo=True)
        with self._lock:
            old, self.current = self.current, conn
        if old:
            old.close()
        return conn

    def disconnect(self) -> None:
        with self._lock:
            old, self.current = self.current, None
        if old:
            old.close()

    def require(self) -> Connection:
        conn = self.current
        if not conn:
            raise ConnectError("Not connected to a cluster.", "not_connected", 409)
        conn.ensure_fresh()
        return conn
