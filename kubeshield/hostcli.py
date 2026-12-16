"""Allow-listed access to the host's gcloud and az CLIs.

This module is the ONLY place that runs cloud CLIs. It exposes a handful of fixed operations, validates every
argument against a strict pattern, never uses a shell, applies timeouts and returns only what the app needs:
cluster endpoint, CA certificate and a short-lived access token. It never returns refresh tokens, key files or
account configuration. It runs on the host (inside agent/kubeshield_agent.py) or in-process in "direct" mode.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional

from .redact import redact

AKS_AAD_SERVER_APP = "6dae42f8-4368-4678-94ff-3960e28e3630"  # well-known Entra ID app for AKS
TOKEN_LIFETIME = 25 * 60  # refresh well before the ~60 min provider expiry

PATTERNS = {
    "project": re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$"),
    "gke_cluster": re.compile(r"^[a-z]([-a-z0-9]{0,38}[a-z0-9])?$"),
    "location": re.compile(r"^[a-z]+-[a-z]+[0-9]+(-[a-z])?$"),
    "subscription": re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"),
    "resource_group": re.compile(r"^(?!-)[\w.()-]{1,90}$"),
    "aks_cluster": re.compile(r"^[A-Za-z0-9]([\w-]{0,61}[A-Za-z0-9])?$"),
}


class HostCLIError(Exception):
    def __init__(self, message: str, code: str = "failed"):
        super().__init__(message)
        self.code = code


def valid(kind: str, value) -> str:
    if not isinstance(value, str) or not PATTERNS[kind].fullmatch(value):
        raise HostCLIError(f"Invalid {kind.replace('_', ' ')}.", "invalid_argument")
    return value


def _env() -> Dict[str, str]:
    env = dict(os.environ)
    env.update(CLOUDSDK_CORE_DISABLE_PROMPTS="1", CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1",
               AZURE_CORE_NO_COLOR="true", AZURE_CORE_COLLECT_TELEMETRY="false", AZURE_CORE_ONLY_SHOW_ERRORS="true")
    return env


def run(binary: str, args: List[str], timeout: int = 60) -> str:
    """Execute one allow-listed CLI. `binary` must be gcloud or az; args are built by this module only."""
    assert binary in ("gcloud", "az")
    exe = shutil.which(binary)
    if not exe:
        raise HostCLIError(f"{binary} is not installed on this machine.", "not_installed")
    try:
        done = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout, env=_env(), stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise HostCLIError(f"{binary} timed out after {timeout}s.", "timeout")
    if done.returncode:
        err = redact((done.stderr or "").strip().splitlines()[-1] if (done.stderr or "").strip() else f"{binary} failed")[:300]
        low = (done.stderr or "").lower()
        if any(x in low for x in ("not logged in", "az login", "gcloud auth login", "reauthentication", "no credentialed accounts", "refresh token", "run 'az login'")):
            raise HostCLIError(err, "not_authenticated")
        if any(x in low for x in ("permission_denied", "403", "authorizationfailed", "does not have permission", "forbidden")):
            raise HostCLIError(err, "permission_denied")
        if "not found" in low or "404" in low or "resourcenotfound" in low:
            raise HostCLIError(err, "not_found")
        raise HostCLIError(err)
    return done.stdout


def _json(binary, args, timeout=60):
    try:
        return json.loads(run(binary, args, timeout) or "null")
    except ValueError:
        raise HostCLIError("The CLI returned unreadable output.")


class LocalHost:
    """Operations available to the application. Every method is read-only with respect to cloud resources."""

    # ---------------------------------------------------------------- status
    def status(self) -> dict:
        return {"gcloud": self._gcloud_status(), "az": self._az_status()}

    def _gcloud_status(self) -> dict:
        if not shutil.which("gcloud"):
            return {"installed": False, "authenticated": False, "hint": "Install the Google Cloud CLI: https://cloud.google.com/sdk/docs/install"}
        info = {"installed": True, "authenticated": False}
        try:
            accounts = run("gcloud", ["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"], 20).split()
            info["authenticated"] = bool(accounts)
            info["account"] = accounts[0] if accounts else None
            info["project"] = run("gcloud", ["config", "get-value", "project", "--quiet"], 20).strip() or None
        except HostCLIError as e:
            info["error"] = str(e)
        if not info["authenticated"]:
            info["hint"] = "Run `gcloud auth login` in a terminal on this machine, then refresh."
        return info

    def _az_status(self) -> dict:
        if not shutil.which("az"):
            return {"installed": False, "authenticated": False, "hint": "Install the Azure CLI: https://learn.microsoft.com/cli/azure/install-azure-cli"}
        try:
            acct = _json("az", ["account", "show", "-o", "json"], 30) or {}
            return {"installed": True, "authenticated": True, "account": (acct.get("user") or {}).get("name"),
                    "subscription": acct.get("id"), "subscription_name": acct.get("name"), "state": acct.get("state")}
        except HostCLIError as e:
            return {"installed": True, "authenticated": False, "error": str(e), "hint": "Run `az login` in a terminal on this machine, then refresh."}

    # ---------------------------------------------------------------- discovery
    def list_clusters(self, provider: str, params: dict) -> List[dict]:
        if provider == "gke":
            project = valid("project", params.get("project"))
            data = _json("gcloud", ["container", "clusters", "list", "--project", project, "--format=json"], 60) or []
            return [{"name": c["name"], "location": c.get("location"), "status": c.get("status"),
                     "version": c.get("currentMasterVersion")} for c in data]
        if provider == "aks":
            args = ["aks", "list", "-o", "json"]
            if params.get("subscription"):
                args += ["--subscription", valid("subscription", params["subscription"])]
            data = _json("az", args, 60) or []
            return [{"name": c["name"], "resource_group": c.get("resourceGroup"), "location": c.get("location"),
                     "version": c.get("kubernetesVersion"), "status": c.get("provisioningState"),
                     "aad": bool(c.get("aadProfile"))} for c in data]
        raise HostCLIError("Unsupported provider.", "invalid_argument")

    # ---------------------------------------------------------------- credentials
    def credentials(self, provider: str, params: dict) -> dict:
        return self._gke(params) if provider == "gke" else self._aks(params) if provider == "aks" else _bad()

    def _gke(self, p: dict) -> dict:
        project, cluster, location = valid("project", p.get("project")), valid("gke_cluster", p.get("cluster")), valid("location", p.get("location"))
        info = _json("gcloud", ["container", "clusters", "describe", cluster, "--location", location, "--project", project, "--format=json"], 60)
        private = (info.get("privateClusterConfig") or {})
        endpoint = private.get("privateEndpoint") if private.get("enablePrivateEndpoint") else info.get("endpoint")
        ca = (info.get("masterAuth") or {}).get("clusterCaCertificate")
        if not endpoint or not ca:
            raise HostCLIError("The cluster did not report an endpoint or CA certificate (is it still provisioning?).")
        token = run("gcloud", ["auth", "print-access-token"], 30).strip()
        if not token:
            raise HostCLIError("Could not obtain an access token. Run `gcloud auth login`.", "not_authenticated")
        return {"server": f"https://{endpoint}", "ca": ca, "token": token, "expires_at": time.time() + TOKEN_LIFETIME,
                "name": cluster, "provider": "gke", "details": {"project": project, "location": location, "status": info.get("status"),
                                                                 "private_endpoint": bool(private.get("enablePrivateEndpoint"))}}

    def _aks(self, p: dict) -> dict:
        group, cluster = valid("resource_group", p.get("resource_group")), valid("aks_cluster", p.get("cluster"))
        sub = ["--subscription", valid("subscription", p["subscription"])] if p.get("subscription") else []
        info = _json("az", ["aks", "show", "-g", group, "-n", cluster, *sub, "-o", "json"], 60)
        if not info.get("aadProfile"):
            raise HostCLIError("This AKS cluster does not use Microsoft Entra ID authentication. Local-account clusters use long-lived "
                               "client certificates, which this app will not transport. Use the Kubeconfig method instead.", "unsupported")
        # Fetch server and CA from a throw-away kubeconfig. Only these two public values are read from it.
        tmp = tempfile.mkdtemp(prefix="ks-aks-")
        try:
            path = Path(tmp) / "kc"
            run("az", ["aks", "get-credentials", "-g", group, "-n", cluster, *sub, "--file", str(path), "--overwrite-existing"], 60)
            text = path.read_text(encoding="utf-8")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        server = re.search(r"^\s*server:\s*(\S+)", text, re.M)
        ca = re.search(r"^\s*certificate-authority-data:\s*(\S+)", text, re.M)
        if not server or not ca:
            raise HostCLIError("Could not read the cluster endpoint and certificate.")
        tok = _json("az", ["account", "get-access-token", "--resource", AKS_AAD_SERVER_APP, "-o", "json"], 30)
        expires = TOKEN_LIFETIME
        try:
            expires = min(expires, float(tok.get("expires_on")) - time.time() - 300)
        except (TypeError, ValueError):
            pass
        return {"server": server.group(1), "ca": ca.group(1), "token": tok["accessToken"], "expires_at": time.time() + max(expires, 60),
                "name": cluster, "provider": "aks", "details": {"resource_group": group, "location": info.get("location"),
                                                                 "private_cluster": bool((info.get("apiServerAccessProfile") or {}).get("enablePrivateCluster"))}}


def _bad():
    raise HostCLIError("Unsupported provider.", "invalid_argument")
