"""Settings come only from KUBESHIELD_* environment variables."""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set


def _env(name: str, default: str = "") -> str:
    return os.environ.get("KUBESHIELD_" + name, default).strip()


def _file(name: str) -> str:
    """Contents of the file named by KUBESHIELD_<name> (a mounted Secret), or ""."""
    path = _env(name)
    return Path(path).read_text().strip() if path else ""


def _int(name: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(high, int(_env(name, str(default)))))
    except ValueError:
        return default


@dataclass
class Settings:
    host: str = "127.0.0.1"
    port: int = 8080
    data_dir: Path = field(default_factory=lambda: Path("data"))
    allowed_hosts: Set[str] = field(default_factory=set)
    public_origin: str = ""  # e.g. https://kubeshield.example.com when behind a TLS reverse proxy
    agent_url: str = "http://127.0.0.1:7788"
    agent_token: str = ""
    host_cli: str = "agent"  # "agent": talk to the host agent; "direct": app runs on the host itself
    min_k8s_minor: int = 34
    trusted_registries: List[str] = field(default_factory=list)
    max_images: int = 25
    log_lines: int = 1000  # newest lines read per container; 0 disables log scanning
    log_max_containers: int = 200
    scan_timeout: int = 900
    kubectl_timeout: int = 30
    max_parallel: int = 4
    kubectl_bin: str = "kubectl"
    trivy_bin: str = "trivy"
    tmp_dir: Optional[str] = None
    in_cluster: bool = False  # installed in a cluster (Helm): use the pod's service account, one namespace
    sa_dir: str = "/var/run/secrets/kubernetes.io/serviceaccount"
    scan_on_start: str = ""  # scan profile to run at start when in_cluster; "" disables
    admin_password: str = field(default="", repr=False)  # first admin password; never printed when set
    metrics_interval: int = 15

    @property
    def db_path(self) -> str:
        return _env("DB") or str(self.data_dir / "kubeshield.db")

    @classmethod
    def from_env(cls) -> "Settings":
        port = _int("PORT", 8080, 1, 65535)
        hosts = {h.strip() for h in _env("ALLOWED_HOSTS").split(",") if h.strip()}
        minor = _env("MIN_K8S_MINOR", "1.34").split(".")[-1]
        return cls(
            host=_env("HOST", "127.0.0.1"), port=port,
            data_dir=Path(_env("DATA_DIR", "data")),
            allowed_hosts=hosts or {f"localhost:{port}", f"127.0.0.1:{port}"},
            public_origin=_env("PUBLIC_ORIGIN").rstrip("/"),
            agent_url=_env("AGENT_URL", "http://127.0.0.1:7788").rstrip("/"),
            agent_token=_env("AGENT_TOKEN"),
            host_cli=_env("HOST_CLI", "agent"),
            min_k8s_minor=int(minor) if minor.isdigit() else 34,
            trusted_registries=[r.strip() for r in _env("TRUSTED_REGISTRIES").split(",") if r.strip()],
            max_images=_int("MAX_IMAGES", 25, 1, 500),
            log_lines=_int("LOG_LINES", 1000, 0, 20000),
            log_max_containers=_int("LOG_MAX_CONTAINERS", 200, 1, 5000),
            scan_timeout=_int("SCAN_TIMEOUT", 900, 30, 7200),
            kubectl_timeout=_int("KUBECTL_TIMEOUT", 30, 5, 300),
            max_parallel=_int("MAX_PARALLEL", 4, 1, 16),
            kubectl_bin=_env("KUBECTL", "kubectl"), trivy_bin=_env("TRIVY", "trivy"),
            tmp_dir=_env("TMP_DIR") or None,
            in_cluster=_env("IN_CLUSTER").lower() == "true",
            scan_on_start=_env("SCAN_ON_START"),
            admin_password=_file("ADMIN_PASSWORD_FILE"),
            metrics_interval=_int("METRICS_INTERVAL", 15, 5, 300),
        )

    def private_tempdir(self, prefix: str) -> str:
        """0700 directory (mkdtemp) for credentials; callers must remove it."""
        return tempfile.mkdtemp(prefix=prefix, dir=self.tmp_dir)
