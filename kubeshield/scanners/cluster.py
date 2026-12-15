"""Control-plane configuration checks. Managed control planes (GKE, AKS, EKS) hide their flags,
so these checks report 'not assessed' there instead of claiming a pass."""
import re

from ..registry import Fix, NotAssessed, Violation, check

CIS = "CIS 1.2.x"


def _flags(pod):
    out = []
    for c in pod["spec"].get("containers", []):
        out += list(c.get("command", [])) + list(c.get("args", []))
    return out


def _component(ctx, name):
    pods = [p for p in ctx.items("controlplane") if (p["metadata"].get("labels") or {}).get("component") == name]
    if not pods:
        raise NotAssessed(f"No {name} pod is visible. On managed clusters (GKE/AKS/EKS) the control plane is operated by the provider "
                          "and its flags cannot be read through the Kubernetes API.")
    return _flags(pods[0])


def apiserver_args(ctx):
    return _component(ctx, "kube-apiserver")


def _flag(args, name):
    for a in args:
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def minor(git_version: str):
    m = re.match(r"v?(\d+)\.(\d+)", git_version or "")
    return (int(m[1]), int(m[2])) if m else None


@check("CL-001", "cluster", "Kubernetes version is supported", "medium", [],
       ["NSA-CISA: Keep software updated"], confidence="medium",
       why="Only the three most recent minor versions receive security patches.",
       impact="Known vulnerabilities in unsupported versions never get fixed.",
       fix=Fix("Upgrade the control plane and nodes to a supported minor version. Check kubernetes.io/releases for the current list.", "",
               ["gcloud container clusters upgrade CLUSTER --master  # GKE", "az aks upgrade --resource-group RG --name CLUSTER  # AKS"],
               "Upgrades roll nodes. Read the release notes for removed APIs and test in staging."))
def version(ctx):
    v = ctx.snap.version()
    ctx.evaluated += 1
    m = minor(v.get("gitVersion", ""))
    if not m:
        raise NotAssessed("The server did not report a parseable version.")
    if m[0] == 1 and m[1] < ctx.settings.min_k8s_minor:
        yield Violation("Cluster", v["gitVersion"], "", f"server {v['gitVersion']} is older than the configured minimum 1.{ctx.settings.min_k8s_minor}")


@check("CL-002", "cluster", "Kubelet version skew", "low", ["nodes"],
       ["NSA-CISA: Keep software updated"],
       why="Kubelets may be at most three minor versions behind the API server and never newer.",
       impact="Unsupported skew means untested behaviour and delayed security fixes on nodes.",
       fix=Fix("Upgrade the lagging node pools.", "", ["kubectl get nodes -o wide"], "Nodes are drained and replaced during upgrade."))
def skew(ctx):
    api = minor(ctx.snap.version().get("gitVersion", ""))
    if not api:
        raise NotAssessed("API server version unknown.")
    for n in ctx.items("nodes"):
        ctx.evaluated += 1
        k = minor(n["status"]["nodeInfo"].get("kubeletVersion", ""))
        if k and (k[1] > api[1] or api[1] - k[1] > 3):
            yield Violation("Node", n["metadata"]["name"], "", f"kubelet {n['status']['nodeInfo']['kubeletVersion']} vs API server minor {api[1]}")


@check("CL-010", "cluster", "API server anonymous authentication disabled", "high", ["controlplane"],
       ["CIS 1.2.1", "NSA-CISA: Authentication and authorization"],
       why="Anonymous requests are treated as `system:anonymous`. Any RBAC grant to it becomes public.",
       impact="Unauthenticated actors can probe or use the API.",
       fix=Fix("Start kube-apiserver with `--anonymous-auth=false` (or restrict to health endpoints with the AnonymousAuthConfigurableEndpoints feature).",
               "spec:\n  containers:\n  - command:\n    - kube-apiserver\n    - --anonymous-auth=false",
               impact="Load balancer health probes that use anonymous access must switch to authenticated or /readyz probes."))
def anonymous_auth(ctx):
    args = _component(ctx, "kube-apiserver")
    ctx.evaluated += 1
    if _flag(args, "--anonymous-auth") != "false":
        yield Violation("Cluster", "kube-apiserver", "kube-system", "--anonymous-auth is " + (_flag(args, "--anonymous-auth") or "unset (defaults to true)"))


@check("CL-011", "cluster", "API server authorization uses RBAC (not AlwaysAllow)", "critical", ["controlplane"],
       ["CIS 1.2.7", "CIS 1.2.8", "NSA-CISA: Authentication and authorization"],
       why="`AlwaysAllow` authorises every request. RBAC and Node authorisation should be enabled.",
       impact="Every authenticated identity is cluster-admin.",
       fix=Fix("Set `--authorization-mode=Node,RBAC`.", "    - --authorization-mode=Node,RBAC"))
def authz(ctx):
    mode = _flag(_component(ctx, "kube-apiserver"), "--authorization-mode") or ""
    ctx.evaluated += 1
    modes = mode.split(",")
    if "AlwaysAllow" in modes or "RBAC" not in modes:
        yield Violation("Cluster", "kube-apiserver", "kube-system", f"--authorization-mode={mode or '(unset)'}")


@check("CL-012", "cluster", "API server audit logging configured", "medium", ["controlplane"],
       ["CIS 1.2.16", "NSA-CISA: Audit logging"],
       why="Without audit logs you cannot reconstruct who did what after an incident.",
       impact="Intrusions and misuse go undetected and cannot be investigated.",
       fix=Fix("Enable an audit policy and log destination.", "    - --audit-policy-file=/etc/kubernetes/audit-policy.yaml\n    - --audit-log-path=/var/log/kubernetes/audit.log",
               impact="Audit logs add disk and I/O load; rotate them and ship them off the node."))
def audit(ctx):
    args = _component(ctx, "kube-apiserver")
    ctx.evaluated += 1
    if not (_flag(args, "--audit-log-path") or _flag(args, "--audit-webhook-config-file")):
        yield Violation("Cluster", "kube-apiserver", "kube-system", "no --audit-log-path or --audit-webhook-config-file")


@check("CL-013", "cluster", "Admission plugins: NodeRestriction on, AlwaysAdmit off", "medium", ["controlplane"],
       ["CIS 1.2.x (admission control)", "NSA-CISA: Pod security"],
       why="NodeRestriction stops a compromised kubelet from modifying other nodes' objects.",
       impact="One compromised node can tamper with the rest of the cluster.",
       fix=Fix("Enable the plugin.", "    - --enable-admission-plugins=NodeRestriction"))
def admission(ctx):
    args = _component(ctx, "kube-apiserver")
    ctx.evaluated += 1
    enabled = (_flag(args, "--enable-admission-plugins") or "").split(",")
    if "NodeRestriction" not in enabled:
        yield Violation("Cluster", "kube-apiserver", "kube-system", "NodeRestriction is not in --enable-admission-plugins")
    if "AlwaysAdmit" in enabled:
        yield Violation("Cluster", "kube-apiserver", "kube-system", "AlwaysAdmit is enabled")


@check("CL-020", "cluster", "etcd requires client certificates", "high", ["controlplane"],
       ["CIS 2.2", "NSA-CISA: Authentication and authorization"],
       why="Without client certificate authentication anyone who can reach etcd can read or modify all cluster state.",
       impact="Full cluster compromise including all Secrets.",
       fix=Fix("Set `--client-cert-auth=true` and `--peer-client-cert-auth=true`.", "    - --client-cert-auth=true\n    - --peer-client-cert-auth=true"))
def etcd_auth(ctx):
    args = _component(ctx, "etcd")
    ctx.evaluated += 1
    for flag in ("--client-cert-auth", "--peer-client-cert-auth"):
        if _flag(args, flag) != "true":
            yield Violation("Cluster", "etcd", "kube-system", f"{flag} is not true")


@check("CL-021", "cluster", "etcd does not use auto-generated TLS", "medium", ["controlplane"],
       ["CIS 2.3"],
       why="Self-signed auto TLS provides encryption but no authentication of peers.",
       impact="Peers or clients cannot be verified.",
       fix=Fix("Remove `--auto-tls` and `--peer-auto-tls` or set them to false.", "    - --auto-tls=false\n    - --peer-auto-tls=false"))
def etcd_tls(ctx):
    args = _component(ctx, "etcd")
    ctx.evaluated += 1
    for flag in ("--auto-tls", "--peer-auto-tls"):
        if _flag(args, flag) == "true" or flag in args:
            yield Violation("Cluster", "etcd", "kube-system", f"{flag} is enabled")


@check("CL-030", "cluster", "Control plane readiness checks pass", "medium", [],
       ["NSA-CISA: Keep software updated"],
       why="Failing /readyz sub-checks mean control-plane components are unhealthy.",
       impact="Unhealthy components degrade reliability and may disable security controls such as admission webhooks.",
       fix=Fix("Inspect the failing component.", "", ["kubectl get --raw '/readyz?verbose'"]))
def readyz(ctx):
    try:
        text = ctx.snap.health()
    except Exception as e:  # permission denied is common for non-admins
        raise NotAssessed("Could not read /readyz: " + str(e)[:120])
    ctx.evaluated += 1
    for line in text.splitlines():
        if line.startswith("[-]"):
            yield Violation("Cluster", line[3:].split()[0], "", line.strip())
