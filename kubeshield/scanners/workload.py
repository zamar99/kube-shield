"""Workload and pod security checks (CIS 5.2.x, Pod Security Standards)."""
from ..registry import Fix, check, containers, psc, sc, violation

PSS_B = "PSS Baseline: "
PSS_R = "PSS Restricted: "
NSA = "NSA-CISA: Pod security"
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE",
                  "SYS_RAWIO", "SYS_BOOT", "BPF", "NET_RAW", "ALL"}
SENSITIVE_HOSTPATHS = ("/", "/etc", "/proc", "/sys", "/var/run", "/run", "/var/lib/kubelet", "/root")


def _each_container(ctx, test):
    for w in ctx.workloads():
        ctx.evaluated += 1
        for c in containers(w["spec"]):
            msg = test(w["spec"], c)
            if msg:
                yield violation(w, msg, c["name"])


def _each_workload(ctx, test):
    for w in ctx.workloads():
        ctx.evaluated += 1
        msg = test(w["spec"])
        if msg:
            yield violation(w, msg)


@check("WL-001", "workload", "Privileged containers", "critical", ["pods"],
       ["CIS 5.2.2", PSS_B + "Privileged Containers", NSA],
       why="A privileged container has nearly all host capabilities and no device isolation.",
       impact="A container escape or compromised app gives the attacker root on the node and, from there, the cluster.",
       fix=Fix("Remove `privileged: true`. Add only the specific capability the workload needs.",
               "securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: [\"ALL\"]",
               ["kubectl -n {namespace} get {kind_lower} {name} -o yaml  # inspect, then edit the manifest in Git"],
               "Software that really needs host access (CNI, CSI, node agents) will stop working; test in staging."))
def privileged(ctx):
    yield from _each_container(ctx, lambda s, c: "securityContext.privileged: true" if sc(c).get("privileged") else "")


@check("WL-002", "workload", "Pods share the host PID namespace", "high", ["pods"],
       ["CIS 5.2.3", PSS_B + "Host Namespaces", NSA],
       why="hostPID lets processes see and signal every process on the node.",
       impact="Credentials in other containers' process environments and memory become reachable.",
       fix=Fix("Set `hostPID: false` (the default).", "spec:\n  hostPID: false"),)
def host_pid(ctx):
    yield from _each_workload(ctx, lambda s: "spec.hostPID: true" if s.get("hostPID") else "")


@check("WL-003", "workload", "Pods share the host IPC namespace", "high", ["pods"],
       ["CIS 5.2.4", PSS_B + "Host Namespaces", NSA],
       why="hostIPC exposes shared memory and IPC objects of the node.",
       impact="A workload can read or tamper with data of other processes on the node.",
       fix=Fix("Set `hostIPC: false` (the default).", "spec:\n  hostIPC: false"))
def host_ipc(ctx):
    yield from _each_workload(ctx, lambda s: "spec.hostIPC: true" if s.get("hostIPC") else "")


@check("WL-004", "workload", "Pods use the host network", "high", ["pods"],
       ["CIS 5.2.5", PSS_B + "Host Namespaces", NSA],
       why="hostNetwork bypasses NetworkPolicy and exposes node-local services such as the kubelet and metadata endpoint.",
       impact="The pod can reach node-only services and sniff node traffic.",
       fix=Fix("Set `hostNetwork: false` and expose the app through a Service.", "spec:\n  hostNetwork: false"),)
def host_network(ctx):
    yield from _each_workload(ctx, lambda s: "spec.hostNetwork: true" if s.get("hostNetwork") else "")


@check("WL-005", "workload", "hostPath volumes", "high", ["pods"],
       ["CIS 5.2.x (HostPath)", PSS_B + "HostPath Volumes", NSA],
       why="hostPath mounts a node directory into the pod. Writable or sensitive paths allow node takeover.",
       impact="Mounting `/`, `/etc`, `/var/run` or the container runtime socket is equivalent to root on the node.",
       fix=Fix("Use an emptyDir, a PersistentVolumeClaim or a ConfigMap/Secret volume instead.",
               "volumes:\n- name: data\n  persistentVolumeClaim:\n    claimName: app-data",
               impact="Data previously read from the node path must be moved into the replacement volume."))
def host_path(ctx):
    def test(spec):
        paths = [v["hostPath"]["path"] for v in spec.get("volumes", []) if "hostPath" in v]
        if not paths:
            return ""
        risky = [p for p in paths if p.rstrip("/") in SENSITIVE_HOSTPATHS or p.startswith(("/var/run", "/run/"))]
        return "hostPath: " + ", ".join(paths) + (" (sensitive)" if risky else "")
    yield from _each_workload(ctx, test)


@check("WL-006", "workload", "Container uses a hostPort", "medium", ["pods"],
       [PSS_B + "Host Ports"],
       why="hostPort binds a node port directly, limits scheduling and bypasses Service-level controls.",
       impact="Anyone who can reach the node can reach the container.",
       fix=Fix("Remove `hostPort` and publish the app via a Service or Ingress.", "ports:\n- containerPort: 8080"))
def host_port(ctx):
    yield from _each_container(ctx, lambda s, c: "hostPort " + ", ".join(
        str(p["hostPort"]) for p in c.get("ports", []) if p.get("hostPort")) if any(
        p.get("hostPort") for p in c.get("ports", [])) else "")


@check("WL-007", "workload", "Privilege escalation is allowed", "medium", ["pods"],
       ["CIS 5.2.6", PSS_R + "Privilege Escalation", NSA],
       why="Without `allowPrivilegeEscalation: false`, a process can gain more privileges than its parent (setuid binaries).",
       impact="Makes local privilege escalation inside the container easier.",
       fix=Fix("Set `allowPrivilegeEscalation: false` on every container.",
               "securityContext:\n  allowPrivilegeEscalation: false"))
def priv_esc(ctx):
    yield from _each_container(ctx, lambda s, c: "allowPrivilegeEscalation is not false"
                               if sc(c).get("allowPrivilegeEscalation") is not False else "")


@check("WL-008", "workload", "Containers may run as root", "medium", ["pods"],
       ["CIS 5.2.7", PSS_R + "Running as Non-root", NSA],
       why="A root process inside a container has uid 0, which widens the impact of container escapes and file-permission mistakes.",
       impact="Compromise of the app yields root inside the container.",
       fix=Fix("Run as a non-root user and enforce it.",
               "securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001",
               impact="Images that write to root-owned paths need file-permission changes."))
def run_as_root(ctx):
    def test(spec, c):
        user = sc(c).get("runAsUser", psc(spec).get("runAsUser"))
        non_root = sc(c).get("runAsNonRoot", psc(spec).get("runAsNonRoot"))
        if user == 0:
            return "runAsUser: 0"
        return "" if non_root is True or (user or 0) > 0 else "runAsNonRoot is not true and no runAsUser is set"
    yield from _each_container(ctx, test)


@check("WL-009", "workload", "Dangerous Linux capabilities added", "high", ["pods"],
       ["CIS 5.2.9", PSS_B + "Capabilities", NSA],
       why="Capabilities such as SYS_ADMIN, NET_ADMIN or SYS_PTRACE give near-root powers over the node.",
       impact="They enable container escapes, traffic interception and process tampering.",
       fix=Fix("Drop all capabilities and add back only what is required (for example NET_BIND_SERVICE).",
               "securityContext:\n  capabilities:\n    drop: [\"ALL\"]\n    add: [\"NET_BIND_SERVICE\"]"))
def caps(ctx):
    def test(s, c):
        added = [x for x in (sc(c).get("capabilities") or {}).get("add", []) if x.upper().replace("CAP_", "") in DANGEROUS_CAPS]
        return "capabilities.add: " + ", ".join(added) if added else ""
    yield from _each_container(ctx, test)


@check("WL-010", "workload", "Capabilities are not dropped", "low", ["pods"],
       ["CIS 5.2.9", PSS_R + "Capabilities", NSA],
       why="Containers keep a default set of capabilities that most apps never use.",
       impact="Extra capabilities widen the attack surface after a compromise.",
       fix=Fix("Drop ALL capabilities.", "securityContext:\n  capabilities:\n    drop: [\"ALL\"]"))
def drop_all(ctx):
    yield from _each_container(ctx, lambda s, c: "capabilities.drop does not include ALL"
                               if "ALL" not in [x.upper() for x in (sc(c).get("capabilities") or {}).get("drop", [])] else "")


@check("WL-011", "workload", "Resource limits are missing", "medium", ["pods"],
       ["NSA-CISA: Pod security"],
       why="Containers without CPU/memory limits can exhaust a node and starve neighbours.",
       impact="A buggy or malicious workload can cause node-level denial of service.",
       fix=Fix("Set requests and limits.", "resources:\n  requests: {cpu: 100m, memory: 128Mi}\n  limits: {memory: 256Mi}",
               impact="Limits that are too low cause OOM kills or CPU throttling; start from observed usage."))
def limits(ctx):
    def test(s, c):
        lim = (c.get("resources") or {}).get("limits") or {}
        missing = [r for r in ("cpu", "memory") if r not in lim]
        return "no " + "/".join(missing) + " limit" if missing else ""
    yield from _each_container(ctx, test)


@check("WL-012", "workload", "Resource requests are missing", "low", ["pods"],
       ["NSA-CISA: Pod security"],
       why="Without requests the scheduler cannot place pods sensibly and quality-of-service falls to BestEffort.",
       impact="Pods are evicted first under pressure, which attackers can use to disrupt critical services.",
       fix=Fix("Set CPU and memory requests.", "resources:\n  requests: {cpu: 100m, memory: 128Mi}"))
def requests(ctx):
    def test(s, c):
        req = (c.get("resources") or {}).get("requests") or {}
        missing = [r for r in ("cpu", "memory") if r not in req]
        return "no " + "/".join(missing) + " request" if missing else ""
    yield from _each_container(ctx, test)


@check("WL-013", "workload", "Root filesystem is writable", "low", ["pods"],
       ["NSA-CISA: Pod security"],
       why="A writable root filesystem lets an attacker drop tools or modify binaries.",
       impact="Persistence and tooling are easier after a compromise.",
       fix=Fix("Set `readOnlyRootFilesystem: true` and mount emptyDir volumes for paths that need writes.",
               "securityContext:\n  readOnlyRootFilesystem: true\nvolumeMounts:\n- {name: tmp, mountPath: /tmp}\nvolumes:\n- {name: tmp, emptyDir: {}}"))
def readonly_fs(ctx):
    yield from _each_container(ctx, lambda s, c: "readOnlyRootFilesystem is not true"
                               if sc(c).get("readOnlyRootFilesystem") is not True else "")


@check("WL-014", "workload", "Seccomp profile is not set", "medium", ["pods"],
       ["CIS 5.7.2", PSS_R + "Seccomp", NSA],
       why="Without a seccomp profile all syscalls are allowed, including those used in kernel exploits.",
       impact="Increases the chance that a kernel vulnerability can be reached from the container.",
       fix=Fix("Use the runtime default profile.", "securityContext:\n  seccompProfile:\n    type: RuntimeDefault",
               impact="Rarely, apps that use unusual syscalls fail; use a Localhost profile for those."))
def seccomp(ctx):
    def test(s, c):
        kind = (sc(c).get("seccompProfile") or psc(s).get("seccompProfile") or {}).get("type")
        return "" if kind in ("RuntimeDefault", "Localhost") else "seccompProfile is " + (kind or "unset")
    yield from _each_container(ctx, test)


@check("WL-015", "workload", "Pod has no security context", "low", ["pods"],
       ["CIS 5.7.3"],
       why="Neither the pod nor its containers declare any securityContext, so every hardening setting is at its permissive default.",
       impact="The workload gets none of the isolation Kubernetes can provide.",
       fix=Fix("Add a pod-level securityContext.",
               "spec:\n  securityContext:\n    runAsNonRoot: true\n    seccompProfile:\n      type: RuntimeDefault"))
def no_context(ctx):
    def test(s):
        return "" if psc(s) or any(sc(c) for c in containers(s)) else "no securityContext on pod or containers"
    yield from _each_workload(ctx, test)


@check("WL-016", "workload", "Workloads run in the default namespace", "low", ["pods"],
       ["CIS 5.7.4"],
       why="The default namespace is where mistakes happen. It has no quotas, policies or ownership.",
       impact="Weak isolation between unrelated applications.",
       fix=Fix("Create a dedicated namespace and redeploy there.", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: my-app\n  labels:\n    pod-security.kubernetes.io/enforce: baseline",
               ["kubectl create namespace my-app"], "Requires redeployment; Services and DNS names change."))
def default_ns(ctx):
    for w in ctx.workloads():
        ctx.evaluated += 1
        if w["namespace"] == "default":
            yield violation(w, "namespace: default")
