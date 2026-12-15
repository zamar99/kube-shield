"""Node and kubelet checks."""
from ..registry import Fix, NotAssessed, Violation, check, owner_of

NSA = "NSA-CISA: Keep software updated"


def _ready(n):
    return next((c["status"] for c in n["status"].get("conditions", []) if c["type"] == "Ready"), "Unknown")


@check("ND-001", "nodes", "All nodes are Ready", "medium", ["nodes"], [],
       why="NotReady nodes cannot run workloads and often indicate kubelet or runtime failures.",
       impact="Reduced capacity and unpredictable scheduling.",
       fix=Fix("Inspect the node.", "", ["kubectl describe node {name}", "kubectl get events --field-selector involvedObject.name={name}"]))
def ready(ctx):
    for n in ctx.items("nodes"):
        ctx.evaluated += 1
        if _ready(n) != "True":
            yield Violation("Node", n["metadata"]["name"], "", "Ready condition is " + _ready(n))


@check("ND-002", "nodes", "No node pressure conditions", "medium", ["nodes"], [],
       why="Memory, disk or PID pressure leads to evictions and instability.",
       impact="Resource exhaustion can be used to disrupt workloads.",
       fix=Fix("Add capacity or find the runaway workload.", "", ["kubectl top node", "kubectl describe node {name}"]))
def pressure(ctx):
    for n in ctx.items("nodes"):
        ctx.evaluated += 1
        bad = [c["type"] for c in n["status"].get("conditions", []) if c["type"].endswith("Pressure") and c["status"] == "True"]
        if bad:
            yield Violation("Node", n["metadata"]["name"], "", ", ".join(bad))


def _configz(ctx, node):
    try:
        return ctx.snap.node_config(node)
    except Exception as e:
        raise NotAssessed("Kubelet configuration is not readable (needs get on nodes/proxy, often denied or blocked on managed clusters): " + str(e)[:100],
                          [("get", "nodes/proxy")])


@check("ND-003", "nodes", "Kubelet anonymous authentication disabled", "high", ["nodes"],
       ["CIS 4.2.1", "CIS 4.2.2"], confidence="high",
       why="An anonymous kubelet API allows unauthenticated command execution in pods.",
       impact="Remote code execution on any pod of that node.",
       fix=Fix("In the kubelet config set anonymous.enabled: false and authorization.mode: Webhook.",
               "authentication:\n  anonymous:\n    enabled: false\nauthorization:\n  mode: Webhook",
               impact="Kubelet restart is required; monitoring agents that use the unauthenticated port need credentials."))
def kubelet_auth(ctx):
    names = [n["metadata"]["name"] for n in ctx.items("nodes")]
    if not names:
        raise NotAssessed("No nodes visible.")
    for name in names[:50]:
        cfg = _configz(ctx, name)
        ctx.evaluated += 1
        if (cfg.get("authentication", {}).get("anonymous") or {}).get("enabled"):
            yield Violation("Node", name, "", "kubelet anonymous.enabled: true")
        if (cfg.get("authorization") or {}).get("mode") == "AlwaysAllow":
            yield Violation("Node", name, "", "kubelet authorization.mode: AlwaysAllow")


@check("ND-004", "nodes", "Kubelet read-only port disabled", "medium", ["nodes"],
       ["CIS 4.2.4"],
       why="The read-only port serves pod and node information without authentication.",
       impact="Reconnaissance of everything running on the node.",
       fix=Fix("Set `readOnlyPort: 0` in the kubelet config.", "readOnlyPort: 0"))
def readonly_port(ctx):
    names = [n["metadata"]["name"] for n in ctx.items("nodes")]
    if not names:
        raise NotAssessed("No nodes visible.")
    for name in names[:50]:
        cfg = _configz(ctx, name)
        ctx.evaluated += 1
        if cfg.get("readOnlyPort", 0):
            yield Violation("Node", name, "", f"readOnlyPort: {cfg['readOnlyPort']}")


@check("ND-005", "nodes", "Supported container runtime", "medium", ["nodes"],
       [NSA],
       why="`docker://` (dockershim) was removed in Kubernetes 1.24 and is unmaintained.",
       impact="No security fixes for the runtime layer.",
       fix=Fix("Move to containerd or CRI-O.", "", ["kubectl get nodes -o wide  # see CONTAINER-RUNTIME"]))
def runtime(ctx):
    for n in ctx.items("nodes"):
        ctx.evaluated += 1
        rt = n["status"]["nodeInfo"].get("containerRuntimeVersion", "")
        if rt.startswith("docker://"):
            yield Violation("Node", n["metadata"]["name"], "", "runtime " + rt)


@check("ND-006", "nodes", "Application workloads on control-plane nodes", "medium", ["nodes", "pods"],
       ["NSA-CISA: Pod security"],
       why="Control-plane nodes hold cluster credentials. Running apps there lets an app compromise reach them.",
       impact="A compromised app can steal control-plane certificates and tokens.",
       fix=Fix("Keep the NoSchedule taint on control-plane nodes and remove tolerations from application workloads.",
               "tolerations: []  # remove node-role.kubernetes.io/control-plane tolerations"))
def on_control_plane(ctx):
    cp = {n["metadata"]["name"] for n in ctx.items("nodes") if any(
        k in (n["metadata"].get("labels") or {}) for k in ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"))}
    if not cp:
        raise NotAssessed("No control-plane nodes are visible (managed cluster).")
    seen = set()
    for pod in ctx.items("pods"):
        ctx.evaluated += 1
        ns = pod["metadata"]["namespace"]
        if pod["spec"].get("nodeName") in cp and ns != "kube-system":
            kind, name = owner_of(pod)
            if (ns, kind, name) not in seen:
                seen.add((ns, kind, name))
                yield Violation(kind, name, ns, f"scheduled on control-plane node {pod['spec']['nodeName']}")


@check("ND-007", "nodes", "Node CPU/memory overcommitted by limits", "low", ["nodes", "pods"],
       ["NSA-CISA: Pod security"], confidence="medium", verified=False,
       why="Limits that add up to far more than a node's capacity allow noisy neighbours to cause OOM kills and evictions.",
       impact="Availability risk from resource exhaustion.",
       fix=Fix("Lower limits, add nodes, or use LimitRange/ResourceQuota to cap namespaces.",
               "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: compute, namespace: my-app}\nspec:\n  hard: {limits.memory: 8Gi, limits.cpu: \"8\"}"))
def overcommit(ctx):
    from ..registry import containers, parse_quantity
    nodes = {n["metadata"]["name"]: n["status"].get("allocatable", {}) for n in ctx.items("nodes")}
    used = {}
    for pod in ctx.items("pods"):
        node = pod["spec"].get("nodeName")
        if node in nodes and pod.get("status", {}).get("phase") == "Running":
            for c in containers(pod["spec"], init=False):
                for res in ("cpu", "memory"):
                    try:
                        used[(node, res)] = used.get((node, res), 0) + parse_quantity((c.get("resources", {}).get("limits") or {}).get(res, 0))
                    except ValueError:
                        pass
    for node, alloc in nodes.items():
        ctx.evaluated += 1
        for res in ("cpu", "memory"):
            try:
                cap = parse_quantity(alloc[res])
            except (KeyError, ValueError):
                continue
            if cap and used.get((node, res), 0) > 2 * cap:
                yield Violation("Node", node, "", f"{res} limits total {used[(node, res)]/cap:.1f}x allocatable")
