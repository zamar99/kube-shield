"""Network exposure and isolation checks (CIS 5.3.x)."""
from ..registry import Fix, Violation, check

NSA = "NSA-CISA: Network separation and hardening"
INTERNAL_LB = ("networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type",
               "service.beta.kubernetes.io/aws-load-balancer-internal", "service.beta.kubernetes.io/azure-load-balancer-internal",
               "service.beta.kubernetes.io/aws-load-balancer-scheme")
SKIP_NS = ("kube-node-lease", "kube-public")


def _policies_by_ns(ctx):
    out = {}
    for p in ctx.items("networkpolicies"):
        out.setdefault(p["metadata"]["namespace"], []).append(p)
    return out


def _default_deny(policies, direction):
    for p in policies:
        spec = p["spec"]
        types = spec.get("policyTypes") or (["Ingress"] + (["Egress"] if "egress" in spec else []))
        if direction in types and not spec.get("podSelector") and not spec.get(direction.lower()):
            return True
    return False


@check("NET-001", "network", "Namespaces without any NetworkPolicy", "medium", ["namespaces", "networkpolicies"],
       ["CIS 5.3.2", NSA],
       why="Kubernetes allows all pod-to-pod traffic until a NetworkPolicy selects a pod.",
       impact="A compromised pod can reach every other pod and service in the cluster.",
       fix=Fix("Apply a default-deny policy, then allow required flows.",
               "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress\n  namespace: {name}\nspec:\n  podSelector: {}\n  policyTypes: [\"Ingress\"]",
               ["kubectl apply --dry-run=server -f default-deny.yaml  # validate first"],
               "Traffic that is not explicitly allowed is dropped. Add allow-policies for each flow before enforcing. Requires a CNI that enforces NetworkPolicy."))
def no_policy(ctx):
    pols = _policies_by_ns(ctx)
    for ns in ctx.items("namespaces"):
        ctx.evaluated += 1
        name = ns["metadata"]["name"]
        if name not in SKIP_NS and name not in pols:
            yield Violation("Namespace", name, name, "no NetworkPolicy objects")


@check("NET-002", "network", "No default-deny ingress policy", "medium", ["namespaces", "networkpolicies"],
       ["CIS 5.3.2", NSA],
       why="Policies exist but none denies ingress by default, so pods not matched by a policy stay open.",
       impact="New workloads are exposed to the whole cluster until someone writes a policy for them.",
       fix=Fix("Add a policy with an empty podSelector and no ingress rules.",
               "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress\n  namespace: {name}\nspec:\n  podSelector: {}\n  policyTypes: [\"Ingress\"]"))
def no_default_deny(ctx):
    pols = _policies_by_ns(ctx)
    for ns in ctx.items("namespaces"):
        ctx.evaluated += 1
        name = ns["metadata"]["name"]
        if name in pols and not _default_deny(pols[name], "Ingress"):
            yield Violation("Namespace", name, name, "policies exist but none is a default-deny ingress")


@check("NET-003", "network", "Egress is unrestricted", "low", ["namespaces", "networkpolicies"],
       ["NSA-CISA: Network separation and hardening"],
       why="Without egress policy a compromised pod can exfiltrate data and reach the cloud metadata service.",
       impact="Data exfiltration and credential theft via metadata endpoints.",
       fix=Fix("Add a default-deny egress policy and allow DNS plus required destinations.",
               "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-egress\n  namespace: {name}\nspec:\n  podSelector: {}\n  policyTypes: [\"Egress\"]",
               impact="Outbound calls (DNS, APIs, registries) break until allowed; test first."))
def no_egress_deny(ctx):
    pols = _policies_by_ns(ctx)
    for ns in ctx.items("namespaces"):
        ctx.evaluated += 1
        name = ns["metadata"]["name"]
        if name not in SKIP_NS and not _default_deny(pols.get(name, []), "Egress"):
            yield Violation("Namespace", name, name, "no default-deny egress policy")


@check("NET-004", "network", "NetworkPolicies that allow all sources", "medium", ["networkpolicies"],
       [NSA],
       why="An ingress rule with no `from`, or 0.0.0.0/0, allows traffic from everywhere, which defeats the policy.",
       impact="Pods selected by the policy accept connections from any pod, and any external IP if reachable.",
       fix=Fix("Restrict `from` to specific podSelector/namespaceSelector/ipBlock entries.",
               "ingress:\n- from:\n  - podSelector:\n      matchLabels: {app: frontend}"))
def allow_all(ctx):
    for p in ctx.items("networkpolicies"):
        ctx.evaluated += 1
        for rule in p["spec"].get("ingress") or []:
            sources = rule.get("from")
            if sources is None or any((s.get("ipBlock") or {}).get("cidr") in ("0.0.0.0/0", "::/0") for s in sources) \
                    or any(s.get("namespaceSelector") == {} and "podSelector" not in s for s in sources):
                yield Violation("NetworkPolicy", p["metadata"]["name"], p["metadata"]["namespace"],
                                "ingress rule allows all sources" if sources is None else "ingress allows 0.0.0.0/0 or all namespaces")
                break


def _services(ctx, kind):
    for s in ctx.items("services"):
        ctx.evaluated += 1
        if s["spec"].get("type") == kind:
            yield s


@check("NET-005", "network", "LoadBalancer services exposed publicly", "medium", ["services"],
       [NSA], confidence="medium", verified=False,
       why="A LoadBalancer without source ranges or an internal-LB annotation usually gets a public IP.",
       impact="The service is reachable from the internet and subject to scanning and attacks.",
       fix=Fix("Use an internal load balancer or restrict source ranges.",
               "spec:\n  type: LoadBalancer\n  loadBalancerSourceRanges: [\"10.0.0.0/8\"]\nmetadata:\n  annotations:\n    networking.gke.io/load-balancer-type: \"Internal\"  # GKE; use the equivalent annotation on EKS/AKS"))
def lb(ctx):
    for s in _services(ctx, "LoadBalancer"):
        ann = s["metadata"].get("annotations") or {}
        if not s["spec"].get("loadBalancerSourceRanges") and not any(a in ann for a in INTERNAL_LB):
            yield Violation("Service", s["metadata"]["name"], s["metadata"]["namespace"], "type LoadBalancer without source ranges or internal annotation")


@check("NET-006", "network", "NodePort services", "medium", ["services"],
       [NSA],
       why="NodePort opens a port on every node, usually outside normal ingress controls.",
       impact="Anyone who can reach node IPs can reach the service.",
       fix=Fix("Use ClusterIP behind an Ingress or internal LoadBalancer.", "spec:\n  type: ClusterIP"))
def nodeport(ctx):
    for s in _services(ctx, "NodePort"):
        ports = ", ".join(str(p.get("nodePort")) for p in s["spec"].get("ports", []))
        yield Violation("Service", s["metadata"]["name"], s["metadata"]["namespace"], f"NodePort {ports}")


@check("NET-007", "network", "Services with externalIPs", "high", ["services"],
       [NSA, "CVE-2020-8554"],
       why="externalIPs let a namespace user claim any IP and intercept traffic (CVE-2020-8554, man-in-the-middle).",
       impact="Traffic hijacking inside the cluster.",
       fix=Fix("Remove `externalIPs`, or block them with the DenyServiceExternalIPs admission plugin.", "spec:\n  # remove externalIPs"))
def external_ips(ctx):
    for s in ctx.items("services"):
        ctx.evaluated += 1
        if s["spec"].get("externalIPs"):
            yield Violation("Service", s["metadata"]["name"], s["metadata"]["namespace"], "externalIPs: " + ", ".join(s["spec"]["externalIPs"]))


@check("NET-008", "network", "Ingress without TLS", "medium", ["ingresses"],
       [NSA],
       why="Ingress hosts without a TLS section serve traffic in clear text.",
       impact="Credentials and session cookies can be intercepted.",
       fix=Fix("Add a tls section with a certificate Secret (for example from cert-manager).",
               "spec:\n  tls:\n  - hosts: [app.example.com]\n    secretName: app-tls"))
def ingress_tls(ctx):
    for i in ctx.items("ingresses"):
        ctx.evaluated += 1
        hosts = {r.get("host") for r in i["spec"].get("rules", []) if r.get("host")}
        covered = {h for t in i["spec"].get("tls", []) for h in t.get("hosts", [])}
        if not i["spec"].get("tls") or (hosts - covered and "*" not in covered):
            yield Violation("Ingress", i["metadata"]["name"], i["metadata"]["namespace"], "hosts without TLS: " + (", ".join(sorted(hosts - covered)) or "all"))


@check("NET-009", "network", "Control-plane or system services exposed", "high", ["services"],
       [NSA, "CIS 5.7.1"],
       why="Services in kube-system with type NodePort or LoadBalancer (dashboards, DNS, metrics) expose cluster internals.",
       impact="Exposed dashboards and metrics endpoints are a common cluster-takeover entry point.",
       fix=Fix("Change the service to ClusterIP and use `kubectl port-forward` or an authenticated proxy.", "spec:\n  type: ClusterIP"))
def system_exposed(ctx):
    for s in ctx.items("services"):
        ctx.evaluated += 1
        if s["metadata"]["namespace"] == "kube-system" and s["spec"].get("type") in ("NodePort", "LoadBalancer"):
            yield Violation("Service", s["metadata"]["name"], "kube-system", "type " + s["spec"]["type"])
