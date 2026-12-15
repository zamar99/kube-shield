"""Pod Security Admission coverage and 'would this pass Restricted?' analysis."""
from collections import defaultdict

from ..registry import Fix, NotAssessed, Violation, check, containers, psc, sc

PSA = "pod-security.kubernetes.io/enforce"
SYSTEM_NS = ("kube-node-lease", "kube-public")


def restricted_gaps(spec):
    """Reasons a pod spec fails the Restricted Pod Security Standard (subset we can see statically)."""
    gaps = []
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(flag):
            gaps.append(flag)
    if any("hostPath" in v for v in spec.get("volumes", [])):
        gaps.append("hostPath volume")
    for c in containers(spec):
        s = sc(c)
        if s.get("privileged"):
            gaps.append("privileged")
        if s.get("allowPrivilegeEscalation") is not False:
            gaps.append("allowPrivilegeEscalation")
        if not (s.get("runAsNonRoot", psc(spec).get("runAsNonRoot")) is True):
            gaps.append("runAsNonRoot")
        if "ALL" not in [x.upper() for x in (s.get("capabilities") or {}).get("drop", [])]:
            gaps.append("capabilities.drop ALL")
        if (s.get("seccompProfile") or psc(spec).get("seccompProfile") or {}).get("type") not in ("RuntimeDefault", "Localhost"):
            gaps.append("seccompProfile")
    return sorted(set(gaps))


@check("COMP-001", "compliance", "Pod Security Admission is enforced on namespaces", "medium", ["namespaces"],
       ["CIS 5.2.1", "PSS: Enforcement", "NSA-CISA: Pod security"],
       why="Without an enforce label nothing stops a user from creating privileged pods in that namespace.",
       impact="All workload hardening checks depend on teams doing the right thing manually.",
       fix=Fix("Label each namespace with an enforce level (start with baseline, move to restricted).",
               "metadata:\n  labels:\n    pod-security.kubernetes.io/enforce: baseline\n    pod-security.kubernetes.io/warn: restricted",
               ["kubectl label --dry-run=server namespace {name} pod-security.kubernetes.io/enforce=baseline  # preview first"],
               "Enforcement rejects NEW pods that violate the level. Existing pods keep running. Use `warn` first to see impact."))
def psa_enforced(ctx):
    for ns in ctx.items("namespaces"):
        ctx.evaluated += 1
        name = ns["metadata"]["name"]
        if name in SYSTEM_NS:
            continue
        level = (ns["metadata"].get("labels") or {}).get(PSA)
        if level in (None, "privileged"):
            yield Violation("Namespace", name, "", f"{PSA} is " + (level or "not set"))


@check("COMP-002", "compliance", "Workloads that would fail the Restricted profile", "info", ["pods"],
       ["PSS Restricted"],
       why="Shows how much work remains before the Restricted profile could be enforced.",
       impact="Informational. Use it to plan enforcement.",
       fix=Fix("Fix the listed gaps (see WL-007, WL-008, WL-010, WL-014), then enforce `restricted`."),
       confidence="medium", verified=False)
def restricted_readiness(ctx):
    by_ns = defaultdict(lambda: [0, 0, set()])
    for w in ctx.workloads():
        ctx.evaluated += 1
        row = by_ns[w["namespace"]]
        row[0] += 1
        gaps = restricted_gaps(w["spec"])
        if gaps:
            row[1] += 1
            row[2].update(gaps)
    for ns, (total, failing, gaps) in by_ns.items():
        if failing:
            yield Violation("Namespace", ns, ns, f"{failing} of {total} workloads fail Restricted: " + ", ".join(sorted(gaps)))
