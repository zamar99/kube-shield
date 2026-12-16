"""RBAC and identity checks (CIS 5.1.x)."""
from ..registry import Fix, Violation, check, owner_of

CIS = "NSA-CISA: Authentication and authorization"
DEFAULT_ROLES = {"admin", "edit", "view", "cluster-admin"}
RISKY_VERBS = {"escalate", "bind", "impersonate"}


def _bootstrapped(role):
    meta = role["metadata"]
    return meta["name"].startswith("system:") or (meta.get("labels") or {}).get("kubernetes.io/bootstrapping") == "rbac-defaults"


def _roles(ctx):
    """(kind, role) for all non-default Roles and ClusterRoles in scope."""
    out = [("ClusterRole", r) for r in ctx.items("clusterroles", optional=ctx.scoped) if not _bootstrapped(r) and r["metadata"]["name"] not in DEFAULT_ROLES]
    out += [("Role", r) for r in ctx.items("roles")]
    return out


def _bindings(ctx):
    out = [("ClusterRoleBinding", b) for b in ctx.items("clusterrolebindings", optional=ctx.scoped)]
    out += [("RoleBinding", b) for b in ctx.items("rolebindings")]
    return out


def _subject(s):
    return f"{s.get('kind')}:{(s.get('namespace') + '/') if s.get('namespace') else ''}{s.get('name')}"


def _rule_has(rule, verbs=None, resources=None):
    v, r = set(rule.get("verbs", [])), set(rule.get("resources", []))
    return (not verbs or "*" in v or v & set(verbs)) and (not resources or "*" in r or r & set(resources))


@check("RB-001", "rbac", "cluster-admin granted to non-system subjects", "high", ["clusterrolebindings", "rolebindings"],
       ["CIS 5.1.1", CIS],
       why="cluster-admin allows any action on any resource. It should be limited to break-glass identities.",
       impact="Compromise of any bound user or service account is full cluster compromise.",
       fix=Fix("Replace the binding with a narrowly scoped Role or ClusterRole.",
               "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: app-view\n  namespace: my-app\nsubjects:\n- kind: User\n  name: alice@example.com\nroleRef:\n  kind: ClusterRole\n  name: view\n  apiGroup: rbac.authorization.k8s.io",
               ["kubectl get clusterrolebinding {name} -o yaml  # review subjects before changing"],
               "Subjects lose access immediately. Confirm nobody (CI, operators) depends on it first."))
def cluster_admin(ctx):
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        if b["roleRef"]["name"] != "cluster-admin" or b["metadata"]["name"].startswith("system:"):
            continue
        subjects = [s for s in b.get("subjects") or [] if not (s.get("name") or "").startswith("system:")
                    or s.get("kind") == "ServiceAccount"]
        if subjects:
            yield Violation(kind, b["metadata"]["name"], b["metadata"].get("namespace", ""),
                            "grants cluster-admin to " + ", ".join(_subject(s) for s in subjects[:5]))


@check("RB-002", "rbac", "Roles with wildcard permissions", "high", ["clusterroles", "roles"],
       ["CIS 5.1.3", CIS],
       why="`*` in verbs and resources grants every present and future permission.",
       impact="Equivalent to cluster-admin within the role's scope, and silently grows with new APIs.",
       fix=Fix("List exact verbs and resources.",
               "rules:\n- apiGroups: [\"\"]\n  resources: [\"pods\", \"pods/log\"]\n  verbs: [\"get\", \"list\", \"watch\"]",
               impact="Workloads relying on the wildcard get 403 errors. Roll out in a test namespace."))
def wildcards(ctx):
    for kind, role in _roles(ctx):
        ctx.evaluated += 1
        for rule in role.get("rules") or []:
            if "*" in rule.get("verbs", []) and "*" in rule.get("resources", []):
                yield Violation(kind, role["metadata"]["name"], role["metadata"].get("namespace", ""),
                                "rule with verbs: [*] and resources: [*]")
                break
            if "*" in rule.get("verbs", []) or "*" in rule.get("resources", []):
                yield Violation(kind, role["metadata"]["name"], role["metadata"].get("namespace", ""),
                                "wildcard in " + ("verbs" if "*" in rule.get("verbs", []) else "resources"))
                break


@check("RB-003", "rbac", "Anonymous or unauthenticated access is granted", "critical", ["clusterrolebindings", "rolebindings"],
       ["CIS 5.1.x", "CIS 1.2.1", CIS],
       why="Bindings to `system:anonymous` or `system:unauthenticated` let anyone who can reach the API server use the granted role.",
       impact="Unauthenticated users can perform the granted actions, often from the internet.",
       fix=Fix("Delete the binding, or rebind to an authenticated group.", "",
               ["kubectl get clusterrolebinding {name} -o yaml  # confirm first", "kubectl delete clusterrolebinding {name}  # only after review"],
               "Any anonymous client of that role stops working, for example unauthenticated health probes."))
def anonymous(ctx):
    allowed = {"system:public-info-viewer"}
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        for s in b.get("subjects") or []:
            if s.get("name") in ("system:anonymous", "system:unauthenticated") and b["roleRef"]["name"] not in allowed:
                yield Violation(kind, b["metadata"]["name"], b["metadata"].get("namespace", ""),
                                f"{s['name']} bound to {b['roleRef']['name']}")


@check("RB-004", "rbac", "Broad groups granted non-default roles", "medium", ["clusterrolebindings", "rolebindings"],
       ["CIS 5.1.x", CIS],
       why="`system:authenticated` and `system:serviceaccounts` include every user or every service account.",
       impact="Any workload or user can exercise the granted permissions.",
       fix=Fix("Bind the role to the specific users, groups or service accounts that need it."))
def broad_groups(ctx):
    broad = {"system:authenticated", "system:serviceaccounts"}
    ok_roles = {"system:basic-user", "system:discovery", "system:public-info-viewer", "system:service-account-issuer-discovery"}
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        name = b["roleRef"]["name"]
        if b["metadata"]["name"].startswith("system:") or name in ok_roles:
            continue
        for s in b.get("subjects") or []:
            if s.get("kind") == "Group" and (s["name"] in broad or s["name"].startswith("system:serviceaccounts:")):
                yield Violation(kind, b["metadata"]["name"], b["metadata"].get("namespace", ""), f"{s['name']} bound to {name}")


@check("RB-005", "rbac", "Roles that can read Secrets", "medium", ["clusterroles", "roles"],
       ["CIS 5.1.2", CIS],
       why="get/list/watch on Secrets exposes every credential in scope; `list` alone returns all values.",
       impact="Any holder can harvest tokens, passwords and TLS keys.",
       fix=Fix("Grant `get` on specific Secret names via resourceNames, or remove the rule.",
               "rules:\n- apiGroups: [\"\"]\n  resources: [\"secrets\"]\n  resourceNames: [\"my-app-config\"]\n  verbs: [\"get\"]"))
def read_secrets(ctx):
    for kind, role in _roles(ctx):
        ctx.evaluated += 1
        for rule in role.get("rules") or []:
            if _rule_has(rule, {"get", "list", "watch"}, {"secrets"}) and not rule.get("resourceNames"):
                yield Violation(kind, role["metadata"]["name"], role["metadata"].get("namespace", ""),
                                "can " + "/".join(sorted(set(rule["verbs"]) & {"get", "list", "watch", "*"})) + " secrets")
                break


@check("RB-006", "rbac", "Roles allowing privilege escalation", "high", ["clusterroles", "roles"],
       ["CIS 5.1.4", "CIS 5.1.8", CIS],
       why="`escalate`, `bind` and `impersonate` let a subject grant itself more access; `create pods/exec` runs code in other pods; `nodes/proxy` reaches kubelets.",
       impact="Low-privilege identities can become cluster-admin.",
       fix=Fix("Remove these verbs from the role, or restrict them with resourceNames.",
               "# remove rules similar to:\n- apiGroups: [\"rbac.authorization.k8s.io\"]\n  resources: [\"clusterroles\"]\n  verbs: [\"escalate\", \"bind\"]"))
def escalation(ctx):
    for kind, role in _roles(ctx):
        ctx.evaluated += 1
        found = set()
        for rule in role.get("rules") or []:
            verbs, res = set(rule.get("verbs", [])), set(rule.get("resources", []))
            found |= verbs & RISKY_VERBS
            if res & {"pods/exec", "pods/attach", "nodes/proxy"} and verbs & {"create", "get", "*"}:
                found.add("exec/attach/proxy")
        if found:
            yield Violation(kind, role["metadata"]["name"], role["metadata"].get("namespace", ""), "allows " + ", ".join(sorted(found)))


@check("RB-007", "rbac", "Bindings to system:masters", "high", ["clusterrolebindings", "rolebindings"],
       ["CIS 5.1.7", CIS],
       why="`system:masters` bypasses RBAC entirely and cannot be revoked by removing bindings.",
       impact="Members have unconditional cluster-admin.",
       fix=Fix("Use an RBAC group bound to cluster-admin only when unavoidable, and remove system:masters from certificates."))
def masters(ctx):
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        if any(s.get("name") == "system:masters" for s in b.get("subjects") or []):
            yield Violation(kind, b["metadata"]["name"], b["metadata"].get("namespace", ""), "subject system:masters")


@check("RB-008", "rbac", "Default service account holds permissions", "medium", ["clusterrolebindings", "rolebindings"],
       ["CIS 5.1.5", CIS],
       why="Every pod that does not name a service account runs as `default`. Granting it permissions grants them to all such pods.",
       impact="Unrelated workloads in the namespace inherit the permissions.",
       fix=Fix("Create a dedicated ServiceAccount, bind the role to it, and set `serviceAccountName` on the workload.",
               "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: my-app\n  namespace: my-app\nautomountServiceAccountToken: false"))
def default_sa_bound(ctx):
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        for s in b.get("subjects") or []:
            if s.get("kind") == "ServiceAccount" and s.get("name") == "default" and not b["metadata"]["name"].startswith("system:"):
                yield Violation(kind, b["metadata"]["name"], b["metadata"].get("namespace", ""),
                                f"default service account in {s.get('namespace', '?')} bound to {b['roleRef']['name']}")
                break


@check("RB-009", "rbac", "Workloads use the default service account", "low", ["pods"],
       ["CIS 5.1.5", CIS],
       why="Sharing the default account makes it impossible to scope permissions per application.",
       impact="Any future grant to `default` leaks to these workloads.",
       fix=Fix("Set a dedicated serviceAccountName.", "spec:\n  serviceAccountName: my-app"))
def default_sa_used(ctx):
    for w in ctx.workloads():
        ctx.evaluated += 1
        if w["namespace"] != "kube-system" and w["spec"].get("serviceAccountName", "default") == "default":
            yield Violation(w["kind"], w["name"], w["namespace"], "serviceAccountName is default")


@check("RB-010", "rbac", "Service account tokens are auto-mounted", "low", ["pods"],
       ["CIS 5.1.6", CIS],
       why="A token mounted into every pod can be stolen through any code-execution bug, even if the app never talks to the API.",
       impact="Stolen tokens allow API access with the pod's permissions.",
       fix=Fix("Disable automounting unless the app calls the Kubernetes API.", "spec:\n  automountServiceAccountToken: false",
               impact="Apps that use the in-cluster API (operators, controllers) must keep it enabled."),
       confidence="medium")
def automount(ctx):
    sas = {(s["metadata"].get("namespace"), s["metadata"]["name"]): s for s in ctx.items("serviceaccounts", optional=True)}
    for w in ctx.workloads():
        ctx.evaluated += 1
        spec = w["spec"]
        effective = spec.get("automountServiceAccountToken")
        if effective is None:
            sa = sas.get((w["namespace"], spec.get("serviceAccountName", "default")), {})
            effective = sa.get("automountServiceAccountToken", True)
        if effective and w["namespace"] != "kube-system":
            yield Violation(w["kind"], w["name"], w["namespace"], "token is mounted into the pod")


@check("RB-011", "rbac", "Over-privileged service accounts that no pod uses", "low",
       ["clusterrolebindings", "rolebindings", "clusterroles", "roles", "pods"], [CIS, "CIS 5.1.x"],
       why="Permissions attached to identities nobody uses are pure attack surface and are rarely reviewed.",
       impact="Anyone who can obtain a token for such an account gets the permissions.",
       fix=Fix("Delete the binding (and the ServiceAccount) if it is no longer used.", "", ["kubectl -n {namespace} delete serviceaccount {name}  # after review"]),
       confidence="medium", verified=False)
def unused_privileged(ctx):
    risky_roles = {"cluster-admin"} | {r["metadata"]["name"] for k, r in _roles(ctx) if any(
        "*" in x.get("verbs", []) for x in r.get("rules") or [])}
    used = {(w["namespace"], w["spec"].get("serviceAccountName", "default")) for w in ctx.workloads()}
    seen = set()
    for kind, b in _bindings(ctx):
        ctx.evaluated += 1
        if b["roleRef"]["name"] not in risky_roles:
            continue
        for s in b.get("subjects") or []:
            key = (s.get("namespace"), s.get("name"))
            if s.get("kind") == "ServiceAccount" and ctx.in_scope(s.get("namespace", "")) and key not in used and key not in seen:
                seen.add(key)
                yield Violation("ServiceAccount", s["name"], s.get("namespace", ""), f"bound to {b['roleRef']['name']} via {kind}/{b['metadata']['name']}; no pod in scope uses it")
