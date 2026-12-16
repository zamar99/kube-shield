"""Secret handling checks. Secret values are never read: only names, types and references."""
from ..detector import candidates, sensitive
from ..registry import Fix, NotAssessed, Violation, check, containers, violation
from ..detector import MASK

NSA = "NSA-CISA: Pod security"


def _literal(env):
    value = env.get("value")
    if env["name"].upper().endswith(("_FILE", "_PATH")) and str(value).startswith("/"):
        return False  # says where the secret is mounted, not what it is
    return bool(value) and not MASK.fullmatch(value) and "$(" not in value and (sensitive(env["name"]) or bool(candidates(value)))


@check("SEC-001", "secrets", "Credentials stored as literal environment variables", "high", ["pods"],
       ["CIS 5.4.1", NSA],
       why="Plain values in a pod spec are readable by anyone who can `get pods`, appear in `kubectl describe` and in GitOps repositories.",
       impact="Credentials leak to every identity with read access, and to logs and backups of manifests.",
       fix=Fix("Move the value into a Secret (ideally managed by an external secret store) and reference it. Rotate the exposed credential.",
               "env:\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db-credentials\n      key: password",
               ["kubectl -n {namespace} create secret generic db-credentials --from-literal=password=\"$NEW_PASSWORD\"  # new, rotated value"],
               "Pods restart on rollout. Treat the old value as compromised and rotate it at the provider.")
       )
def literal_env(ctx):
    for w in ctx.workloads():
        ctx.evaluated += 1
        for c in containers(w["spec"]):
            for env in c.get("env", []):
                if _literal(env):
                    yield violation(w, f"env {env['name']} has a literal value [REDACTED]", c["name"])


@check("SEC-002", "secrets", "Secrets exposed through environment variables", "low", ["pods"],
       ["CIS 5.4.1"],
       why="Environment variables leak through crash dumps, child processes and debug endpoints more easily than mounted files.",
       impact="Secret values can be exposed by logging or diagnostics.",
       fix=Fix("Mount the Secret as a read-only file.",
               "volumeMounts:\n- {name: creds, mountPath: /etc/creds, readOnly: true}\nvolumes:\n- name: creds\n  secret: {secretName: db-credentials}"),
       confidence="medium")
def secret_env(ctx):
    for w in ctx.workloads():
        ctx.evaluated += 1
        for c in containers(w["spec"]):
            refs = [e["name"] for e in c.get("env", []) if (e.get("valueFrom") or {}).get("secretKeyRef")]
            refs += ["envFrom:" + e["secretRef"]["name"] for e in c.get("envFrom", []) if e.get("secretRef")]
            if refs:
                yield violation(w, "Secrets injected as env: " + ", ".join(refs[:6]), c["name"])


@check("SEC-003", "secrets", "Credential-like data in ConfigMaps", "high", ["configmaps"],
       [NSA],
       why="ConfigMaps are not access-controlled or encrypted like Secrets, and are widely readable.",
       impact="Passwords or tokens in ConfigMaps are exposed to anyone with read access to the namespace.",
       fix=Fix("Move sensitive keys into a Secret and rotate the credential.", "kind: Secret\nmetadata:\n  name: app-credentials\nstringData:\n  password: <new value>",
               impact="Workloads must be updated to read from the Secret."),
       confidence="medium", verified=False)
def configmap_creds(ctx):
    for cm in ctx.items("configmaps"):
        ctx.evaluated += 1
        meta = cm["metadata"]
        if meta["name"] in ("kube-root-ca.crt",) or meta["namespace"] == "kube-public":
            continue
        keys = [k for k, v in (cm.get("data") or {}).items() if v and not MASK.fullmatch(v) and (sensitive(k) or candidates(v))]
        if keys:
            yield Violation("ConfigMap", meta["name"], meta["namespace"], "keys look like credentials: " + ", ".join(keys[:6]) + " [values redacted]")


@check("SEC-004", "secrets", "Legacy long-lived service account token Secrets", "medium", ["secrets"],
       ["CIS 5.1.x"],
       why="`kubernetes.io/service-account-token` Secrets never expire and are valid until deleted.",
       impact="A leaked token gives permanent API access.",
       fix=Fix("Delete them and use short-lived projected tokens (default since v1.24) or the TokenRequest API.", "",
               ["kubectl -n {namespace} delete secret {name}  # after confirming no external system uses the token"],
               "External systems using the old token lose access."))
def legacy_tokens(ctx):
    for s in ctx.items("secrets"):
        ctx.evaluated += 1
        if s.get("type") == "kubernetes.io/service-account-token":
            yield Violation("Secret", s["metadata"]["name"], s["metadata"]["namespace"], "type kubernetes.io/service-account-token")


@check("SEC-005", "secrets", "Secrets encrypted at rest", "high", ["controlplane"],
       ["CIS 1.2.x (encryption provider)", NSA], confidence="high",
       why="Without an EncryptionConfiguration, Secrets are stored base64-encoded (readable) in etcd and etcd backups.",
       impact="Anyone with etcd or backup access reads every Secret.",
       fix=Fix("Configure an EncryptionConfiguration with a KMS provider (managed clusters: enable application-layer secrets encryption).",
               "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers:\n  - kms: {apiVersion: v2, name: my-kms, endpoint: unix:///var/run/kmsplugin/socket.sock}\n  - identity: {}",
               ["gcloud container clusters update CLUSTER --database-encryption-key KEY   # GKE", "az aks update ... # use KMS etcd encryption on AKS"],
               "API server restart is required on self-managed clusters; existing Secrets must be rewritten to be encrypted."))
def encryption(ctx):
    from .cluster import apiserver_args
    args = apiserver_args(ctx)
    if not any(a.startswith("--encryption-provider-config") for a in args):
        yield Violation("Cluster", "kube-apiserver", "kube-system", "--encryption-provider-config is not set")
