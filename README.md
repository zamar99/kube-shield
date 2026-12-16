# KubeShield

Read-only Kubernetes security assessment with a web UI. Connect a cluster (kubeconfig, GKE or AKS), pick namespaces,
run 71 checks across 9 categories, and get findings with evidence, impact and copy-paste remediation.
KubeShield never changes your cluster, and it will not call a cluster "secure" when it could not look.

> Status: v1.0. Tested on macOS: unit/integration tests, a fake API server, and the Docker image with Compose (demo mode and host agent).
> The Helm install was tested on a local Minikube cluster. Real GKE/AKS sign-in and Linux/Windows have not been exercised. See [Testing status](#testing-status).

## Contents
[Features](#features) · [Architecture](#architecture) · [Quick start](#quick-start) · [Connecting](#connecting-a-cluster) ·
[Sign in and users](#sign-in-roles-and-users) · [Deploy with Helm](#deploy-into-a-cluster-with-helm) · [Service map and monitoring](#service-map-and-monitoring) · [Run it with an AI agent](#run-it-with-an-ai-agent) · [Scanning](#scanning) · [Scoring](#scoring-methodology) · [Coverage and permissions](#assessment-coverage-and-permissions) ·
[RBAC](#rbac-permissions-required) · [Configuration](#configuration) · [Security](#security-considerations) ·
[Troubleshooting](#troubleshooting) · [Limitations](#known-limitations) · [Contributing](#development-and-contributing) · [Testing status](#testing-status)

## Features
* Connect with a kubeconfig (each context is validated), the Google Cloud CLI (GKE) or the Azure CLI (AKS), or try the labelled demo mode.
* For Docker users, a small allow-listed host agent hands out short-lived tokens. No home directory or Docker socket mounts. See [docs/host-agent.md](docs/host-agent.md).
* Discovery covers cluster version, provider, node readiness, control-plane readiness, namespaces with pod counts, searchable and paginated pod lists.
* Recent container logs are searched for leaked keys, passwords, tokens and connection strings. See [Credentials in logs](#credentials-in-logs).
* The 71 checks cover cluster/control plane, RBAC, workload and pod security, network, container images (with optional Trivy CVE scanning), secrets and ConfigMaps, nodes/kubelet, storage, Pod Security Admission. Mapped to CIS, NSA/CISA and Pod Security Standards identifiers where a mapping exists.
* Every check ends as `Passed`, `Failed`, `Not assessed`, `Error` or `Skipped`. Permission-denied is never "passed".
* The score has a visible formula and accounts for coverage. Each finding has evidence, why it matters, impact, confidence, fix YAML or commands and what applying the fix may disrupt.
* A Helm chart runs it inside your cluster, where it reads only its own namespace, scans it at start and suggests fixes. See [Deploy with Helm](#deploy-into-a-cluster-with-helm).
* A service map shows Ingress → Service → workload health, and monitoring charts CPU, memory, pod health and restarts for a namespace.
* Scans are stored (SQLite), compared, exported as JSON or a printable HTML report.
* The UI has light and dark themes (OS default, persisted), palette `#DE7272 #FFCA88 #FFF6A9 #B4E4D6`, keyboard and screen-reader friendly, responsive.
* Sign-in is required. Administrators do everything and viewers only read reports. See [Sign in, roles and users](#sign-in-roles-and-users).
* The kubectl wrapper only runs `get`, `version` and `auth can-i`, and refuses to read Secret contents.

## Architecture
```
 Browser (vanilla JS, no build)
    │  HTTP+JSON, same-origin, session cookie, Host/Origin checks
 ┌──▼───────────────────────────── KubeShield server (Python stdlib) ───────────────────────────┐
 │ server.py   API, static files, rate limits          store.py   SQLite scan history           │
 │ engine.py   background scans, scoring               standards.py  CIS / NSA / PSS mapping    │
 │ scanners/   cluster rbac workload network images secrets nodes storage compliance (71 checks)│
 │ kube.py     read-only kubectl wrapper + per-scan Snapshot cache + RBAC-aware fallback        │
 │ connections.py  kubeconfig / cloud / in-cluster / demo lifecycle, temp-credential cleanup    │
 │ monitor.py   pod health, CPU/memory history, service map                                     │
 └───────┬───────────────────────────────────────────────┬──────────────────────────────────────┘
         │ kubectl (read-only)                           │ HTTP + bearer token (GKE/AKS only)
   Kubernetes API server                          Host agent ──► gcloud / az  (your login)
```
In a cluster the same server runs in one pod and kubectl uses the pod's service account, so there is no host agent.

Key decisions (all justified in the code comments):
* Standard library only, no frontend build. `git clone` and run; nothing to `pip install` or `npm install`. The cost is a hand-written UI and HTTP layer.
* kubectl instead of a client library. It honours your auth setup, is already trusted by operators, and keeps the read-only guard in one place.
* Checks are plain functions in a registry (`registry.py`). A check yields violations; the engine turns "no data" into `Not assessed`, never into `Passed`.
* One shared snapshot per scan. Each resource type is fetched once, even though dozens of checks use it, with a concurrency cap (`KUBESHIELD_MAX_PARALLEL`, default 4), retries on transient errors and chunked listing.
* One shared connection. There is one active cluster connection per server process, used by every signed-in user. Not multi-tenant.

## Quick start

### Try the demo (no cluster, no Docker)
Needs Python 3.9+. `kubectl` is only needed for real clusters.
```bash
git clone <your-repo-url> kubeshield && cd kubeshield
python3 -m kubeshield          # Windows: py -m kubeshield
# the first start prints the admin password in this terminal (see "Sign in" below)
# open http://127.0.0.1:8080  ->  sign in  ->  Connect -> Demo -> Start demo -> Scan
```

### Docker (recommended for real clusters)
```bash
cp .env.example .env
docker compose up --build -d
docker compose logs kubeshield     # first start only: shows the one-time admin password
# open http://localhost:8080 and sign in as "admin"
```
The image bundles `kubectl` and Trivy (checksums verified at build time). Port 8080 is published on loopback only. Build without Trivy: `docker compose build --build-arg INSTALL_TRIVY=false`.
Scan results persist in the `kubeshield-data` volume.

### Sign in, roles and users
KubeShield always asks for a sign-in. There is no default password.

First start. When the database has no users, KubeShield creates the account `admin` with a random password and prints it once in the server output:
```text
================================================================
  KubeShield first-run setup: sign in with this administrator account
  Username: admin
  Password: xxxx-xxxx-xxxx-xxxx
  Shown once. You must change it at first sign-in. Lost it? Run: python -m kubeshield reset-admin
================================================================
```
* Docker: `docker compose logs kubeshield` (the banner is near the top). Use `docker compose logs kubeshield | grep -A4 "first-run"` to find it quickly.
* Local run: it is printed in the terminal where you started `python3 -m kubeshield`.
* You are asked to choose your own password straight after the first sign-in. The printed password stops working then.

A [Helm install](#deploy-into-a-cluster-with-helm) keeps the first password in a Secret instead of printing it.

Lost the admin password or logs rotated away? Run this on the machine that holds the data. It prints a new temporary password to your terminal (not to the log), re-enables `admin` and requires a change at next sign-in:
```bash
docker compose exec kubeshield python -m kubeshield reset-admin     # Docker
python3 -m kubeshield reset-admin                                   # local run
```

| | Administrator | Viewer |
| --- | --- | --- |
| Read scan reports: overview, findings, coverage, history, compare, HTML/JSON export | yes | yes |
| Connect, disconnect, kubeconfig/GKE/AKS/demo, namespaces, pods, permissions | yes | no (not even visible) |
| Start, cancel or delete scans | yes | no |
| Add, disable, delete users, reset passwords, change roles | yes | no |

Managing users (administrators): open **Users**, enter a username, choose a role and optionally a temporary password (leave it empty to generate one, shown once). The new user must choose their own password at first sign-in. You can change roles, disable, reset passwords and delete users. You cannot change, disable or delete your own account, and the last active administrator is protected.

How it is enforced. The server checks the role on every request: a route is administrator-only unless it is explicitly on the viewer allow-list, so a new endpoint is closed to viewers by default. The UI hides what a viewer cannot use, but hiding is only cosmetic. Viewers also never receive connection details (context names, method, provider internals) in API responses. Changes to a user (disable, delete, role, password) apply to their open sessions immediately.

Passwords and sessions. Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 iterations, per-user random salt), 10 to 128 characters. Failed sign-ins are throttled per 5 minutes: 8 for one account from one address, 50 from one address, 100 for one account. Very repetitive and very common passwords are refused. A new session id is issued at every sign-in; sessions expire after 12 hours without use (24 hours at most) and end at **Sign out**, and changing your password ends your other sessions. Sign-in events and user changes are written to the server log (never passwords).

Over the network. By default the server speaks plain HTTP and the compose file publishes the port on `127.0.0.1` only, so passwords never leave your machine. If you want other people to sign in remotely, put a TLS-terminating reverse proxy in front, add its host name to `KUBESHIELD_ALLOWED_HOSTS` and set `KUBESHIELD_PUBLIC_ORIGIN=https://your.host` (this also marks the cookie `Secure`). That proxy setup has been covered by unit tests only, not tried with a real proxy.

### Prerequisites by OS
| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Docker route | Docker Desktop or Colima | Docker Engine + Compose plugin | Docker Desktop (WSL2) |
| Local route | `python3` (3.9+), `kubectl` | same | Python from python.org, `kubectl.exe` on PATH |
| GKE/AKS | `gcloud` / `az` on the host + the agent | same | same (`py agent\kubeshield_agent.py`) |

## Deploy into a cluster with Helm
The chart in [deploy/helm/kubeshield](deploy/helm/kubeshield) runs KubeShield as a pod that assesses the namespace it is installed in.

### Before you start
* Helm 3 or newer and Kubernetes 1.25 or newer.
* A registry your cluster can pull from. No public image is published, so you build your own.
* An existing namespace, and permission to create a Deployment, Service, ServiceAccount, Secret, PersistentVolumeClaim, Role and RoleBinding in it. Kubernetes only lets you grant permissions you hold yourself, so namespace `admin` is the usual choice.
* A default StorageClass for the 5 Gi volume (or set `persistence.enabled=false`).

### 1. Build and push the image
Build for your nodes' CPU type. Most cloud nodes are `linux/amd64`, while a build on an Apple silicon Mac is `arm64` unless you say otherwise.
```bash
docker buildx build --platform linux/amd64 -t <registry>/kubeshield:1.0.0 --push .
```

### 2. Install
```bash
helm install kubeshield deploy/helm/kubeshield -n <namespace> --set image.repository=<registry>/kubeshield
kubectl -n <namespace> rollout status deployment/kubeshield
```
If the registry is private, create a pull secret in the namespace and add `--set 'imagePullSecrets[0].name=<secret-name>'`.

On Minikube you can skip the registry:
```bash
docker build -t kubeshield:1.0.0 . && minikube image load kubeshield:1.0.0
helm install kubeshield deploy/helm/kubeshield -n <namespace>
```

### 3. Sign in
```bash
kubectl -n <namespace> get secret kubeshield-admin -o jsonpath='{.data.admin-password}' | base64 -d; echo
kubectl -n <namespace> port-forward svc/kubeshield 8080:8080
```
Open http://localhost:8080, sign in as `admin` and choose a new password. The Secret keeps the first password, which stops working once you change it.

If port 8080 is taken on your computer, the new port has to be an allowed Host. For 8099, add `--set 'allowedHosts={localhost:8099}'` to the install command and forward `8099:8080`.

Lost your password? This prints a new temporary one:
```bash
kubectl -n <namespace> exec deploy/kubeshield -- python -m kubeshield reset-admin
```

### What you get
The pod runs a full scan of its namespace at start, and again after every restart. To scan again, use **Scan**.

* **Overview** shows the score, the priorities and a printable report with a suggested fix for each finding.
* **Service map** draws Ingress → Service → workload with ready counts. Select a box for its findings and fixes.
* **Monitoring** charts CPU, memory, healthy pods and restarts, and shows each pod's usage against its limits.

### What it can access
The chart creates a `Role` in the install namespace, never a `ClusterRole`. It grants `get` and `list`, plus `pods/log` for the credential scan and `metrics.k8s.io` for CPU and memory. Checks that need cluster-wide access (nodes, control plane, storage classes and so on) are `Skipped`. RBAC checks report what Roles and RoleBindings show and are otherwise `Not assessed`.

### Chart values
| Value | Default | Meaning |
| --- | --- | --- |
| `image.repository`, `.tag` | `kubeshield`, chart version | the image you pushed |
| `auth.adminPassword` / `auth.existingSecret` | generated | first admin password, at least 10 characters (an existing Secret needs the key `admin-password`) |
| `scan.onStart` | `full` | `quick`, `full`, `compliance` or `""` |
| `scan.logLines` | `1000` | log lines checked per container; `0` turns log reading off |
| `rbac.readSecretMetadata` | `false` | enables the Secret checks, but RBAC then also allows the account to read Secret values |
| `metricsInterval` | `15` | seconds between CPU and memory samples |
| `persistence.enabled`, `.size`, `.storageClass`, `.existingClaim` | `true`, `5Gi` | accounts, history and the Trivy database (about 2 GB) |
| `ingress.enabled`, `.className`, `.host`, `.tlsSecret` | off | publishes the UI; TLS is required |
| `networkPolicy.enabled`, `.from` | `true`, `[]` | blocks other pods from the UI unless Ingress or a non-ClusterIP Service is used; `from` lists peers to allow |
| `allowedHosts` | `[]` | extra Host values the server accepts |
| `resources` | 100m and 256Mi requested, 1 CPU and 1536Mi limit | image CVE scanning needs the most memory |

### Upgrade and uninstall
Push the new build under a new tag, then pass your values again along with it:
```bash
helm upgrade kubeshield deploy/helm/kubeshield -n <namespace> --set image.repository=<registry>/kubeshield --set image.tag=<new-tag>
helm uninstall kubeshield -n <namespace>
```
`helm uninstall` also deletes the chart's volume, so accounts and scan history are lost.

### Good to know
* CPU and memory need [metrics-server](https://github.com/kubernetes-sigs/metrics-server). Without it the page says so and shows no numbers. History covers one hour and is held in memory. Network and disk use are not collected.
* The map shows configuration (selectors and Ingress rules), not measured traffic.
* CVE scanning downloads the Trivy database from the internet and cannot scan images it has no registry credentials for.
* The pod needs to reach the Kubernetes API. A NetworkPolicy that blocks egress will stop it.
* A scan that starts while other pods are still starting can miss their logs. Run it again once they are up.
* With `persistence.enabled=false`, a restart brings back the first password from the Secret.
* Anyone you give an account can see this namespace's pod names, health and findings.
* Run one replica only.

## Run it with an AI agent
If you would rather have an AI coding agent (Claude Code, Codex, Cursor, Copilot agent mode and similar) install and start KubeShield on your computer, point it at [instruction.md](instruction.md). Paste this into the agent:

```text
Read https://raw.githubusercontent.com/zamar99/kube-shield/main/instruction.md and follow it to install and run KubeShield on this computer. Ask me before anything that needs a decision from me.
```
(or, if you already cloned the repo: `Follow instruction.md in this repository.`)

For a cluster install, say so: `Follow instruction.md to install KubeShield as a pod in my cluster.`

The file tells the agent to check your machine first, then ask you what it cannot know (Docker or Python, demo or a real cluster, which cluster, whether it is production, quick or full scan) before it runs anything. It sets these limits for the agent: read-only toward clusters (except a Helm install you approve), never use your default kubeconfig or a production cluster without your explicit yes, never print secrets, ask before installing anything, never change the repository or push, and stop only what it started. It ends by giving you the URL, the one-time admin password and the stop commands, and by saying what it did not verify.

You stay in control: the agent starts the tool and guides you, but you sign in, connect the cluster and create users yourself. This route has not been run end to end by an AI agent from a fresh machine; the Docker commands in it were run by hand.

## Connecting a cluster
Open **Connect**. Connecting replaces any existing connection and deletes its temporary credentials. **Disconnect** deletes them too.

Kubeconfig. Produce a self-contained file, then upload or paste it:
```bash
kubectl config view --raw --minify --flatten > kubeconfig.yaml
```
KubeShield lists every context and tells you which are usable. Contexts that use exec plugins (GKE/AKS), legacy auth-providers or file paths are marked *not usable* with the reason. Only the selected context is kept. Before the connection is accepted it checks version, authentication and reachability, and shows a precise error otherwise (`credentials expired`, `unreachable`, ...).

Minikube. `minikube start`, run the flatten command above, connect. To load deliberately insecure sample workloads into a *disposable* Minikube:
```bash
kubectl apply -f examples/vulnerable-workloads.yaml     # namespaces ks-lab (insecure) and ks-lab-safe (hardened)
kubectl delete -f examples/vulnerable-workloads.yaml    # clean up
```

GKE. On your computer: `gcloud auth login`, then start the agent (`python agent/kubeshield_agent.py`), put the printed token in `.env` as `KUBESHIELD_AGENT_TOKEN`, restart KubeShield. In the **Google Cloud (GKE)** tab the page shows whether the agent is reachable, `gcloud` is installed, and you are signed in, then lists clusters for a project (regional or zonal) or connects by name and location. Equivalent manual command: `gcloud container clusters get-credentials CLUSTER --region REGION --project PROJECT`. KubeShield does not call it; it obtains an access token instead.

AKS. `az login`, start the agent, same token step. The **Azure (AKS)** tab shows subscription state and lists clusters. Only Microsoft Entra ID-integrated clusters are supported.

Expired credentials. Cloud tokens are refreshed through the agent before they expire. If the agent or your CLI session is gone, API calls return `credentials_expired`, the UI sends you back to Connect with an explanation.

In a cluster. A Helm install connects by itself with the pod's service account, limited to its own namespace. If that connection drops, an administrator can reconnect on the **Connect** page. See [Deploy with Helm](#deploy-into-a-cluster-with-helm).

## Service map and monitoring
Both pages work for any connection, not only Helm installs. Pick a namespace at the top. A Helm install is fixed to its own.

**Service map** links Ingresses to Services and Services to workloads, and marks each workload as healthy, degraded, down or external. **Monitoring** shows one hour of CPU, memory, healthy pods and restarts, plus a table of pods with usage against limits. It needs metrics-server for CPU and memory. A Helm install samples in the background; other connections collect history while the page is open.

Viewers see these two pages only on a Helm install.

## Scanning
1. **Namespaces** lists every namespace with pod count, Pod Security level and age. Search, filter, select all/none or toggle each one. Defaults to all; your choice is remembered per cluster.
2. **Scan** → pick a profile: *Quick* (workloads, RBAC, network, secrets including recent logs, compliance), *Full* (everything including image CVEs), *Compliance* (only checks mapped to CIS/NSA/PSS), *Custom* (pick categories). Scan one namespace by including only that one.
3. Progress, current checks and Cancel are shown live. Checks run concurrently; one failing check never invalidates the others. A scan timeout (`KUBESHIELD_SCAN_TIMEOUT`, default 900 s) marks the remainder `Not assessed`.

Cluster-wide checks with a namespace subset: namespaced checks (workloads, services, network policies, secrets, ConfigMaps) cover only the selected namespaces. Cluster-scoped checks always run: nodes, ClusterRoles/Bindings, PersistentVolumes, StorageClasses, control plane. The UI states this on the Namespaces page.

### Credentials in logs
Two checks in the *secrets* category read recent container logs (Quick, Full, and Custom with *secrets*):

| Check | Severity | Finds |
| --- | --- | --- |
| `LOG-001` | Critical | Private key headers; AWS, GitHub, GitLab, Slack, Google, Stripe, OpenAI, Anthropic, SendGrid, npm and Azure storage keys |
| `LOG-002` | High (medium confidence) | Passwords, secrets and tokens written as `name=value`, `name: value`, JSON or XML; passwords in connection URLs and on `curl -u` / `mysql -p` command lines; `Authorization` headers, bearer tokens, JWTs, session cookies and signed-URL signatures |

A finding says what kind of credential, which workload, container and pod, and the line numbers. The value is never stored, shown or exported. Log text is scanned in memory and discarded.

What it reads: the newest `KUBESHIELD_LOG_LINES` lines (default 1000) of up to 3 pods per workload, init containers included, plus the previous instance of restarted containers; at most `KUBESHIELD_LOG_MAX_CONTAINERS` containers (default 200). If anything is denied, fails or is over the limit, a check with no findings is reported Not assessed, not passed.

Limits: detection is pattern matching, so it can miss credentials (unusual field names, bare random strings with no label, values split over lines, encoded blobs) and can raise false alarms. "Passed" means nothing recognised was found in the lines read, not that the logs are clean. Leaks older than the window, or in pods that no longer exist, are not seen.

Privacy: this needs the `get pods/log` permission, and each read appears in the cluster's audit log. To switch it off set `KUBESHIELD_LOG_LINES=0`, or leave `pods/log` out of the RBAC role.

### Understanding results
**Findings** shows a filterable table; click a row for: description, severity (Critical/High/Medium/Low/Informational), resource, namespace, evidence (secret values are always `[REDACTED]`), why it matters, potential impact, remediation text, YAML, commands, *operational impact* of the fix, standards, confidence, whether it was verified directly from the API object, and the assessment time. KubeShield never applies a fix.

| Status | Meaning |
| --- | --- |
| Passed | The check ran with complete data and found nothing. |
| Failed | At least one resource violates the check. |
| Not assessed | Could not be evaluated: missing permission, data unavailable (e.g. managed control plane), tool missing (Trivy), or incomplete data. |
| Error | The check crashed or the API returned an unexpected error. |
| Skipped | Excluded by the profile or by you. |

## Scoring methodology
Weights: critical 10, high 5, medium 3, low 1, informational 0. A check earns its weight only if it was assessed and passed. A check fails if any resource violates it.

`score = earned weight ÷ weight of all in-scope checks × 100`

Checks that were not assessed or errored earn nothing, so poor coverage lowers the score; it cannot hide behind it. The UI also shows `assessed_score` (earned ÷ assessed weight) for transparency, but the headline is always the stricter number, labelled "lower bound" when coverage is incomplete. `coverage` is the share of in-scope checks that were assessed. The score is a prioritisation aid, not a certification. Because failing needs only one resource, a single privileged pod fails the whole check; read the findings, not just the number.

## Assessment coverage and permissions
* **Scan → Permissions** probes what your identity may do (`kubectl auth can-i`). Denied cluster-wide does not mean denied everywhere: KubeShield retries namespace by namespace and records the gap.
* Partial data with no violations becomes `Not assessed` ("absence of issues cannot be confirmed"), partial data with violations stays `Failed` with a note that more may exist.
* **Coverage** page: every check with status and reason, the missing permissions, and a CIS/NSA-CISA/PSS mapping. Only mapped controls are listed; it is explicitly *not* a benchmark compliance claim.
* Managed clusters (GKE/AKS/EKS) hide API-server and etcd flags, so those checks are `Not assessed` there by design.

## RBAC permissions required
The Helm chart creates its own namespaced Role (see [What it can access](#what-it-can-access)). For every other connection, apply [`examples/readonly-rbac.yaml`](examples/readonly-rbac.yaml) for a least-privilege read-only identity: `get/list` on namespaces, nodes, pods, services, serviceaccounts, configmaps, persistentvolumes(+claims), secrets, roles/bindings (+cluster), networkpolicies, ingresses, storageclasses, validatingwebhookconfigurations, plus `get` on `/version` and `/readyz`. `nodes/proxy` (kubelet config checks) is optional and commented out because it is powerful.
The role also grants `get pods/log` for the [log checks](#credentials-in-logs); logs can hold sensitive data, so remove that rule if it is not acceptable.

Kubernetes RBAC cannot separate Secret metadata from values. KubeShield lists Secrets through a jsonpath that only emits namespace, name and type, so values never reach the process (tested). If you do not want to grant `list secrets`, remove it; SEC-004 becomes `Not assessed`.

## Configuration
All via environment variables (see [.env.example](.env.example)).

| Variable | Default | Purpose |
| --- | --- | --- |
| `KUBESHIELD_HOST` / `PORT` | `127.0.0.1` / `8080` | Listen address (the image sets `0.0.0.0`) |
| `KUBESHIELD_ALLOWED_HOSTS` | `localhost:PORT,127.0.0.1:PORT` | Accepted `Host` headers (DNS-rebinding defence) |
| `KUBESHIELD_PUBLIC_ORIGIN` | empty | `https://host` when served through a TLS reverse proxy: accepts that `Origin` and marks the session cookie `Secure`. Also add the host to `ALLOWED_HOSTS`. |
| `KUBESHIELD_DATA_DIR` / `DB` | `data` / `data/kubeshield.db` | Scan history. `DB=:memory:` disables persistence |
| `KUBESHIELD_HOST_CLI` | `agent` | `agent` or `direct` (app runs on the host with gcloud/az) |
| `KUBESHIELD_AGENT_URL` / `AGENT_TOKEN` | `http://127.0.0.1:7788` / empty | Host agent location and token |
| `KUBESHIELD_MIN_K8S_MINOR` | `1.34` | Oldest Kubernetes minor you accept (CL-001). Check kubernetes.io/releases and adjust. |
| `KUBESHIELD_TRUSTED_REGISTRIES` | empty | Comma list; enables IMG-003. Empty means that check is `Not assessed`. |
| `KUBESHIELD_LOG_LINES` | `1000` | Newest log lines read per container for LOG-001/002; `0` disables log scanning |
| `KUBESHIELD_LOG_MAX_CONTAINERS` | `200` | Most containers whose logs are read in one scan |
| `KUBESHIELD_MAX_IMAGES` | `25` | Max distinct images sent to Trivy per scan |
| `KUBESHIELD_SCAN_TIMEOUT` | `900` | Seconds before a scan stops starting new checks |
| `KUBESHIELD_KUBECTL_TIMEOUT` / `MAX_PARALLEL` | `30` / `4` | Per-request timeout and concurrent kubectl calls |
| `KUBESHIELD_IN_CLUSTER` | empty | `true` connects with the pod's service account and limits everything to its namespace (the chart sets it) |
| `KUBESHIELD_SCAN_ON_START` | empty | Scan profile to run at start when in a cluster |
| `KUBESHIELD_ADMIN_PASSWORD_FILE` | empty | File holding the first admin password, which is then never printed |
| `KUBESHIELD_METRICS_INTERVAL` | `15` | Seconds between CPU and memory samples in a cluster |
| `KUBESHIELD_KUBECTL` / `TRIVY` | `kubectl` / `trivy` | Binary names or paths |
| `TRIVY_USERNAME` / `TRIVY_PASSWORD` | empty | Private registry credentials for Trivy, sent only to registries in `KUBESHIELD_TRUSTED_REGISTRIES` (kept in `.env`, never committed) |

Image scanning uses `trivy image --image-src remote`: it reads the registry directly and does not pull images into a Docker daemon. KubeShield does not handle registry credentials itself.

## Security considerations
* Read-only enforced in code (`kube.py: Kube.guard`), covered by tests that try `delete`, `apply`, `patch`, `exec`, `create`, and Secret reads. Fixes are shown, never run.
* Credentials: kubeconfigs and tokens live in a 0700 temp directory and memory; deleted on disconnect, replacement, exit, SIGTERM; never stored in SQLite, returned by the API, or logged (log and error text pass through a redactor). Only the selected kubeconfig context is kept.
* Local web hardening: loopback bind by default, Host allow-list, same-origin `Origin` check and JSON content type on writes, HttpOnly SameSite=Strict session cookie, strict CSP without inline scripts, per-session rate limits, 2 MiB body cap, every UI string inserted with `textContent`.
* Accounts: salted PBKDF2 password hashes in SQLite, role checks on every request with default-deny for non-viewer routes, forced change of temporary passwords, sign-in throttling and immediate effect of account changes (see [Sign in, roles and users](#sign-in-roles-and-users)). There is no MFA, SSO or password-expiry policy, and all users share the one cluster connection an administrator makes. Do not expose the port over plain HTTP on a shared network.
* Container: non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, loopback-only publish. The Helm pod is also non-root with a read-only root filesystem and no capabilities, and is reachable only inside the cluster unless you enable Ingress.
* Cluster content is untrusted. Anyone who can run a pod controls its image name, settings and log lines. Image names are validated before Trivy sees them, registry passwords go only to trusted registries, pattern matching has time and size limits, and the UI renders everything as text.
* The server accepts at most 128 connections, 30 seconds to deliver a request, 4 KiB from anyone not signed in and 4 password checks at once. If you expose the UI, still put a proxy with its own limits in front.
* The Helm chart adds a NetworkPolicy that blocks other pods from the UI (`kubectl port-forward` still works). It needs a network plugin that enforces policies.
* Some things are left to you. Whoever can read the server log (or, with Helm, the Secret) can read the first admin password, so sign in and change it straight away. With `persistence.enabled=false`, accounts are recreated from that Secret at every restart. The database and exported reports are not encrypted.
* The scanned data is sensitive. Findings include resource names and evidence strings. The history database in `data/` and exported reports should be handled accordingly.
* Report vulnerabilities privately to the repository owner.

## Troubleshooting
| Symptom | Fix |
| --- | --- |
| I cannot find the admin password | Look at the top of `docker compose logs kubeshield` (it is printed only on the very first start). If it is gone, run `docker compose exec kubeshield python -m kubeshield reset-admin`. |
| `Too many failed attempts` | Wait about 5 minutes. Behind a proxy or Docker, all users can share one address. |
| A user says they are signed out / see "forbidden" | Sessions end when their account is disabled, their password changes, or after 12 idle hours. Viewers get "forbidden" on anything outside the reports by design. |
| `Host header not allowed` | Open the URL that appears in `KUBESHIELD_ALLOWED_HOSTS` (default `localhost:8080` or `127.0.0.1:8080`). |
| Context is "not usable" | Exec-plugin contexts need the GKE/AKS tab; file-path contexts need `--flatten`. |
| `Could not reach the cluster` | Check VPN, authorized networks, private endpoint (private clusters are only reachable from inside the network). Docker Desktop may need the cluster reachable from the VM. |
| Agent not reachable | Start `python agent/kubeshield_agent.py`; Linux Docker needs `--bind 172.17.0.1`; verify `KUBESHIELD_AGENT_URL`. |
| `The agent rejected the token` | Copy the token the agent printed at its latest start into `.env` and restart KubeShield. |
| Many "Not assessed" | Open **Coverage**; apply the read-only RBAC or accept that managed clusters hide control-plane flags. |
| CVE checks "Not assessed" | Install Trivy (bundled in Docker). Private images need `TRIVY_USERNAME/PASSWORD` and their registry in `KUBESHIELD_TRUSTED_REGISTRIES`. |
| Docker build/pull fails with `x509: certificate signed by unknown authority` | Your network intercepts TLS. Add your corporate CA to the Docker VM's trust store (this happened on the dev machine until the network changed). |
| Pod shows `ImagePullBackOff` | Check `image.repository` and `image.tag`, and add a pull secret for a private registry. |
| Pod shows `exec format error` | The image was built for the wrong CPU type. Rebuild with `--platform`. |
| Pod stays `Pending` | Run `kubectl describe pod`. Usually the volume has no StorageClass. |
| `helm install` says you are attempting to grant permissions you do not hold | Ask a namespace admin to install it. |
| Tests fail on Windows/macOS about `openssl` | `tests/fake_apiserver.py` needs `openssl` on PATH; those tests skip without `kubectl` only. |

## Known limitations
* The cluster install has only been tested on a local Minikube cluster. Real GKE/AKS connections, Linux Docker and Windows are untested (see Testing status). Treat first use as a trial.
* One active cluster connection shared by all users; accounts have two fixed roles and no MFA/SSO; no scheduled scans (an in-cluster install scans at start only), no PDF export (use the printable HTML report and "Save as PDF"), no multi-cluster dashboards. Compare works across scans of one cluster.
* Deprecated-API detection, audit-policy content review, admission-webhook policy content, image signature verification and SELinux/AppArmor/sysctl checks are not implemented. IMG-004 reports "Not assessed" with what it can see.
* Control-plane flags are only visible on self-managed clusters (kubeadm, Minikube); managed clusters need provider APIs that are out of scope.
* Check IDs map to CIS Kubernetes Benchmark control numbers by best effort; numbering differs between benchmark versions. Verify against the version you audit with.
* Findings per check are capped at 200 (the count is reported). Pod listing in the UI fetches the namespace list in one chunked call.
* The built-in Kubernetes support window (`KUBESHIELD_MIN_K8S_MINOR`) is a setting you must keep current.
* Credential detection in logs is heuristic and limited to a recent window (see [Credentials in logs](#credentials-in-logs)). It has been tested with made-up log lines, a fake API server and sample pods on Minikube, not against real application logs.
* Heuristic checks (SEC-001/003, RB-010, RB-011, NET-005, COMP-002, ST-003...) are labelled `confidence: medium` and `verified: false` and can produce false positives.

## Development and contributing
```bash
python3 -m unittest discover -s tests -t . -v      # 144 tests, standard library only
node --check web/app.js && node --check web/views.js   # syntax check; there is no JS build
helm lint deploy/helm/kubeshield
```
* Add a check: create a function with `@check(...)` in `kubeshield/scanners/<category>.py`. Declare the resources it reads in `needs`, `yield Violation(...)`, raise `NotAssessed(reason)` when you cannot tell. Include a `Fix` with text, YAML, commands and operational impact. Add a test in `tests/test_engine.py` that asserts the finding appears on the demo data.
* Rules: never run a non-read kubectl verb; never read Secret values; never print values (evidence strings are redacted but do not rely on it); every new API surface needs a test in `tests/test_server.py`.
* Layout: `kubeshield/` backend, `web/` UI, `agent/` host agent, `tests/`, `examples/`, `docs/`.

## Testing status
Executed on macOS (Python 3.9 and 3.12, kubectl 1.3x, Chrome headless) during development:
* 144 unit and integration tests pass. For log scanning: every supported key format, over 100 harmless lines that must not be flagged, no value in findings, report or database, denied/partial/over-limit behaviour, cancel, hostile input, and real `kubectl` reading logs from the fake API server (GET only, non-UTF-8 bytes included). The detection rules were tuned on lines written during development, so expect misses and false alarms on real logs. They cover the read-only guard, Secret-value protection, kubeconfig validation and credential cleanup, host-CLI argument validation and the agent API, the scan engine (permission-denied, partial data, crashing checks, cancellation, concurrency), scoring, standards mapping, and the HTTP API's session, Host and Origin handling, plus accounts: password hashing, the first-run admin, forced password change, role enforcement on every admin route (a viewer is refused each one), what viewers are not shown, sign-in throttling, session rotation, and immediate effect of disable/role/password changes.
* Live kubectl path against a fake Kubernetes API server (`tests/fake_apiserver.py`, TLS, bearer token): the real kubectl wrapper produces the same findings as the demo scan, sends only GET and access-review POST requests, drops a canary Secret value, falls back per namespace on cluster-wide denial and reports expired tokens. This is *not* a conformance test of Kubernetes.
* Sign-in and roles in a real browser (headless Chrome driven over its debugging protocol, throwaway server on macOS): wrong password, the first-run admin password, forced password change, creating a viewer with a one-time temporary password, the viewer's reduced navigation, redirect of `#/connect` and `#/users` for a viewer, and `403` for a viewer's direct API calls. Not tried: Firefox/Safari, screen readers, a real TLS proxy.
* UI: headless Chrome screenshots of overview, namespaces, scan, findings and coverage in light and dark themes and at a mobile width were inspected. There are no automated browser tests; form flows, keyboard navigation, theme persistence and screen-reader behaviour were not exercised end to end.

Docker (Colima on macOS, Docker 29): `docker build` succeeded (kubectl and Trivy checksums verified); `docker compose up -d` runs it healthy as UID 10001 with a read-only root filesystem and loopback-only publish; kubectl v1.37.4 and Trivy 0.76.0 are present; a full demo scan through the published port completes; scan history survives `docker compose restart` (volume); from inside the container the host agent answers at `host.docker.internal:7788` (401 for a wrong token, status for the right one, using the host's real `gcloud`).

Helm on Minikube (Kubernetes 1.37, arm64): install, upgrade (password kept) and uninstall; the service account is refused Secrets, writes, nodes and other namespaces; the automatic scan, log credential detection, report, service map and metrics against sample workloads; viewer restrictions; behaviour without metrics-server; a second install with its own Secret, no volume and Secret metadata on; headless Chrome screenshots of the new pages in both themes and at a mobile width. Ingress was only rendered, not served.

Security review: each weakness found (parallel and flushable sign-in throttling, lockout of the admin by a stranger, registry passwords sent to any registry, pathological log and ConfigMap patterns, stalled connections) was reproduced, fixed and covered in `tests/test_hardening.py`. The hardened image ran a real CVE scan under the Compose restrictions. On Minikube with Calico the NetworkPolicy blocked another pod while port-forward worked, an upgrade from the previous chart kept the password, and hostile pods did not stall a scan. This was a review by the author's assistant, not an independent penetration test.

Not executed: any managed or production cluster, listing or connecting to real GKE/AKS clusters (only agent reachability and local sign-in status were checked), Azure CLI (not installed), Linux Docker Engine and Windows.
