# KubeShield

Read-only Kubernetes security assessment with a web UI. Connect a cluster (kubeconfig, GKE or AKS), pick namespaces,
run 69 checks across 9 categories, and get findings with evidence, impact and copy-paste remediation.
KubeShield never changes your cluster, and it will not call a cluster "secure" when it could not look.

> **Status:** v1.0. Tested on macOS: unit/integration tests, a fake API server, and the Docker image with Compose (demo mode and host agent).
> Minikube/real clusters, real GKE/AKS sign-in and Linux/Windows have **not** been exercised. See [Testing status](#testing-status).

## Contents
[Features](#features) · [Architecture](#architecture) · [Quick start](#quick-start) · [Connecting](#connecting-a-cluster) ·
[Scanning](#scanning) · [Scoring](#scoring-methodology) · [Coverage and permissions](#assessment-coverage-and-permissions) ·
[RBAC](#rbac-permissions-required) · [Configuration](#configuration) · [Security](#security-considerations) ·
[Troubleshooting](#troubleshooting) · [Limitations](#known-limitations) · [Contributing](#development-and-contributing) · [Testing status](#testing-status)

## Features
* **Three connection methods:** kubeconfig (with per-context validation), Google Cloud CLI (GKE), Azure CLI (AKS), plus a labelled **demo mode**.
* **Secure host CLI integration** for Docker users: a small allow-listed host agent hands out short-lived tokens. No home directory or Docker socket mounts. See [docs/host-agent.md](docs/host-agent.md).
* **Discovery:** cluster version, provider, node readiness, control-plane readiness, namespaces with pod counts, searchable and paginated pod lists.
* **69 checks:** cluster/control plane, RBAC, workload and pod security, network, container images (with optional Trivy CVE scanning), secrets and ConfigMaps, nodes/kubelet, storage, Pod Security Admission. Mapped to CIS, NSA/CISA and Pod Security Standards identifiers where a mapping exists.
* **Honest results:** every check ends as `Passed`, `Failed`, `Not assessed`, `Error` or `Skipped`. Permission-denied is never "passed".
* **Coverage-aware score** with a visible formula; per-finding evidence, why it matters, impact, confidence, fix YAML/commands and **operational impact** of the fix.
* **History:** scans are stored (SQLite), compared, exported as JSON or a printable HTML report.
* **UI:** light/dark themes (OS default, persisted), palette `#DE7272 #FFCA88 #FFF6A9 #B4E4D6`, keyboard and screen-reader friendly, responsive.
* **Read-only by construction:** the kubectl wrapper only runs `get`, `version` and `auth can-i`, and refuses to read Secret contents.

## Architecture
```
 Browser (vanilla JS, no build)
    │  HTTP+JSON, same-origin, session cookie, Host/Origin checks
 ┌──▼───────────────────────────── KubeShield server (Python stdlib) ───────────────────────────┐
 │ server.py   API, static files, rate limits          store.py   SQLite scan history           │
 │ engine.py   background scans, scoring               standards.py  CIS / NSA / PSS mapping    │
 │ scanners/   cluster rbac workload network images secrets nodes storage compliance (69 checks)│
 │ kube.py     read-only kubectl wrapper + per-scan Snapshot cache + RBAC-aware fallback        │
 │ connections.py  kubeconfig / cloud / demo lifecycle, temp-credential cleanup                 │
 └───────┬───────────────────────────────────────────────┬──────────────────────────────────────┘
         │ kubectl (read-only)                           │ HTTP + bearer token (GKE/AKS only)
   Kubernetes API server                          Host agent ──► gcloud / az  (your login)
```
Key decisions (all justified in the code comments):
* **Standard library only, no frontend build.** `git clone` and run; nothing to `pip install` or `npm install`. The cost is a hand-written UI and HTTP layer.
* **kubectl instead of a client library.** Honours your auth setup, is already trusted by operators, and keeps the read-only guard in one place.
* **Checks are plain functions in a registry** (`registry.py`). A check yields violations; the engine turns "no data" into `Not assessed`, never into `Passed`.
* **One shared snapshot per scan.** Each resource type is fetched once, even though dozens of checks use it, with a concurrency cap (`KUBESHIELD_MAX_PARALLEL`, default 4), retries on transient errors and chunked listing.
* **Single-operator model.** One active cluster connection per server process. Not multi-tenant.

## Quick start

### Try the demo (no cluster, no Docker)
Needs Python 3.9+. `kubectl` is only needed for real clusters.
```bash
git clone <your-repo-url> kubeshield && cd kubeshield
python3 -m kubeshield          # Windows: py -m kubeshield
# open http://127.0.0.1:8080  ->  Connect -> Demo -> Start demo -> Scan
```

### Docker (recommended for real clusters)
```bash
cp .env.example .env
docker compose up --build
# open http://localhost:8080
```
The image bundles `kubectl` and Trivy (checksums verified at build time). Port 8080 is published on loopback only. Build without Trivy: `docker compose build --build-arg INSTALL_TRIVY=false`.
Scan results persist in the `kubeshield-data` volume.

### Prerequisites by OS
| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Docker route | Docker Desktop or Colima | Docker Engine + Compose plugin | Docker Desktop (WSL2) |
| Local route | `python3` (3.9+), `kubectl` | same | Python from python.org, `kubectl.exe` on PATH |
| GKE/AKS | `gcloud` / `az` on the host + the agent | same | same (`py agent\kubeshield_agent.py`) |

## Connecting a cluster
Open **Connect**. Connecting replaces any existing connection and deletes its temporary credentials. **Disconnect** deletes them too.

**Kubeconfig.** Produce a self-contained file, then upload or paste it:
```bash
kubectl config view --raw --minify --flatten > kubeconfig.yaml
```
KubeShield lists every context and tells you which are usable. Contexts that use exec plugins (GKE/AKS), legacy auth-providers or file paths are marked *not usable* with the reason. Only the selected context is kept. Before the connection is accepted it checks version, authentication and reachability, and shows a precise error otherwise (`credentials expired`, `unreachable`, ...).

**Minikube.** `minikube start`, run the flatten command above, connect. To load deliberately insecure sample workloads into a *disposable* Minikube:
```bash
kubectl apply -f examples/vulnerable-workloads.yaml     # namespaces ks-lab (insecure) and ks-lab-safe (hardened)
kubectl delete -f examples/vulnerable-workloads.yaml    # clean up
```

**GKE.** On your computer: `gcloud auth login`, then start the agent (`python agent/kubeshield_agent.py`), put the printed token in `.env` as `KUBESHIELD_AGENT_TOKEN`, restart KubeShield. In the **Google Cloud (GKE)** tab the page shows whether the agent is reachable, `gcloud` is installed, and you are signed in, then lists clusters for a project (regional or zonal) or connects by name and location. Equivalent manual command: `gcloud container clusters get-credentials CLUSTER --region REGION --project PROJECT`. KubeShield does not call it; it obtains an access token instead.

**AKS.** `az login`, start the agent, same token step. The **Azure (AKS)** tab shows subscription state and lists clusters. Only Microsoft Entra ID-integrated clusters are supported.

**Expired credentials.** Cloud tokens are refreshed through the agent before they expire. If the agent or your CLI session is gone, API calls return `credentials_expired`, the UI sends you back to Connect with an explanation.

## Scanning
1. **Namespaces** lists every namespace with pod count, Pod Security level and age. Search, filter, select all/none or toggle each one. Defaults to all; your choice is remembered per cluster.
2. **Scan** → pick a profile: *Quick* (workloads, RBAC, network, secrets, compliance), *Full* (everything including image CVEs), *Compliance* (only checks mapped to CIS/NSA/PSS), *Custom* (pick categories). Scan one namespace by including only that one.
3. Progress, current checks and **Cancel** are shown live. Checks run concurrently; one failing check never invalidates the others. A scan timeout (`KUBESHIELD_SCAN_TIMEOUT`, default 900 s) marks the remainder `Not assessed`.

**Cluster-wide checks with a namespace subset:** namespaced checks (workloads, services, network policies, secrets, ConfigMaps) cover only the selected namespaces. Cluster-scoped checks always run: nodes, ClusterRoles/Bindings, PersistentVolumes, StorageClasses, control plane. The UI states this on the Namespaces page.

### Understanding results
**Findings** shows a filterable table; click a row for: description, severity (Critical/High/Medium/Low/Informational), resource, namespace, evidence (secret values are always `[REDACTED]`), why it matters, potential impact, remediation text, YAML, commands, *operational impact* of the fix, standards, confidence, whether it was verified directly from the API object, and the assessment time. KubeShield **never applies** a fix.

| Status | Meaning |
| --- | --- |
| Passed | The check ran with complete data and found nothing. |
| Failed | At least one resource violates the check. |
| Not assessed | Could not be evaluated: missing permission, data unavailable (e.g. managed control plane), tool missing (Trivy), or incomplete data. |
| Error | The check crashed or the API returned an unexpected error. |
| Skipped | Excluded by the profile or by you. |

## Scoring methodology
Weights: critical 10, high 5, medium 3, low 1, informational 0. A check earns its weight only if it was **assessed and passed**. A check fails if **any** resource violates it.

`score = earned weight ÷ weight of all in-scope checks × 100`

Checks that were not assessed or errored earn nothing, so **poor coverage lowers the score; it cannot hide behind it**. The UI also shows `assessed_score` (earned ÷ assessed weight) for transparency, but the headline is always the stricter number, labelled "lower bound" when coverage is incomplete. `coverage` is the share of in-scope checks that were assessed. The score is a prioritisation aid, not a certification. Because failing needs only one resource, a single privileged pod fails the whole check; read the findings, not just the number.

## Assessment coverage and permissions
* **Scan → Permissions** probes what your identity may do (`kubectl auth can-i`). Denied cluster-wide does not mean denied everywhere: KubeShield retries namespace by namespace and records the gap.
* Partial data with no violations becomes `Not assessed` ("absence of issues cannot be confirmed"), partial data with violations stays `Failed` with a note that more may exist.
* **Coverage** page: every check with status and reason, the missing permissions, and a CIS/NSA-CISA/PSS mapping. Only mapped controls are listed; it is explicitly *not* a benchmark compliance claim.
* Managed clusters (GKE/AKS/EKS) hide API-server and etcd flags, so those checks are `Not assessed` there by design.

## RBAC permissions required
Apply [`examples/readonly-rbac.yaml`](examples/readonly-rbac.yaml) for a least-privilege read-only identity: `get/list` on namespaces, nodes, pods, services, serviceaccounts, configmaps, persistentvolumes(+claims), secrets, roles/bindings (+cluster), networkpolicies, ingresses, storageclasses, validatingwebhookconfigurations, plus `get` on `/version` and `/readyz`. `nodes/proxy` (kubelet config checks) is optional and commented out because it is powerful.
Kubernetes RBAC cannot separate Secret metadata from values. KubeShield lists Secrets through a jsonpath that only emits namespace, name and type, so values never reach the process (tested). If you do not want to grant `list secrets`, remove it; SEC-004 becomes `Not assessed`.

## Configuration
All via environment variables (see [.env.example](.env.example)).

| Variable | Default | Purpose |
| --- | --- | --- |
| `KUBESHIELD_HOST` / `PORT` | `127.0.0.1` / `8080` | Listen address (the image sets `0.0.0.0`) |
| `KUBESHIELD_ALLOWED_HOSTS` | `localhost:PORT,127.0.0.1:PORT` | Accepted `Host` headers (DNS-rebinding defence) |
| `KUBESHIELD_ACCESS_TOKEN` | empty | If set, the UI/API require this token. **Set it if you expose the port beyond localhost.** |
| `KUBESHIELD_DATA_DIR` / `DB` | `data` / `data/kubeshield.db` | Scan history. `DB=:memory:` disables persistence |
| `KUBESHIELD_HOST_CLI` | `agent` | `agent` or `direct` (app runs on the host with gcloud/az) |
| `KUBESHIELD_AGENT_URL` / `AGENT_TOKEN` | `http://127.0.0.1:7788` / empty | Host agent location and token |
| `KUBESHIELD_MIN_K8S_MINOR` | `1.34` | Oldest Kubernetes minor you accept (CL-001). Check kubernetes.io/releases and adjust. |
| `KUBESHIELD_TRUSTED_REGISTRIES` | empty | Comma list; enables IMG-003. Empty means that check is `Not assessed`. |
| `KUBESHIELD_MAX_IMAGES` | `25` | Max distinct images sent to Trivy per scan |
| `KUBESHIELD_SCAN_TIMEOUT` | `900` | Seconds before a scan stops starting new checks |
| `KUBESHIELD_KUBECTL_TIMEOUT` / `MAX_PARALLEL` | `30` / `4` | Per-request timeout and concurrent kubectl calls |
| `KUBESHIELD_KUBECTL` / `TRIVY` | `kubectl` / `trivy` | Binary names or paths |
| `TRIVY_USERNAME` / `TRIVY_PASSWORD` | empty | Private registry credentials for Trivy (kept in `.env`, never committed) |

Image scanning uses `trivy image --image-src remote`: it reads the registry directly and does not pull images into a Docker daemon. KubeShield does not handle registry credentials itself.

## Security considerations
* **Read-only enforced in code** (`kube.py: Kube.guard`), covered by tests that try `delete`, `apply`, `patch`, `exec`, `create`, and Secret reads. Fixes are shown, never run.
* **Credentials:** kubeconfigs and tokens live in a 0700 temp directory and memory; deleted on disconnect, replacement, exit, SIGTERM; never stored in SQLite, returned by the API, or logged (log and error text pass through a redactor). Only the selected kubeconfig context is kept.
* **Local web hardening:** loopback bind by default, Host allow-list, same-origin `Origin` check and JSON content type on writes, HttpOnly SameSite=Strict session cookie, strict CSP without inline scripts, per-session rate limits, 2 MiB body cap, every UI string inserted with `textContent`.
* **`KUBESHIELD_ACCESS_TOKEN` is not user management.** There is one shared token and one active connection per server. Do not put this on a shared network without TLS in front of it.
* **Container:** non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, loopback-only publish.
* **The scanned data is sensitive.** Findings include resource names and evidence strings. The history database in `data/` and exported reports should be handled accordingly.
* Report vulnerabilities privately to the repository owner.

## Troubleshooting
| Symptom | Fix |
| --- | --- |
| `Host header not allowed` | Open the URL that appears in `KUBESHIELD_ALLOWED_HOSTS` (default `localhost:8080` or `127.0.0.1:8080`). |
| Context is "not usable" | Exec-plugin contexts need the GKE/AKS tab; file-path contexts need `--flatten`. |
| `Could not reach the cluster` | Check VPN, authorized networks, private endpoint (private clusters are only reachable from inside the network). Docker Desktop may need the cluster reachable from the VM. |
| Agent not reachable | Start `python agent/kubeshield_agent.py`; Linux Docker needs `--bind 172.17.0.1`; verify `KUBESHIELD_AGENT_URL`. |
| `The agent rejected the token` | Copy the token the agent printed at its latest start into `.env` and restart KubeShield. |
| Many "Not assessed" | Open **Coverage**; apply the read-only RBAC or accept that managed clusters hide control-plane flags. |
| CVE checks "Not assessed" | Install Trivy (bundled in Docker). Private images need `TRIVY_USERNAME/PASSWORD`. |
| Docker build/pull fails with `x509: certificate signed by unknown authority` | Your network intercepts TLS. Add your corporate CA to the Docker VM's trust store (this happened on the dev machine until the network changed). |
| Tests fail on Windows/macOS about `openssl` | `tests/fake_apiserver.py` needs `openssl` on PATH; those tests skip without `kubectl` only. |

## Known limitations
* Not tested against a real cluster, a real GKE/AKS connection, Linux Docker or Windows yet (see Testing status). Treat first use as a trial.
* Single operator, single active connection; no user accounts, no scheduled scans, no PDF export (use the printable HTML report and "Save as PDF"), no multi-cluster dashboards. Compare works across scans of one cluster.
* Deprecated-API detection, audit-policy content review, admission-webhook policy content, image signature verification and SELinux/AppArmor/sysctl checks are **not** implemented. IMG-004 reports "Not assessed" with what it can see.
* Control-plane flags are only visible on self-managed clusters (kubeadm, Minikube); managed clusters need provider APIs that are out of scope.
* Check IDs map to CIS Kubernetes Benchmark control numbers by best effort; numbering differs between benchmark versions. Verify against the version you audit with.
* Findings per check are capped at 200 (the count is reported). Pod listing in the UI fetches the namespace list in one chunked call.
* The built-in Kubernetes support window (`KUBESHIELD_MIN_K8S_MINOR`) is a setting you must keep current.
* Heuristic checks (SEC-001/003, RB-010, RB-011, NET-005, COMP-002, ST-003...) are labelled `confidence: medium` and `verified: false` and can produce false positives.

## Development and contributing
```bash
python3 -m unittest discover -s tests -t . -v      # 72 tests, standard library only
node --check web/app.js                            # syntax check; there is no JS build
```
* Add a check: create a function with `@check(...)` in `kubeshield/scanners/<category>.py`. Declare the resources it reads in `needs`, `yield Violation(...)`, raise `NotAssessed(reason)` when you cannot tell. Include a `Fix` with text, YAML, commands and operational impact. Add a test in `tests/test_engine.py` that asserts the finding appears on the demo data.
* Rules: never run a non-read kubectl verb; never read Secret values; never print values (evidence strings are redacted but do not rely on it); every new API surface needs a test in `tests/test_server.py`.
* Layout: `kubeshield/` backend, `web/` UI, `agent/` host agent, `tests/`, `examples/`, `docs/`.

## Testing status
Executed on macOS (Python 3.9 and 3.12, kubectl 1.3x, Chrome headless) during development:
* **72 unit and integration tests pass.** They cover the read-only guard, Secret-value protection, kubeconfig validation and credential cleanup, host-CLI argument validation and the agent API, the scan engine (permission-denied, partial data, crashing checks, cancellation, concurrency), scoring, standards mapping, and the HTTP API's session, Host, Origin and token handling.
* **Live kubectl path against a fake Kubernetes API server** (`tests/fake_apiserver.py`, TLS, bearer token): the real kubectl wrapper produces the same findings as the demo scan, sends only GET and access-review POST requests, drops a canary Secret value, falls back per namespace on cluster-wide denial and reports expired tokens. This is *not* a conformance test of Kubernetes.
* **UI:** headless Chrome screenshots of overview, namespaces, scan, findings and coverage in light and dark themes and at a mobile width were inspected. There are no automated browser tests; form flows, keyboard navigation, theme persistence and screen-reader behaviour were not exercised end to end.

**Docker (Colima on macOS, Docker 29):** `docker build` succeeded (kubectl and Trivy checksums verified); `docker compose up -d` runs it healthy as UID 10001 with a read-only root filesystem and loopback-only publish; kubectl v1.37.4 and Trivy 0.76.0 are present; a full demo scan through the published port completes; scan history survives `docker compose restart` (volume); from inside the container the host agent answers at `host.docker.internal:7788` (401 for a wrong token, status for the right one, using the host's real `gcloud`).

**Not executed:** Minikube or any real cluster (so the live path has only been tested against the fake API server), listing or connecting to real GKE/AKS clusters (only agent reachability and local sign-in status were checked), Azure CLI (not installed), Trivy scans of real images (disabled in demo mode; only its output parser is tested), Linux Docker Engine and Windows.
