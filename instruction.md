# KubeShield: instructions for an AI agent

You are an AI coding agent. A person has asked you to install and run KubeShield, either on their own computer or as a pod in their Kubernetes cluster. KubeShield is a read-only Kubernetes security assessment tool with a web UI (Python, no build step; Docker image available).

First find out which of the two they want. On their computer, follow sections 1 to 7. In a cluster, follow sections 1, 8 and 9.

Your job: get it running, tell the person how to sign in, and help them connect a cluster and run a scan. Follow this file top to bottom. Do not skip the ground rules or the questions.

Repository: `https://github.com/zamar99/kube-shield` (use another URL if the person gives you one).

## 1. Ground rules (never break these)

1. Read-only toward clusters. Do not run `kubectl apply`, `create`, `delete`, `patch`, `edit`, `exec`, `scale`, `rollout`, `drain`, `cordon` or anything else that changes a cluster. You may run `kubectl get`, `kubectl version` and `kubectl auth can-i` only if you need to diagnose something, and only against a cluster the person has named. The one exception is the cluster install in section 8, after they approve each command.
2. Never use the person's default kubeconfig (`~/.kube/config`) or any cluster without being told which one. Many people have production contexts in the default file. Ask which cluster, then use only that one (see 5.2).
3. Production clusters need explicit confirmation. If the cluster name or context contains `prod`, `production`, `live` or similar, or the person says it is production, stop and ask: "This looks like production. Do you have permission to scan it, and do you want to continue?" Suggest starting with a non-production cluster. Scanning is read-only but still lists resources and can generate load.
4. Secrets stay secret. Never print, log, commit or write to a file: kubeconfig contents, tokens, cloud credentials, `.env` values, or passwords. The one exception is the KubeShield first-run admin password, which you show to the person once (step 4) because they need it to sign in. Do not store it. For a cluster install, do not read it at all (section 8).
5. Do not change the repository. Do not edit its code, commit, or push. Creating `.env` from `.env.example` is allowed.
6. Ask before installing anything (Homebrew packages, Docker, Colima, Python, kubectl, gcloud, az) and before anything destructive (`docker compose down -v`, `reset-admin`, deleting files). Show the command and wait for a yes.
7. Do not weaken security. Do not disable TLS verification (`curl -k`, `GIT_SSL_NO_VERIFY`, insecure registries), do not publish the port on `0.0.0.0`, do not mount the Docker socket or the home directory into the container, do not put cloud tokens into the web UI.
8. Stop only what you started. Remember the process ids / compose project you created.
9. Report honestly. If a step fails, show the error and say so. Never say something works unless you observed it working. Say what you did not verify.

## 2. Ask the person first (local run)

Look at the machine before asking (step 3 commands) so you only ask what you cannot find out. Ask in one message, numbered, with a recommended default:

1. How to run it? Docker (recommended, isolated, bundles kubectl and Trivy) or directly with Python on this machine. *Default: Docker if `docker info` works, otherwise Python.*
2. What to scan?
   - Demo: fictional sample cluster, no cluster needed. Good first check.
   - A cluster from a kubeconfig file: ask for the file path, or which context name to use. Do not guess.
   - GKE (Google Cloud) or AKS (Azure): needs `gcloud` / `az` signed in on this computer, plus a small helper ("host agent") that you start. Note: AKS clusters that use *local accounts* (no Microsoft Entra ID) are not supported through the AKS tab. Use the kubeconfig route for those.
3. If it is a real cluster: is it production, and are you allowed to scan it? (rule 3)
4. **Scan depth.** *Quick* covers workloads, RBAC, network and secrets, usually in under a minute. *Full* adds image CVEs through Trivy, and the first Full scan downloads a vulnerability database, which can take several minutes. *Default: Quick.* Both read recent container logs to find leaked credentials (values are not stored). Tell the person, and if they object set `KUBESHIELD_LOG_LINES=0` before starting.
5. Should anyone else get access? If yes, they will be created as read-only "viewer" users in the **Users** page after sign-in (you do not create users for them).

Do not ask things you can check yourself (OS, whether Docker is running, whether port 8080 is free).

## 3. Check the machine

Run these and read the results. They change nothing.

```bash
uname -s                        # Darwin = macOS, Linux, or MINGW/MSYS = Windows (use WSL2 or Docker Desktop)
git --version
docker --version && docker compose version && docker info > /dev/null 2>&1 && echo "docker daemon OK"
python3 --version               # needs 3.9 or newer for the direct route
kubectl version --client        # direct route with a real cluster only
lsof -nP -iTCP:8080 -sTCP:LISTEN   # empty output = port 8080 is free (Linux: ss -ltn 'sport = :8080')
```

If something is missing, tell the person what is needed and the install command, and wait for approval:

- macOS without a Docker daemon: `brew install colima docker docker-compose` then `colima start`. (Docker Desktop also works.)
- Port 8080 busy: ask whether to stop what uses it or to use another port (`KUBESHIELD_PORT` in `.env` for Docker; the allowed Host list then needs that port too, see `.env.example`).

## 4. Get the code and start it

```bash
git clone https://github.com/zamar99/kube-shield.git
cd kube-shield
```

If the person already has it cloned, use that folder and do not pull or modify it.

### Docker route

```bash
[ -f .env ] || cp .env.example .env     # keep the defaults; do not add tokens here
docker compose up --build -d
docker compose ps                        # wait until the service shows "healthy" (can take 30 s)
```

Find the first-run administrator password:

```bash
docker compose logs kubeshield | grep -A4 "first-run"
```

It prints a framed block with `Username: admin` and `Password: xxxx-xxxx-xxxx-xxxx`. It is shown only on the very first start of a fresh data volume. If the block is not there (the volume already had users), ask permission to run:

```bash
docker compose exec kubeshield python -m kubeshield reset-admin
```

That prints a new temporary admin password to the terminal and invalidates the old one.

### Direct (Python) route

```bash
# Run in the background and keep the output so you can read the first-run password. Remember the PID so you can stop it.
mkdir -p "$HOME/.kubeshield-run"
nohup python3 -m kubeshield > "$HOME/.kubeshield-run/server.log" 2>&1 &
echo $! > "$HOME/.kubeshield-run/server.pid"
sleep 2 && grep -A4 "first-run" "$HOME/.kubeshield-run/server.log"
```

For the GKE/AKS tabs in the direct route, start it as `KUBESHIELD_HOST_CLI=direct python3 -m kubeshield` instead (the app then calls `gcloud`/`az` itself; no agent needed). The app does not read `.env`; only Docker Compose does.

### Check it is up

```bash
curl -s -o /dev/null -w "%{http_code}\n" -H "Host: localhost:8080" http://127.0.0.1:8080/    # expect 200
```

Tell the person: open http://localhost:8080, sign in as `admin` with the password you found, and choose a new password when asked. Show the password to them once, in your reply, and do not repeat or save it.

## 5. Connect a cluster and scan

The person does this in the browser while you guide. Do not drive the API yourself to connect to a real cluster.

### 5.1 Demo
**Connect → Demo → Start demo**, then **Scan → Quick → Run scan**. Everything is labelled DEMO and is fictional.

### 5.2 A cluster from a kubeconfig file
Create a private single-context copy so KubeShield only ever sees the one cluster the person chose. Run this only after they named the context and confirmed (rules 2 and 3):

```bash
kubectl config view --minify --flatten --context "<CONTEXT>" > "$HOME/kubeshield-kubeconfig.yaml"
chmod 600 "$HOME/kubeshield-kubeconfig.yaml"
```

(Do not `cat` the file.) In the UI: **Connect → Kubeconfig**, choose that file, **Check kubeconfig**, then **Connect**. For AKS with local accounts the equivalent export is `az aks get-credentials -g <resource-group> -n <cluster> --file "$HOME/kubeshield-kubeconfig.yaml"`.

### 5.3 GKE or AKS through the host agent (Docker route only)
1. The person signs in on this computer: `gcloud auth login` or `az login` (you cannot do this for them).
2. Generate a token and keep it out of chat output: `openssl rand -hex 24`. Put it in `.env` as `KUBESHIELD_AGENT_TOKEN=...` (edit the file; do not echo the value).
3. Start the agent in the background and remember its PID: `KUBESHIELD_AGENT_TOKEN=<token> python3 agent/kubeshield_agent.py` (on Linux Docker Engine add `--bind 172.17.0.1`; never use `0.0.0.0`, which offers cluster access to the whole network). Details: `docs/host-agent.md`.
4. `docker compose up -d --force-recreate` (a plain restart does not re-read `.env`).
5. UI: **Connect → Google Cloud (GKE)** or **Azure (AKS)** → pick the cluster → **Connect**.

### 5.4 Scan
**Scan →** profile (Quick by default) **→ Run scan**. Then **Overview**, **Findings** (each has evidence, impact and a fix) and **Coverage** (what could *not* be assessed and why). A low coverage figure means the score is a lower bound, not a clean bill of health: say that to the person.

### 5.5 Other people
Only after sign-in: **Users → Add a user → Viewer**. Viewers can read scan reports and nothing else (no Connect, no starting scans). The person creates them; you do not.

## 6. Troubleshooting

| Symptom | What to do |
| --- | --- |
| `Cannot connect to the Docker daemon` | macOS: `colima start` (ask first). Linux: start the docker service. |
| Docker build fails with `x509: certificate signed by unknown authority` | The network intercepts TLS. Do not bypass it; tell the person their corporate CA must be trusted by Docker. |
| `Host header not allowed` | Open exactly `http://localhost:8080` or `http://127.0.0.1:8080` (or add the host to `KUBESHIELD_ALLOWED_HOSTS`). |
| Cannot find the admin password | It prints only on first start. Use `reset-admin` (ask first). |
| `Too many failed attempts` | Wait five minutes; the limit is per username. |
| Sign-in dialog asks for a token (old version) | Pull the current code; tokens were replaced by accounts. |
| `Context is not usable` / cannot click Connect on AKS | The cluster uses local accounts or an exec plugin. Use the Kubeconfig tab with the export in 5.2. |
| Full scan seems stuck on IMG-005/IMG-006 | Trivy is downloading its vulnerability database on first use (minutes). It is cached afterwards. Quick scans skip it. |
| Agent not reachable / `rejected the token` | Same token in the agent command and `.env`; recreate the container (`--force-recreate`); agent bound to an address the container can reach. |
| Many checks "Not assessed" | Missing RBAC permissions. **Coverage** lists them. `examples/readonly-rbac.yaml` is a read-only role the person may choose to apply themselves; never apply it for them. |

## 7. Hand over, stop and clean up

Finish with a short message to the person containing:

- The URL (`http://localhost:8080`), the username (`admin`), and, if this is the first start, the temporary password (once), plus "you will be asked to change it".
- What you ran (Docker or Python, any background processes and their PIDs).
- What worked and what you did not verify (for example: "I confirmed the page loads and the server is healthy; I did not connect to your cluster").
- How to stop it:
  - Docker: `docker compose down` (keeps scan history and users in the `kubeshield-data` volume).
  - Python: `kill $(cat "$HOME/.kubeshield-run/server.pid")`.
  - Agent, if started: kill its PID.
  - Delete any kubeconfig copy you created: `rm "$HOME/kubeshield-kubeconfig.yaml"`.
- A warning that `docker compose down -v` also deletes the history and all users.

Only run the stop and cleanup commands when the person asks, or at the end of a session they told you was temporary.

## 8. Run it as a pod in a cluster

The pod can read only the namespace it is installed in. It scans that namespace at start and shows the report, a service map and monitoring charts. The full reference is "Deploy into a cluster with Helm" in `README.md`.

### 8.1 Ask first
Ask in one message:

1. Which kube context and which existing namespace? Rule 3 applies if it looks like production.
2. Which registry can the cluster pull from, and is it private? No public image is published. Minikube needs none.
3. Should the Secret checks run? *Default: no.* Turning them on (`rbac.readSecretMetadata=true`) also lets the pod's service account read Secret values.
4. Is it all right for the scan to read container logs? If not, add `--set scan.logLines=0`.

### 8.2 Check
These change nothing. Pass the context every time, and never switch the current context.

```bash
helm version --short
docker buildx version
kubectl --context <CONTEXT> get namespace <NAMESPACE>
kubectl --context <CONTEXT> auth can-i create roles -n <NAMESPACE>
kubectl --context <CONTEXT> auth can-i create rolebindings -n <NAMESPACE>
kubectl --context <CONTEXT> get nodes -o jsonpath='{.items[*].status.nodeInfo.architecture}'   # may be forbidden: then ask
```

If `can-i` says no, stop. The person needs a namespace admin.

### 8.3 Build and install
Get the code as in step 4. Show the person the commands below with real values filled in, say that they publish an image to their registry and create resources in their namespace (Deployment, Service, ServiceAccount, Secret, PersistentVolumeClaim, Role, RoleBinding), and wait for a yes.

```bash
docker buildx build --platform linux/<ARCH> -t <REGISTRY>/kubeshield:1.0.0 --push .
helm --kube-context <CONTEXT> install kubeshield deploy/helm/kubeshield -n <NAMESPACE> --set image.repository=<REGISTRY>/kubeshield
kubectl --context <CONTEXT> -n <NAMESPACE> rollout status deployment/kubeshield --timeout=5m
```

Minikube, instead of the first two commands:

```bash
docker build -t kubeshield:1.0.0 . && minikube image load kubeshield:1.0.0
helm --kube-context minikube install kubeshield deploy/helm/kubeshield -n <NAMESPACE>
```

A private registry also needs a pull secret. Ask the person to create it, then add `--set 'imagePullSecrets[0].name=<SECRET>'`.

If a release named `kubeshield` already exists there, do not replace it. Ask whether to upgrade it.

### 8.4 Sign in and check the result
Start the port-forward in the background and remember its PID. If port 8080 is busy, use another one, for example 8099: add `--set 'allowedHosts={localhost:8099}'` to the install and forward `8099:8080`.

```bash
kubectl --context <CONTEXT> -n <NAMESPACE> port-forward svc/kubeshield 8080:8080
```

Give the person this command to run themselves, so the password stays out of the chat:

```bash
kubectl --context <CONTEXT> -n <NAMESPACE> get secret kubeshield-admin -o jsonpath='{.data.admin-password}' | base64 -d; echo
```

They open http://localhost:8080, sign in as `admin` and choose a new password. Then ask them to check:

- **Overview** shows the automatic scan. A full scan takes a few minutes the first time.
- **Service map** shows their Services and workloads.
- **Monitoring** shows CPU and memory. If it says metrics are unavailable, the cluster has no metrics-server. Do not install it for them.

Many cluster-wide checks show as skipped. That is expected, and it makes the score a lower bound.

## 9. Cluster troubleshooting, hand over and removal

| Symptom | What to do |
| --- | --- |
| `ImagePullBackOff` | Check the image name, tag and pull secret. |
| `exec format error` | Wrong CPU type. Rebuild with the right `--platform`. |
| Pod `Pending` | `kubectl describe pod`. Usually there is no default StorageClass: ask which one to use (`persistence.storageClass`). |
| `attempting to grant RBAC permissions not currently held` | A namespace admin has to install it. |
| `Host header not allowed` | The forwarded port is not in `allowedHosts`. |
| Cannot sign in, password changed and lost | With their approval: `kubectl --context <CONTEXT> -n <NAMESPACE> exec deploy/kubeshield -- python -m kubeshield reset-admin`. It prints a password, so ask them to run it themselves. |

Tell the person the context, namespace, image and release you used, the port-forward PID, and what you did not check.

Remove it only when they ask. This also deletes accounts and scan history. The image stays in their registry.

```bash
helm --kube-context <CONTEXT> uninstall kubeshield -n <NAMESPACE>
```
