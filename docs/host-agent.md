# Host CLI integration (GKE and AKS)

## The problem

`gcloud auth login` and `az login` store your session on your computer. KubeShield normally runs in a container,
which cannot see that session, and GKE/AKS kubeconfigs use exec plugins (`gke-gcloud-auth-plugin`, `kubelogin`)
that do not exist inside the image. The tempting fixes are unsafe: mounting `~/.config/gcloud` or `~/.azure`
hands the container your long-lived refresh tokens, and mounting the Docker socket hands it root on your machine.

## The design

```
 Browser ──► KubeShield container ──(Bearer agent token)──► Host agent ──► gcloud / az  (your logged-in session)
              │  holds a SHORT-LIVED token                  (stdlib Python, runs as you)
              └──► Kubernetes API server (read-only requests)
```

1. You sign in on your own machine (`gcloud auth login` / `az login`).
2. You start `python agent/kubeshield_agent.py` on that machine. It prints a random token.
3. KubeShield (in Docker or not) asks the agent for: status, a list of clusters, and credentials for one cluster.
4. The agent runs a **fixed** set of read-only CLI calls and returns only the cluster endpoint, the cluster CA
   certificate and a short-lived access token (about 25 minutes, refreshed through the agent).
5. KubeShield writes a kubeconfig containing that token to a private (0700) temp directory, uses it with `kubectl`
   (read-only verbs only) and deletes it on disconnect, on replacement, at exit and on SIGTERM.

What never crosses the boundary: refresh tokens, key files, `~/.config/gcloud`, `~/.azure`, your kubeconfig,
the Docker socket. Tokens are never sent to the browser or written to the database or logs.

## What the agent can do

| Endpoint | Runs (fixed argument lists, no shell) |
| --- | --- |
| `GET /v1/status` | `gcloud auth list`, `gcloud config get-value project`, `az account show`, version checks |
| `POST /v1/clusters` | `gcloud container clusters list`, `az aks list` |
| `POST /v1/credentials` | `gcloud container clusters describe`, `gcloud auth print-access-token`; `az aks show`, `az aks get-credentials` (into a throw-away file, only the endpoint and CA are read), `az account get-access-token` |

Everything else returns 404. Hard limits: bearer token compared in constant time; arguments validated against strict
patterns (`kubeshield/hostcli.py`, `PATTERNS`) before any process starts; request body max 4 KiB; CLI timeouts;
no CORS headers (web pages cannot call it); error text and logs pass through a token redactor.

Residual risks, stated plainly:

* Traffic between container and agent is plain HTTP on loopback (or the Docker bridge on Linux). Anyone who can
  read that traffic on your machine (root) already owns the machine. Do not expose the agent port beyond localhost/bridge.
* Never bind the agent to `0.0.0.0`. A token you set yourself must be at least 24 characters.
* Whoever has the agent token can obtain a cluster access token for any cluster your logged-in account can reach.
  Treat the token like a password. It changes at every agent start (set `KUBESHIELD_AGENT_TOKEN` to pin it).
* AKS: only clusters with Microsoft Entra ID authentication are supported. Local-account clusters use long-lived client
  certificates, which the agent refuses to transport. Use the Kubeconfig method for those.
* The identity you log in with decides what is readable. Use a read-only role (see `examples/readonly-rbac.yaml`).

## Running without Docker ("direct" mode)

If KubeShield runs on the same machine as the CLIs, skip the agent: `KUBESHIELD_HOST_CLI=direct python -m kubeshield`.

## Per-OS notes

| | Docker Desktop (macOS, Windows) | Linux (Docker Engine) | Not using Docker |
| --- | --- | --- | --- |
| Agent bind | default `127.0.0.1` is reachable through `host.docker.internal` | `--bind 172.17.0.1` (the `docker0` address; see `docker network inspect bridge`), allow it in your firewall only for that interface | n/a, use direct mode |
| `KUBESHIELD_AGENT_URL` | `http://host.docker.internal:7788` | `http://host.docker.internal:7788` (the compose file maps it to the host gateway) | n/a |
| Start | `python agent/kubeshield_agent.py` (use `py` on Windows) | `python3 agent/kubeshield_agent.py --bind 172.17.0.1` | |

Only the macOS (non-Docker) path of the agent code has been executed during development; the Docker Desktop and Linux
bridge behaviour above follows Docker's documented networking and is untested. See README "Testing status".
