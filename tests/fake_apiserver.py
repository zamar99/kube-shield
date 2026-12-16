"""A tiny fake Kubernetes API server (HTTP) backed by the demo objects. It lets the real kubectl code path be
tested without a cluster. It is NOT a Kubernetes conformance implementation."""
import base64
import json
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from kubeshield.demo import LOGS, DemoKube, build

# (group, version, plural, kind, namespaced, demo-key)
TABLE = [("", "v1", "namespaces", "Namespace", False, "namespaces"), ("", "v1", "nodes", "Node", False, "nodes"), ("", "v1", "pods", "Pod", True, "pods"),
         ("", "v1", "services", "Service", True, "services"), ("", "v1", "serviceaccounts", "ServiceAccount", True, "serviceaccounts"),
         ("", "v1", "configmaps", "ConfigMap", True, "configmaps"), ("", "v1", "secrets", "Secret", True, "secrets"),
         ("", "v1", "persistentvolumes", "PersistentVolume", False, "persistentvolumes"), ("", "v1", "persistentvolumeclaims", "PersistentVolumeClaim", True, "persistentvolumeclaims"),
         ("rbac.authorization.k8s.io", "v1", "roles", "Role", True, "roles"), ("rbac.authorization.k8s.io", "v1", "rolebindings", "RoleBinding", True, "rolebindings"),
         ("rbac.authorization.k8s.io", "v1", "clusterroles", "ClusterRole", False, "clusterroles"),
         ("rbac.authorization.k8s.io", "v1", "clusterrolebindings", "ClusterRoleBinding", False, "clusterrolebindings"),
         ("networking.k8s.io", "v1", "networkpolicies", "NetworkPolicy", True, "networkpolicies"), ("networking.k8s.io", "v1", "ingresses", "Ingress", True, "ingresses"),
         ("storage.k8s.io", "v1", "storageclasses", "StorageClass", False, "storageclasses"),
         ("admissionregistration.k8s.io", "v1", "validatingwebhookconfigurations", "ValidatingWebhookConfiguration", False, "webhooks")]
CANARY = "CANARY-SECRET-VALUE-NEVER-READ"


def make(token="good-token", forbidden=(), forbidden_ns=(), cluster_wide_pods_forbidden=False, only_ns=None, metrics=True):
    data = build()
    for s in data["secrets"]:
        s["data"] = {"value": CANARY}
    state = {"requests": [], "token": token, "forbidden": set(forbidden)}

    def status(code, reason, msg):
        return code, {"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": msg, "reason": reason, "code": code}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json"):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def handle_any(self, method):
            state["requests"].append((method, self.path))
            if self.headers.get("Authorization") != f"Bearer {state['token']}":
                return self.send(*status(401, "Unauthorized", "Unauthorized"))
            path = self.path.split("?")[0]
            if method == "POST" and path.endswith("selfsubjectaccessreviews"):
                raw = self.rfile.read(int(self.headers["Content-Length"]))  # kubectl sends protobuf, so match on bytes
                allowed = not any(f.encode() in raw for f in state["forbidden"])
                return self.send(201, {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "status": {"allowed": allowed}})
            if method != "GET":
                return self.send(*status(405, "MethodNotAllowed", "read-only fake"))
            if path == "/version":
                return self.send(200, {"major": "1", "minor": "31", "gitVersion": "v1.31.4-gke.100", "platform": "linux/amd64"})
            if path == "/readyz":
                return self.send(200, b"[+]ping ok\n[+]etcd ok\nreadyz check passed\n", "text/plain")
            if path == "/api":
                return self.send(200, {"kind": "APIVersions", "versions": ["v1"]})
            if path == "/apis":
                groups = sorted({t[0] for t in TABLE if t[0]})
                return self.send(200, {"kind": "APIGroupList", "apiVersion": "v1", "groups": [{"name": g, "versions": [{"groupVersion": g + "/v1", "version": "v1"}], "preferredVersion": {"groupVersion": g + "/v1", "version": "v1"}} for g in groups]})
            m = re.fullmatch(r"/api/v1|/apis/([^/]+)/v1", path)
            if m:
                g = m.group(1) or ""
                return self.send(200, {"kind": "APIResourceList", "groupVersion": (g + "/v1") if g else "v1", "resources": [
                    {"name": t[2], "singularName": "", "namespaced": t[4], "kind": t[3], "verbs": ["get", "list"]} for t in TABLE if t[0] == g]})
            m = re.fullmatch(r"/apis/metrics\.k8s\.io/v1beta1/namespaces/([^/]+)/pods", path)
            if m:
                if not metrics:
                    return self.send(*status(404, "NotFound", "the server could not find the requested resource"))
                return self.send(200, {"kind": "PodMetricsList", "items": DemoKube().pod_metrics(m.group(1))})
            if only_ns and method == "GET":  # a Role in one namespace: nothing cluster-wide, nothing elsewhere
                own = re.search(r"/namespaces/([^/]+)", path)
                if path.startswith(("/api/v1/", "/apis/")) and not path.endswith("/v1") and (not own or own.group(1) != only_ns):
                    return self.send(*status(403, "Forbidden", 'x is forbidden: User "u" cannot list resource "x" at the cluster scope'))
            m = re.fullmatch(r"/api/v1/namespaces/([^/]+)/pods/([^/]+)/log", path)
            if m:
                if "pods/log" in state["forbidden"] or m.group(1) in forbidden_ns:
                    return self.send(*status(403, "Forbidden", 'pods "x" is forbidden: User "u" cannot get resource "pods/log"'))
                q = parse_qs(self.path.partition("?")[2])
                key = (m.group(1), m.group(2), q["container"][0], q.get("previous") == ["true"])
                body = LOGS.get(key, "ready\n")
                return self.send(200, body if isinstance(body, bytes) else body.encode(), "text/plain")
            m = re.fullmatch(r"/api/v1(?:/namespaces/([^/]+))?/([a-z]+)(?:/([^/]+))?|/apis/[^/]+/v1(?:/namespaces/([^/]+))?/([a-z]+)(?:/([^/]+))?", path)
            if not m:
                return self.send(*status(404, "NotFound", "not found"))
            ns, plural, name = (m.group(1) or m.group(4)), (m.group(2) or m.group(5)), (m.group(3) or m.group(6))
            if plural == "namespaces" and ns is None and name is None:
                pass
            elif plural == "namespaces" and ns is not None:  # /api/v1/namespaces/<name>
                name, ns = ns, None
            row = next((t for t in TABLE if t[2] == plural), None)
            if not row:
                return self.send(*status(404, "NotFound", "not found"))
            if plural in state["forbidden"] or (ns in forbidden_ns and plural == "pods") or (cluster_wide_pods_forbidden and plural == "pods" and ns is None):
                return self.send(*status(403, "Forbidden", f'{plural} is forbidden: User "u" cannot list resource "{plural}" in API group "" at the cluster scope'))
            api = (row[0] + "/" + row[1]) if row[0] else row[1]
            items = [{"apiVersion": api, "kind": row[3], **i} for i in data[row[5]] if ns is None or i["metadata"].get("namespace") == ns]
            if name:
                items = [i for i in items if i["metadata"]["name"] == name]
                return self.send(200, items[0]) if items else self.send(*status(404, "NotFound", "not found"))
            return self.send(200, {"kind": row[3] + "List", "apiVersion": api, "metadata": {}, "items": items})

        def do_GET(self):
            self.handle_any("GET")

        def do_POST(self):
            self.handle_any("POST")

        do_DELETE = do_PUT = do_PATCH = lambda self: self.handle_any("MUTATE")

    # kubectl refuses to send bearer tokens over plain HTTP, so serve TLS with a throw-away self-signed certificate
    tmp = tempfile.mkdtemp()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.ca = base64.b64encode(open(tmp + "/c.pem", "rb").read()).decode()
    shutil.rmtree(tmp, ignore_errors=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.state = state
    srv.url = f"https://127.0.0.1:{srv.server_address[1]}"
    return srv


def kubeconfig(srv, token="good-token"):
    return json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "fake", "clusters": [{"name": "fake", "cluster": {"server": srv.url, "certificate-authority-data": srv.ca}}],
                       "users": [{"name": "u", "user": {"token": token}}], "contexts": [{"name": "fake", "context": {"cluster": "fake", "user": "u"}}]})
