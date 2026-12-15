"""HTTP API and static file server (standard library only)."""
from __future__ import annotations

import json
import logging
import re
import secrets
import shutil
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, discovery, report, standards
from .config import Settings
from .connections import ConnectError, ConnectionManager
from .engine import PROFILES, Engine
from .kube import KubeError, Unauthorized
from .redact import RedactingFilter, redact
from .registry import CATEGORIES, REGISTRY, SEVERITIES
from .store import Store

log = logging.getLogger("kubeshield")
WEB = Path(__file__).resolve().parent.parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript"), "/theme.js": ("theme.js", "text/javascript"),
          "/styles.css": ("styles.css", "text/css"), "/favicon.svg": ("favicon.svg", "image/svg+xml")}
MAX_BODY = 2 * 1024 * 1024
SCAN_ID = re.compile(r"^[0-9a-f]{12}$")


class ApiError(Exception):
    def __init__(self, message, status=400, code="bad_request"):
        super().__init__(message)
        self.status, self.code = status, code


class App:
    def __init__(self, settings: Settings, store: Store = None):
        self.settings = settings
        self.store = store or Store(settings.db_path)
        self.conns = ConnectionManager(settings)
        self.engine = Engine(settings, self.store)
        self.sessions = {}
        self._cache = {}
        self._lock = threading.Lock()

    # ---- sessions & limits
    def session(self, sid):
        with self._lock:
            return self.sessions.get(sid)

    def new_session(self):
        sid = secrets.token_urlsafe(24)
        with self._lock:
            self.sessions[sid] = {"auth": not self.settings.access_token, "hits": []}
            if len(self.sessions) > 200:  # bound memory
                self.sessions.pop(next(iter(self.sessions)))
        return sid

    @staticmethod
    def allow(sess, limit=240, window=60, bucket="hits"):
        now = time.monotonic()
        hits = sess.setdefault(bucket, [])
        hits[:] = [t for t in hits if now - t < window]
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True

    def cached(self, key, ttl, producer):
        conn = self.conns.require()
        full = (conn.id, key)
        with self._lock:
            hit = self._cache.get(full)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        value = producer(conn)
        with self._lock:
            self._cache = {k: v for k, v in self._cache.items() if k[0] == conn.id}
            self._cache[full] = (time.monotonic(), value)
        return value

    # ---- scan data (memory first, then history)
    def scan_data(self, scan_id):
        if not SCAN_ID.match(scan_id):
            raise ApiError("Unknown scan.", 404, "not_found")
        live = self.engine.get(scan_id)
        if live:
            with live.lock:
                return live.public(), list(live.results.values()), list(live.findings)
        meta = self.store.get(scan_id)
        if not meta:
            raise ApiError("Unknown scan.", 404, "not_found")
        return meta, self.store.results(scan_id), self.store.findings(scan_id)

    # ---- handlers; each returns JSON-able data
    def config(self, req):
        conn = self.conns.current
        return {"version": __version__, "requires_login": bool(self.settings.access_token), "authenticated": req.sess["auth"],
                "tools": {"kubectl": bool(shutil.which(self.settings.kubectl_bin)), "trivy": bool(shutil.which(self.settings.trivy_bin))},
                "host_cli": {"mode": self.settings.host_cli, "agent_configured": bool(self.settings.agent_token) or self.settings.host_cli == "direct"},
                "trusted_registries_configured": bool(self.settings.trusted_registries), "min_k8s_minor": self.settings.min_k8s_minor,
                "profiles": {k: v["label"] for k, v in PROFILES.items()}, "categories": CATEGORIES,
                "connection": conn.info() if conn else None}

    def login(self, req, body):
        if not self.settings.access_token:
            return {"ok": True}
        if not secrets.compare_digest(str(body.get("token", "")), self.settings.access_token):
            raise ApiError("Invalid access token.", 401, "invalid_token")
        req.sess["auth"] = True
        return {"ok": True}

    def kubeconfig_inspect(self, req, body):
        return self.conns.inspect_kubeconfig(body.get("config"))

    def kubeconfig_connect(self, req, body):
        return {"connection": self.conns.connect_kubeconfig(body.get("config"), body.get("context")).info()}

    def host_status(self, req, body=None):
        return self.conns.host_status()

    def cloud_clusters(self, req, body):
        provider = body.get("provider")
        if provider not in ("gke", "aks"):
            raise ApiError("Unsupported provider.")
        return {"clusters": self.conns.list_cloud_clusters(provider, {k: body.get(k) for k in ("project", "subscription") if body.get(k)})}

    def cloud_connect(self, req, body):
        provider = body.get("provider")
        if provider not in ("gke", "aks"):
            raise ApiError("Unsupported provider.")
        keys = ("project", "cluster", "location") if provider == "gke" else ("subscription", "resource_group", "cluster")
        return {"connection": self.conns.connect_cloud(provider, {k: body[k] for k in keys if body.get(k)}).info()}

    def demo_connect(self, req, body):
        return {"connection": self.conns.connect_demo().info()}

    def disconnect(self, req, body):
        self.conns.disconnect()
        return {"ok": True}

    def cluster(self, req, body=None):
        return {"connection": self.conns.require().info(), **self.cached("overview", 15, lambda c: discovery.overview(c.collector))}

    def namespaces(self, req, body=None):
        return self.cached("namespaces", 15, lambda c: discovery.namespaces(c.collector))

    def pods(self, req, body=None):
        q = req.query
        ns = q.get("namespace", "")
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", ns):
            raise ApiError("Invalid namespace.")
        limit = min(max(int(q.get("limit", "25") or 25), 1), 100)
        offset = max(int(q.get("offset", "0") or 0), 0)
        return self.cached(("pods", ns, q.get("q", ""), q.get("status", ""), offset, limit), 10,
                           lambda c: discovery.pods(c.collector, ns, q.get("q", "")[:100], q.get("status", "")[:40], offset, limit))

    def permissions(self, req, body=None):
        return {"items": self.cached("permissions", 60, lambda c: discovery.permissions(c.collector))}

    def checks(self, req, body=None):
        return {"items": [{"id": c.id, "category": c.category, "title": c.title, "severity": c.severity, "standards": c.standards, "needs": c.needs,
                           "confidence": c.confidence} for c in REGISTRY.values()]}

    def scan_start(self, req, body):
        if not self.allow(req.sess, 20, 60 * 5, "scan_hits"):
            raise ApiError("Too many scans started. Wait a few minutes.", 429, "rate_limited")
        conn = self.conns.require()
        ns = body.get("namespaces")
        if ns is not None and (not isinstance(ns, list) or not all(isinstance(n, str) and re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", n) for n in ns)):
            raise ApiError("Invalid namespace list.")
        excluded = [c for c in body.get("exclude", []) if c in REGISTRY]
        try:
            scan = self.engine.start(conn, body.get("profile", "quick"), body.get("categories"), ns or None, excluded)
        except ValueError as e:
            raise ApiError(str(e), 409 if "already running" in str(e) else 400)
        return scan.public()

    def scan_list(self, req, body=None):
        conn = self.conns.current
        cluster = None if req.query.get("all") else (conn.cluster_id if conn else "__none__")
        rows = self.store.list(cluster, 50)
        running = [s.public() for s in self.engine.scans.values() if s.status == "running" and (cluster is None or s.cluster_id == cluster)]
        return {"items": running + [r for r in rows if r["id"] not in {x["id"] for x in running}]}

    def scan_get(self, req, scan_id):
        meta, results, _ = self.scan_data(scan_id)
        return {**meta, "results": results}

    def scan_findings(self, req, scan_id):
        _, _, findings = self.scan_data(scan_id)
        q = req.query
        for key in ("severity", "category", "namespace"):
            if q.get(key):
                findings = [f for f in findings if f[key] == q[key]]
        if q.get("check_id"):
            findings = [f for f in findings if f["check_id"] == q["check_id"]]
        if q.get("q"):
            needle = q["q"].lower()
            findings = [f for f in findings if needle in (f["title"] + f["resource"] + f["evidence"] + f["check_id"]).lower()]
        findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["check_id"], f["resource"]))
        offset, limit = max(int(q.get("offset", "0") or 0), 0), min(max(int(q.get("limit", "50") or 50), 1), 200)
        return {"total": len(findings), "items": findings[offset:offset + limit], "offset": offset}

    def scan_compliance(self, req, scan_id):
        return standards.report(self.scan_data(scan_id)[1])

    def scan_cancel(self, req, scan_id):
        scan = self.engine.get(scan_id)
        if not scan or scan.status != "running":
            raise ApiError("This scan is not running.", 409, "not_running")
        scan.cancel.set()
        return {"ok": True}

    def scan_delete(self, req, scan_id):
        if self.engine.get(scan_id) and self.engine.get(scan_id).status == "running":
            raise ApiError("Cancel the scan first.", 409)
        self.engine.scans.pop(scan_id, None)
        self.store.delete(scan_id)
        return {"ok": True}

    def compare(self, req, body=None):
        a, b = req.query.get("a", ""), req.query.get("b", "")
        (ma, _, fa), (mb, _, fb) = self.scan_data(a), self.scan_data(b)
        ia, ib = {f["id"]: f for f in fa}, {f["id"]: f for f in fb}
        slim = lambda f: {k: f[k] for k in ("id", "check_id", "title", "severity", "resource", "namespace")}  # noqa: E731
        return {"a": {k: ma[k] for k in ("id", "started", "cluster_name")}, "b": {k: mb[k] for k in ("id", "started", "cluster_name")},
                "same_cluster": ma["cluster_id"] == mb["cluster_id"],
                "new": [slim(f) for i, f in ib.items() if i not in ia], "resolved": [slim(f) for i, f in ia.items() if i not in ib],
                "unchanged": len(set(ia) & set(ib)),
                "score": {"a": (ma.get("summary") or {}).get("score", {}).get("score"), "b": (mb.get("summary") or {}).get("score", {}).get("score")}}


Route = tuple  # (method, regex, handler name, needs_body)
ROUTES = [
    ("GET", r"/api/config", "config", False), ("POST", r"/api/login", "login", True),
    ("POST", r"/api/connect/kubeconfig/inspect", "kubeconfig_inspect", True), ("POST", r"/api/connect/kubeconfig", "kubeconfig_connect", True),
    ("GET", r"/api/connect/host-status", "host_status", False), ("POST", r"/api/connect/clusters", "cloud_clusters", True),
    ("POST", r"/api/connect/cloud", "cloud_connect", True), ("POST", r"/api/connect/demo", "demo_connect", True),
    ("POST", r"/api/disconnect", "disconnect", True), ("GET", r"/api/cluster", "cluster", False),
    ("GET", r"/api/namespaces", "namespaces", False), ("GET", r"/api/pods", "pods", False), ("GET", r"/api/permissions", "permissions", False),
    ("GET", r"/api/checks", "checks", False), ("POST", r"/api/scans", "scan_start", True), ("GET", r"/api/scans", "scan_list", False),
    ("GET", r"/api/scans/(?P<id>[^/]+)", "scan_get", False), ("GET", r"/api/scans/(?P<id>[^/]+)/findings", "scan_findings", False),
    ("GET", r"/api/scans/(?P<id>[^/]+)/compliance", "scan_compliance", False), ("POST", r"/api/scans/(?P<id>[^/]+)/cancel", "scan_cancel", True),
    ("POST", r"/api/scans/(?P<id>[^/]+)/delete", "scan_delete", True), ("GET", r"/api/compare", "compare", False),
]
PUBLIC = {"/api/config", "/api/login"}


class Handler(BaseHTTPRequestHandler):
    server_version = "KubeShield"
    timeout = 20  # a silent client (browser preconnect) must not block a worker forever

    def log_message(self, fmt, *args):
        log.debug("%s", fmt % args)

    # ---- helpers
    def _send(self, status, body: bytes, ctype, extra=()):
        self.send_response(status)
        headers = {"Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer",
                   "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}
        for k, v in extra:  # Set-Cookie may repeat; everything else overrides the default
            if k == "Set-Cookie":
                self.send_header(k, v)
            else:
                headers[k] = v
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, data, extra=()):
        self._send(status, json.dumps(data).encode(), "application/json", extra)

    def _host_ok(self):
        return self.headers.get("Host", "") in self.server.app.settings.allowed_hosts

    def _cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ks_sid":
                return v
        return None

    # ---- dispatch
    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        app: App = self.server.app
        url = urlparse(self.path)
        if not self._host_ok():
            return self._json(403, {"error": "Host header not allowed. Add it to KUBESHIELD_ALLOWED_HOSTS.", "code": "bad_host"})
        extra = []
        sid = self._cookie()
        sess = app.session(sid) if sid else None
        if method == "GET" and url.path in STATIC:
            if not sess:
                extra.append(("Set-Cookie", f"ks_sid={app.new_session()}; HttpOnly; SameSite=Strict; Path=/"))
            name, ctype = STATIC[url.path]
            return self._send(200, (WEB / name).read_bytes(), ctype, extra)
        if method == "GET" and url.path.startswith("/api/scans/") and url.path.endswith(("/export.json", "/report.html")):
            return self._download(app, sess, url)
        if not url.path.startswith("/api/"):
            return self._json(404, {"error": "Not found.", "code": "not_found"})
        if not sess:
            return self._json(401, {"error": "Reload the page to start a session.", "code": "no_session"})
        if method == "POST":
            origin = self.headers.get("Origin")
            if origin != "http://" + self.headers.get("Host", "") or self.headers.get_content_type() != "application/json":
                return self._json(403, {"error": "Cross-origin request blocked.", "code": "csrf"})
        if not app.allow(sess):
            return self._json(429, {"error": "Too many requests.", "code": "rate_limited"})
        if app.settings.access_token and not sess["auth"] and url.path not in PUBLIC:
            return self._json(401, {"error": "Login required.", "code": "login_required"})
        for m, pattern, name, has_body in ROUTES:
            match = re.fullmatch(pattern, url.path)
            if m == method and match:
                break
        else:
            return self._json(404, {"error": "Not found.", "code": "not_found"})
        self.sess = sess
        self.query = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            args = [self] + ([self._body()] if has_body else [])
            if match.groupdict():
                args = [self, match["id"]]
            self._json(200, getattr(app, name)(*args))
        except ApiError as e:
            self._json(e.status, {"error": str(e), "code": e.code})
        except ConnectError as e:
            self._json(e.status, {"error": str(e), "code": e.code})
        except Unauthorized:
            self._json(401, {"error": "Cluster credentials expired. Reconnect.", "code": "credentials_expired"})
        except KubeError as e:
            self._json(502, {"error": str(e), "code": e.code})
        except (ValueError, TypeError, KeyError):
            self._json(400, {"error": "Invalid request.", "code": "bad_request"})
        except Exception:
            log.exception("unhandled error on %s", url.path)
            self._json(500, {"error": "Internal error.", "code": "internal"})

    def _body(self):
        size = int(self.headers.get("Content-Length", "0") or 0)
        if not 0 <= size <= MAX_BODY:
            raise ApiError("Request body too large.", 413, "too_large")
        data = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(data, dict):
            raise ValueError
        return data

    def _download(self, app, sess, url):
        if not sess or (app.settings.access_token and not sess["auth"]):
            return self._json(401, {"error": "Login required.", "code": "login_required"})
        parts = url.path.split("/")
        try:
            meta, results, findings = app.scan_data(parts[3])
        except ApiError as e:
            return self._json(e.status, {"error": str(e), "code": e.code})
        if parts[4] == "export.json":
            body = json.dumps({"scan": meta, "results": results, "findings": findings}, indent=2).encode()
            return self._send(200, body, "application/json", [("Content-Disposition", f'attachment; filename="kubeshield-{parts[3]}.json"')])
        self._send(200, report.render(meta, results, findings).encode(), "text/html; charset=utf-8",
                   [("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")])


def make_server(settings: Settings, app: App = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((settings.host, settings.port), Handler)
    server.daemon_threads = True
    server.app = app or App(settings)
    return server


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", stream=sys.stdout)
    logging.getLogger().handlers[0].addFilter(RedactingFilter())
    settings = Settings.from_env()
    server = make_server(settings)
    log.info("KubeShield %s listening on http://%s:%s (allowed hosts: %s)", __version__, settings.host, settings.port, ", ".join(sorted(settings.allowed_hosts)))
    if settings.host not in ("127.0.0.1", "localhost") and not settings.access_token:
        log.warning("Listening on %s without KUBESHIELD_ACCESS_TOKEN. Make sure the port is only published to localhost "
                    "(the compose file does this); otherwise anyone who can reach it can scan the connected cluster.", settings.host)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.app.conns.disconnect()


if __name__ == "__main__":
    main()
