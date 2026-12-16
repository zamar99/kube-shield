"""HTTP API and static file server (standard library only)."""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, discovery, monitor, report, standards
from .auth import Accounts, AuthError, public_user
from .config import Settings
from .connections import ConnectError, ConnectionManager
from .engine import PROFILES, Engine
from .kube import KubeError, Unauthorized
from .redact import RedactingFilter, redact
from .registry import CATEGORIES, REGISTRY, SEVERITIES
from .store import Store

log = logging.getLogger("kubeshield")
WEB = Path(__file__).resolve().parent.parent / "web"
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript"), "/views.js": ("views.js", "text/javascript"), "/theme.js": ("theme.js", "text/javascript"),
          "/styles.css": ("styles.css", "text/css"), "/favicon.svg": ("favicon.svg", "image/svg+xml")}
MAX_BODY = 2 * 1024 * 1024
MAX_ANONYMOUS_BODY = 4096  # a sign-in form is tiny
MAX_CONNECTIONS = 128
REQUEST_DEADLINE = 30  # seconds to deliver a whole request; a per-read timeout alone lets a trickling client stay for ever
MAX_SESSIONS = 2000
SCAN_ID = re.compile(r"^[0-9a-f]{12}$")


class ApiError(AuthError):
    pass


SESSION_IDLE = 12 * 3600  # seconds without a request before a session expires
SESSION_MAX = 24 * 3600  # and however busy it is, a session ends after this
# Handlers a read-only "viewer" may call. Everything else needs the admin role, so a new route is admin-only until listed here.
VIEWER_OK = {"config", "logout", "change_password", "checks", "scan_list", "scan_get", "scan_findings", "scan_compliance", "compare", "monitor_get", "topology_get"}
PUBLIC = {"config", "login"}  # reachable without signing in (config reveals nothing until you do)
# A user who must change a temporary password may only do this.
PASSWORD_CHANGE_ONLY = {"config", "logout", "change_password"}


class App:
    def __init__(self, settings: Settings, store: Store = None):
        self.settings = settings
        self.store = store or Store(settings.db_path)
        self.conns = ConnectionManager(settings)
        self.engine = Engine(settings, self.store)
        self.monitor = monitor.Monitor(settings.metrics_interval)
        self.accounts = Accounts(self.store)
        self.sessions = {}
        self._cache = {}
        self._lock = threading.Lock()

    # ---- sessions & limits
    def session(self, sid):
        with self._lock:
            sess = self.sessions.get(sid)
            now = time.monotonic()
            if sess and (now - sess["seen"] > SESSION_IDLE or now - sess["born"] > SESSION_MAX):
                del self.sessions[sid]
                sess = None
            if sess:
                sess["seen"] = time.monotonic()
            return sess

    def new_session(self, user=None):
        sid = secrets.token_urlsafe(24)
        with self._lock:
            self.sessions[sid] = {"uid": user["id"] if user else None, "stamp": user["pw_stamp"] if user else None, "hits": [], "seen": time.monotonic(), "born": time.monotonic()}
            if len(self.sessions) > MAX_SESSIONS:  # bound memory; evict anonymous sessions first so a flood of page loads cannot sign people out
                self.sessions.pop(next((k for k, v in self.sessions.items() if v["uid"] is None and k != sid), next(iter(self.sessions))))
        return sid

    def end_session(self, sid):
        with self._lock:
            self.sessions.pop(sid, None)

    def user_of(self, sess):
        """The signed-in user, re-read from the database on every request so that disabling, deleting, a role change
        or a password change takes effect immediately."""
        uid = sess.get("uid")
        if uid is None:
            return None
        user = self.store.get_user_by_id(uid)
        if not user or user["disabled"] or user["pw_stamp"] != sess["stamp"]:
            sess["uid"] = None
            return None
        return user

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
            self._cache = {k: v for k, v in self._cache.items() if k[0] == conn.id and time.monotonic() - v[0] < 60}
            if len(self._cache) > 200:  # search text is part of the key
                self._cache.clear()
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
        user = req.user
        if not user:
            return {"version": __version__, "authenticated": False}
        conn = self.conns.current
        out = {"version": __version__, "authenticated": True, "user": public_user(user), "categories": CATEGORIES,
               "in_cluster": self.settings.in_cluster,
               "profiles": {k: v["label"] for k, v in PROFILES.items()}, "min_k8s_minor": self.settings.min_k8s_minor}
        if user["role"] == "admin":
            out.update({"tools": {"kubectl": bool(shutil.which(self.settings.kubectl_bin)), "trivy": bool(shutil.which(self.settings.trivy_bin))},
                        "host_cli": {"mode": self.settings.host_cli, "agent_configured": bool(self.settings.agent_token) or self.settings.host_cli == "direct"},
                        "trusted_registries_configured": bool(self.settings.trusted_registries), "connection": conn.info() if conn else None})
        return out

    # ---- accounts
    def login(self, req, body):
        user = self.accounts.authenticate(body.get("username", ""), body.get("password", ""), req.client_address[0])
        self.end_session(req.sid)  # a fresh session id on every sign-in (no session fixation)
        req.new_sid = self.new_session(user)
        return {"user": public_user(user)}

    def logout(self, req, body):
        self.end_session(req.sid)
        req.new_sid = self.new_session()
        return {"ok": True}

    def change_password(self, req, body):
        user = self.accounts.change_password(req.user, body.get("current_password", ""), body.get("new_password", ""))
        req.sess["stamp"] = user["pw_stamp"]  # this session stays signed in; every other session of the user ends
        return {"user": public_user(user)}

    def users_list(self, req, body=None):
        return {"items": [public_user(u) for u in self.store.list_users()]}

    def user_create(self, req, body):
        user, generated = self.accounts.create(req.user, body.get("username", ""), body.get("role", ""), body.get("password") or None)
        return {"user": user, "temporary_password": generated}

    def user_update(self, req, username, body):
        return {"user": self.accounts.update(req.user, username, body.get("role"), body.get("disabled"))}

    def user_reset(self, req, username, body):
        return {"temporary_password": self.accounts.reset_password(req.user, username)}

    def user_delete(self, req, username, body):
        self.accounts.delete(req.user, username)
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

    # ---- live views of one namespace
    def _view_namespace(self, req):
        conn = self.conns.require()
        only = getattr(conn.collector, "namespace", None)
        ns = req.query.get("namespace") or only or ""
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", ns) or (only and ns != only):
            raise ApiError("Invalid namespace.")
        if req.user["role"] != "admin" and not only:  # viewers never browse an operator-connected cluster
            raise ApiError("Your account is read-only. Ask an administrator.", 403, "forbidden")
        return conn, ns

    def monitor_get(self, req, body=None):
        conn, ns = self._view_namespace(req)
        return {"demo": conn.demo, **self.monitor.view(conn, ns)}

    def topology_get(self, req, body=None):
        _, ns = self._view_namespace(req)
        return {"demo": self.conns.current.demo, **self.cached(("topology", ns), 10, lambda c: monitor.topology(c.collector, ns))}

    def incluster_connect(self, req, body):
        return {"connection": self.conns.connect_in_cluster().info()}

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

    @staticmethod
    def for_user(user, meta):
        """Viewers get scan data without the connection details (context names, method, provider internals)."""
        return meta if user["role"] == "admin" else {k: v for k, v in meta.items() if k != "connection"}

    def scan_list(self, req, body=None):
        conn = self.conns.current
        cluster = None if req.query.get("all") or req.user["role"] != "admin" else (conn.cluster_id if conn else "__none__")
        rows = self.store.list(cluster, 50)
        running = [s.public() for s in self.engine.scans.values() if s.status == "running" and (cluster is None or s.cluster_id == cluster)]
        return {"items": running + [r for r in rows if r["id"] not in {x["id"] for x in running}]}

    def scan_get(self, req, scan_id):
        meta, results, _ = self.scan_data(scan_id)
        return {**self.for_user(req.user, meta), "results": results}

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

    def scan_cancel(self, req, scan_id, body=None):
        scan = self.engine.get(scan_id)
        if not scan or scan.status != "running":
            raise ApiError("This scan is not running.", 409, "not_running")
        scan.cancel.set()
        return {"ok": True}

    def scan_delete(self, req, scan_id, body=None):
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
    ("GET", r"/api/config", "config", False), ("POST", r"/api/login", "login", True), ("POST", r"/api/logout", "logout", True),
    ("POST", r"/api/password", "change_password", True), ("GET", r"/api/users", "users_list", False), ("POST", r"/api/users", "user_create", True),
    ("POST", r"/api/users/(?P<id>[a-z0-9._-]+)/update", "user_update", True), ("POST", r"/api/users/(?P<id>[a-z0-9._-]+)/reset-password", "user_reset", True),
    ("POST", r"/api/users/(?P<id>[a-z0-9._-]+)/delete", "user_delete", True),
    ("POST", r"/api/connect/kubeconfig/inspect", "kubeconfig_inspect", True), ("POST", r"/api/connect/kubeconfig", "kubeconfig_connect", True),
    ("GET", r"/api/connect/host-status", "host_status", False), ("POST", r"/api/connect/clusters", "cloud_clusters", True),
    ("POST", r"/api/connect/cloud", "cloud_connect", True), ("POST", r"/api/connect/demo", "demo_connect", True),
    ("POST", r"/api/connect/in-cluster", "incluster_connect", True), ("GET", r"/api/monitor", "monitor_get", False),
    ("GET", r"/api/topology", "topology_get", False), ("POST", r"/api/disconnect", "disconnect", True), ("GET", r"/api/cluster", "cluster", False),
    ("GET", r"/api/namespaces", "namespaces", False), ("GET", r"/api/pods", "pods", False), ("GET", r"/api/permissions", "permissions", False),
    ("GET", r"/api/checks", "checks", False), ("POST", r"/api/scans", "scan_start", True), ("GET", r"/api/scans", "scan_list", False),
    ("GET", r"/api/scans/(?P<id>[^/]+)", "scan_get", False), ("GET", r"/api/scans/(?P<id>[^/]+)/findings", "scan_findings", False),
    ("GET", r"/api/scans/(?P<id>[^/]+)/compliance", "scan_compliance", False), ("POST", r"/api/scans/(?P<id>[^/]+)/cancel", "scan_cancel", True),
    ("POST", r"/api/scans/(?P<id>[^/]+)/delete", "scan_delete", True), ("GET", r"/api/compare", "compare", False),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "KubeShield"
    sys_version = ""  # do not advertise the Python version
    timeout = 20  # a silent client (browser preconnect) must not block a worker forever

    def setup(self):
        super().setup()
        self.deadline = threading.Timer(REQUEST_DEADLINE, self._hang_up)
        self.deadline.daemon = True
        self.deadline.start()

    def _hang_up(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        self.deadline.cancel()
        super().finish()

    def log_message(self, fmt, *args):
        log.debug("%s", fmt % args)

    # ---- helpers
    def _send(self, status, body: bytes, ctype, extra=()):
        self.send_response(status)
        headers = {"Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                   "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin",
                   "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}
        for k, v in extra:  # Set-Cookie may repeat; everything else overrides the default
            if k == "Set-Cookie":
                self.send_header(k, v)
            else:
                headers[k] = v
        if self.server.app.settings.public_origin.startswith("https://"):
            headers["Strict-Transport-Security"] = "max-age=31536000"
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, data, extra=()):
        self._send(status, json.dumps(data).encode(), "application/json", extra)

    def _host_ok(self):
        return self.headers.get("Host", "") in self.server.app.settings.allowed_hosts

    def _cookie_header(self, sid):
        secure = "; Secure" if self.server.app.settings.public_origin.startswith("https://") else ""
        return ("Set-Cookie", f"ks_sid={sid}; HttpOnly; SameSite=Strict; Path=/{secure}")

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
        if method == "GET":
            self.deadline.cancel()  # the request is complete; answering may legitimately take longer
        if not self._host_ok():
            return self._json(403, {"error": "Host header not allowed. Add it to KUBESHIELD_ALLOWED_HOSTS.", "code": "bad_host"})
        extra = []
        sid = self._cookie()
        sess = app.session(sid) if sid else None
        if method == "GET" and url.path in STATIC:
            if not sess:
                extra.append(self._cookie_header(app.new_session()))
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
            same_origin = origin in ("http://" + self.headers.get("Host", ""), app.settings.public_origin or None)
            if not same_origin or self.headers.get_content_type() != "application/json":
                return self._json(403, {"error": "Cross-origin request blocked.", "code": "csrf"})
        if not app.allow(sess):
            return self._json(429, {"error": "Too many requests.", "code": "rate_limited"})
        for m, pattern, name, has_body in ROUTES:
            match = re.fullmatch(pattern, url.path)
            if m == method and match:
                break
        else:
            return self._json(404, {"error": "Not found.", "code": "not_found"})
        self.sess, self.sid, self.new_sid = sess, sid, None
        self.query = {k: v[0] for k, v in parse_qs(url.query).items()}
        self.user = app.user_of(sess)
        if name not in PUBLIC and not self.user:
            return self._json(401, {"error": "Sign in required.", "code": "login_required"})
        if self.user and self.user["must_change"] and name not in PASSWORD_CHANGE_ONLY:
            return self._json(403, {"error": "Change your temporary password first.", "code": "password_change_required"})
        if self.user and self.user["role"] != "admin" and name not in VIEWER_OK:
            return self._json(403, {"error": "Your account is read-only. Ask an administrator.", "code": "forbidden"})
        try:
            args = [self] + ([match["id"]] if match.groupdict() else [])
            if has_body:
                args.append(self._body(MAX_BODY if self.user else MAX_ANONYMOUS_BODY))
            self.deadline.cancel()
            data = getattr(app, name)(*args)
            self._json(200, data, [self._cookie_header(self.new_sid)] if self.new_sid else ())
        except AuthError as e:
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

    def _body(self, limit):
        size = int(self.headers.get("Content-Length", "0") or 0)
        if not 0 <= size <= limit:
            raise ApiError("Request body too large.", 413, "too_large")
        data = json.loads(self.rfile.read(size) or b"{}")
        if not isinstance(data, dict):
            raise ValueError
        return data

    def _download(self, app, sess, url):
        user = app.user_of(sess) if sess else None
        if not user:
            return self._json(401, {"error": "Sign in required.", "code": "login_required"})
        if user["must_change"]:
            return self._json(403, {"error": "Change your temporary password first.", "code": "password_change_required"})
        if not app.allow(sess):
            return self._json(429, {"error": "Too many requests.", "code": "rate_limited"})
        parts = url.path.split("/")
        try:
            meta, results, findings = app.scan_data(parts[3])
            meta = app.for_user(user, meta)
        except AuthError as e:
            return self._json(e.status, {"error": str(e), "code": e.code})
        if parts[4] == "export.json":
            body = json.dumps({"scan": meta, "results": results, "findings": findings}, indent=2).encode()
            return self._send(200, body, "application/json", [("Content-Disposition", f'attachment; filename="kubeshield-{parts[3]}.json"')])
        self._send(200, report.render(meta, results, findings).encode(), "text/html; charset=utf-8",
                   [("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")])


class Server(ThreadingHTTPServer):
    """One thread per connection, but never more than MAX_CONNECTIONS of them."""
    daemon_threads = True

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            return self.shutdown_request(request)
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def make_server(settings: Settings, app: App = None) -> ThreadingHTTPServer:
    server = Server((settings.host, settings.port), Handler)
    server.app = app or App(settings)
    return server


def banner(title, password, note):
    bar = "=" * 64
    print(f"\n{bar}\n  {title}\n  Username: admin\n  Password: {password}\n  {note}\n{bar}\n", flush=True)


def in_cluster_start(app: App, stop: threading.Event):
    """Connect with the service account, run the first scan, then keep sampling metrics."""
    for attempt in range(10):  # the service account token or the API may not be ready at once
        try:
            conn = app.conns.connect_in_cluster()
            break
        except Exception as e:
            log.warning("cannot reach the cluster yet: %s", redact(str(e)))
            if stop.wait(min(30, 2 ** attempt)):
                return
    else:
        log.error("giving up connecting to the cluster; sign in and reconnect on the Connect page")
        return
    if app.settings.scan_on_start:
        try:
            scan = app.engine.start(conn, app.settings.scan_on_start)
            log.info("started the %s scan of %s (id %s)", scan.profile, conn.name, scan.id)
        except ValueError as e:
            log.error("could not start the first scan: %s", e)
    while True:
        current = app.conns.current
        only = getattr(current.collector, "namespace", None) if current else None
        if only:
            try:
                app.monitor.view(current, only)
            except Exception as e:
                log.warning("metrics sample failed: %s", redact(str(e)))
        if stop.wait(app.settings.metrics_interval):
            return


def main():
    os.umask(0o077)  # the database holds password hashes and findings
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s", stream=sys.stdout)
    logging.getLogger().handlers[0].addFilter(RedactingFilter())
    settings = Settings.from_env()
    if sys.argv[1:] == ["reset-admin"]:  # recovery: run on the machine that has the database
        password = Accounts(Store(settings.db_path)).reset_admin()
        banner("KubeShield admin password reset", password, "Temporary: you must choose a new one at the next sign-in.")
        return
    if sys.argv[1:]:
        sys.exit("Usage: python -m kubeshield [reset-admin]")
    server = make_server(settings)
    first_run = server.app.accounts.bootstrap(settings.admin_password)
    if first_run:  # printed directly, not through logging: it must reach `docker compose logs` untouched by the redaction filter
        banner("KubeShield first-run setup: sign in with this administrator account", first_run,
               "Shown once. You must change it at first sign-in. Lost it? Run: python -m kubeshield reset-admin")
    log.info("KubeShield %s listening on http://%s:%s (allowed hosts: %s)", __version__, settings.host, settings.port, ", ".join(sorted(settings.allowed_hosts)))
    if settings.host not in ("127.0.0.1", "localhost") and not settings.public_origin.startswith("https://"):
        log.warning("Listening on %s over plain HTTP: sign-in passwords are not encrypted in transit. Publish the port only to "
                    "localhost (the compose file does this) or put a TLS-terminating proxy in front and set KUBESHIELD_PUBLIC_ORIGIN.", settings.host)
    if settings.in_cluster:
        threading.Thread(target=in_cluster_start, args=(server.app, threading.Event()), daemon=True, name="in-cluster").start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.app.conns.disconnect()


if __name__ == "__main__":
    main()
