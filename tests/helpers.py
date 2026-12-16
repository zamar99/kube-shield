import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kubeshield import auth  # noqa: E402
from kubeshield.config import Settings  # noqa: E402
from kubeshield.demo import DemoKube  # noqa: E402
from kubeshield.engine import Engine  # noqa: E402
from kubeshield.server import App, make_server  # noqa: E402
from kubeshield.store import Store  # noqa: E402

auth.ITERATIONS = 1000  # fast hashing for tests; production uses the real cost
ADMIN_PASSWORD = "test-admin-password"


def settings(**kw):
    s = Settings.from_env()
    s.port = 0
    for k, v in kw.items():
        setattr(s, k, v)
    return s


class FakeConn:
    """Minimal connection wrapping any collector, used to run the engine without a cluster."""
    demo = True
    cluster_id, name = "test", "test-cluster"

    def __init__(self, collector):
        self.collector = collector

    def info(self):
        return {"name": self.name}

    def ensure_fresh(self):
        pass


def run_scan(collector, profile="full", namespaces=None, timeout=60, **kw):
    engine = Engine(settings(**kw), Store(":memory:"))
    scan = engine.start(FakeConn(collector), profile, None, namespaces)
    end = time.time() + timeout
    while scan.status == "running" and time.time() < end:
        time.sleep(0.05)
    assert scan.status != "running", "scan did not finish"
    return scan


class Client:
    """HTTP client with a cookie jar that mimics a browser session."""

    def __init__(self, server):
        self.base = f"http://127.0.0.1:{server.server_address[1]}"
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def raw(self, method, path, body=None, headers=None):
        h = {"Content-Type": "application/json"}
        if method == "POST":
            h["Origin"] = self.base
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            with self.opener.open(req, timeout=20) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def get(self, path, **kw):
        s, b, h = self.raw("GET", path, **kw)
        try:
            return s, json.loads(b)
        except ValueError:
            return s, b

    def post(self, path, body=None, **kw):
        s, b, h = self.raw("POST", path, {} if body is None else body, **kw)
        return s, json.loads(b)

    def login(self, username="admin", password=ADMIN_PASSWORD):
        self.raw("GET", "/")  # session cookie
        s, d = self.post("/api/login", {"username": username, "password": password})
        assert s == 200, d
        return d["user"]


def start_server(**kw):
    s = settings(**kw)
    app = App(s, Store(":memory:"))
    app.accounts.create({"username": "test"}, "admin", "admin", ADMIN_PASSWORD)
    app.store.set_password(app.store.get_user("admin")["id"], auth.hash_password(ADMIN_PASSWORD), must_change=False)
    srv = make_server(s, app)
    s.allowed_hosts = {f"127.0.0.1:{srv.server_address[1]}"}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def wait_scan(client, scan_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        s, d = client.get("/api/scans/" + scan_id)
        if d["status"] != "running":
            return d
        time.sleep(0.1)
    raise AssertionError("scan timeout")
