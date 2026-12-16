"""In-cluster (Helm) mode, service map and monitoring."""
import base64
import os
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from tests import fake_apiserver as fake
from tests.helpers import *  # noqa: F401,F403
from kubeshield import monitor
from kubeshield.connections import ConnectError, ConnectionManager
from kubeshield.demo import DemoKube
from kubeshield.engine import Engine, needs_cluster_access
from kubeshield.kube import Kube, KubeError
from kubeshield.registry import REGISTRY
from kubeshield.server import in_cluster_start


class ViewTests(unittest.TestCase):
    def test_quantities(self):
        for text, value in [("250m", 0.25), ("1", 1), ("1500000n", 0.0015), ("128Mi", 128 * 2 ** 20), ("1G", 1e9), ("2e3", 2000), ("junk", 0), (None, 0)]:
            self.assertAlmostEqual(monitor.quantity(text), value, msg=str(text))

    def test_a_path_to_a_secret_file_is_not_a_literal_credential(self):
        from kubeshield.scanners.secrets import _literal
        self.assertFalse(_literal({"name": "DB_PASSWORD_FILE", "value": "/run/secrets/db"}))
        self.assertTrue(_literal({"name": "DB_PASSWORD_FILE", "value": "hunter2hunter"}))
        self.assertTrue(_literal({"name": "DB_PASSWORD", "value": "/looks/like/a/path"}))

    def test_topology_links_services_to_workloads_and_reports_health(self):
        kube = DemoKube()
        t = monitor.topology(kube, "shop")
        services = {s["name"]: s for s in t["services"]}
        self.assertEqual(services["web"]["targets"], ["Deployment/web"])
        self.assertEqual((services["web"]["state"], services["web"]["ready"]), ("ok", 1))
        for pod in kube.data["pods"]:
            if pod["metadata"]["name"] == "web-0":
                pod["status"]["containerStatuses"][0]["ready"] = False
        self.assertEqual({s["name"]: s["state"] for s in monitor.topology(kube, "shop")["services"]}["web"], "down")
        self.assertEqual(monitor.topology(kube, "monitoring")["services"][0]["targets"], ["Deployment/grafana"])

    def test_missing_metrics_are_reported_never_invented(self):
        kube = DemoKube()
        kube.pod_metrics = mock.Mock(side_effect=KubeError("the server could not find the requested resource"))
        snap = monitor.snapshot(kube, "shop")
        self.assertFalse(snap["metrics"])
        self.assertIn("metrics-server", snap["metrics_error"])
        self.assertEqual((monitor.totals(snap)["cpu"], monitor.totals(snap)["memory"]), (None, None))
        self.assertEqual(monitor.totals(snap)["pods"], 3)

    def test_history_is_sampled_once_per_interval_and_bounded(self):
        conn, mon = FakeConn(DemoKube()), monitor.Monitor(15)
        with mock.patch.object(monitor.time, "monotonic", side_effect=range(0, 100000, 20)):
            for _ in range(monitor.SAMPLES + 5):
                view = mon.view(conn, "shop")
        self.assertEqual(len(view["history"]), monitor.SAMPLES)
        with mock.patch.object(monitor.time, "monotonic", return_value=10 ** 7):
            a, b = mon.view(conn, "shop"), mon.view(conn, "shop")
        self.assertEqual(a["history"], b["history"])

    def test_raw_guard_allows_only_pod_metrics(self):
        Kube.guard(("get", "--raw", "/apis/metrics.k8s.io/v1beta1/namespaces/shop/pods"))
        for path in ("/apis/metrics.k8s.io/v1beta1/pods", "/apis/metrics.k8s.io/v1beta1/namespaces/shop/pods/../../secrets"):
            with self.assertRaises(KubeError):
                Kube.guard(("get", "--raw", path))

    def test_supplied_admin_password_is_used_and_not_returned_for_printing(self):
        app = App(settings(), Store(":memory:"))
        self.assertIsNone(app.accounts.bootstrap("from-the-secret-123"))
        self.assertTrue(app.accounts.authenticate("admin", "from-the-secret-123")["must_change"])
        with self.assertRaises(auth.AuthError):
            App(settings(), Store(":memory:")).accounts.bootstrap("short")

    def test_viewer_cannot_browse_an_operator_connected_cluster(self):
        srv = start_server()
        self.addCleanup(srv.shutdown)
        admin = Client(srv)
        admin.login()
        admin.post("/api/connect/demo")
        self.assertEqual(admin.get("/api/topology?namespace=shop")[0], 200)
        self.assertEqual(admin.get("/api/monitor?namespace=shop")[1]["demo"], True)
        self.assertEqual(admin.get("/api/monitor?namespace=../x")[0], 400)
        _, made = admin.post("/api/users", {"username": "viewer1", "role": "viewer", "password": "viewer-password-1"})
        viewer = Client(srv)
        viewer.login("viewer1", "viewer-password-1")
        viewer.post("/api/password", {"current_password": "viewer-password-1", "new_password": "viewer-password-2"})
        self.assertEqual(viewer.get("/api/monitor?namespace=shop")[0], 403)
        self.assertEqual(viewer.get("/api/topology?namespace=shop")[0], 403)


@unittest.skipUnless(shutil.which("kubectl"), "kubectl not installed")
class InClusterTests(unittest.TestCase):
    def setup_cluster(self, **kw):
        srv = fake.make(only_ns="shop", **kw)
        self.addCleanup(srv.shutdown)
        sa = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, sa, True)
        (sa / "ca.crt").write_bytes(base64.b64decode(srv.ca))
        (sa / "token").write_text("good-token")
        (sa / "namespace").write_text("shop")
        env = mock.patch.dict(os.environ, {"KUBERNETES_SERVICE_HOST": "127.0.0.1", "KUBERNETES_SERVICE_PORT": str(srv.server_address[1])})
        env.start()
        self.addCleanup(env.stop)
        return srv, sa

    def test_scan_is_limited_to_the_namespace_and_skips_cluster_checks(self):
        srv, sa = self.setup_cluster()
        s = settings(in_cluster=True, sa_dir=str(sa), trivy_bin="trivy-not-installed")
        mgr = ConnectionManager(s)
        self.addCleanup(mgr.disconnect)
        conn = mgr.connect_in_cluster()
        engine = Engine(s, Store(":memory:"))
        scan = engine.start(conn, "full", None, ["kube-system"])  # a requested namespace cannot widen the scope
        while scan.status == "running":
            threading.Event().wait(0.05)
        self.assertEqual(scan.namespaces, ["shop"])
        self.assertEqual({f["namespace"] for f in scan.findings}, {"shop", ""})  # "" is the cluster version
        for check in REGISTRY.values():
            self.assertEqual(scan.results[check.id]["status"] == "skipped", needs_cluster_access(check), check.id)
        for check_id in ("WL-002", "NET-001", "SEC-003", "LOG-002"):
            self.assertEqual(scan.results[check_id]["status"], "failed", check_id)
        self.assertNotIn("passed", {scan.results[i]["status"] for i in ("RB-001", "RB-002")})  # cluster roles unseen
        self.assertNotIn("MUTATE", {m for m, _ in srv.state["requests"]})

    def test_start_connects_scans_and_collects_metrics(self):
        srv, sa = self.setup_cluster()
        app = App(settings(in_cluster=True, sa_dir=str(sa), scan_on_start="quick"), Store(":memory:"))
        self.addCleanup(app.conns.disconnect)
        stop = threading.Event()
        worker = threading.Thread(target=in_cluster_start, args=(app, stop), daemon=True)
        worker.start()
        for _ in range(600):
            if app.monitor.history and app.engine.scans and all(x.status != "running" for x in app.engine.scans.values()):
                break
            stop.wait(0.05)
        stop.set()
        worker.join(5)
        self.assertEqual([x.status for x in app.engine.scans.values()], ["completed"])
        view = app.monitor.view(app.conns.current, "shop")
        self.assertTrue(view["metrics"])
        self.assertEqual(view["totals"]["pods"], 3)
        self.assertGreater(view["totals"]["cpu"], 0)
        self.assertEqual(app.conns.current.info()["method"], "in-cluster")

    def test_without_metrics_server(self):
        _, sa = self.setup_cluster(metrics=False)
        mgr = ConnectionManager(settings(in_cluster=True, sa_dir=str(sa)))
        self.addCleanup(mgr.disconnect)
        snap = monitor.snapshot(mgr.connect_in_cluster().collector, "shop")
        self.assertFalse(snap["metrics"])
        self.assertEqual(len(snap["pods"]), 3)

    def test_not_in_a_cluster(self):
        with self.assertRaises(ConnectError):
            ConnectionManager(settings()).connect_in_cluster()


if __name__ == "__main__":
    unittest.main()
