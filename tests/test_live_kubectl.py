"""Runs the REAL kubectl wrapper against a fake API server (no Kubernetes cluster needed)."""
import json
import shutil
import tempfile
import unittest

from tests import fake_apiserver as fake
from tests.helpers import *  # noqa: F401,F403
from kubeshield.connections import ConnectError, ConnectionManager


@unittest.skipUnless(shutil.which("kubectl"), "kubectl not installed")
class LiveKubectlTests(unittest.TestCase):
    def connect(self, srv, **kw):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        mgr = ConnectionManager(settings(tmp_dir=tmp, **kw))
        self.addCleanup(mgr.disconnect)
        return mgr, mgr.connect_kubeconfig(fake.kubeconfig(srv), "fake")

    def test_live_scan_matches_demo_scan_and_is_strictly_read_only(self):
        srv = fake.make()
        self.addCleanup(srv.shutdown)
        mgr, conn = self.connect(srv)
        live = run_scan(conn.collector, "quick")
        demo = run_scan(DemoKube(), "quick")
        key = lambda s: sorted((f["check_id"], f["resource"], f["namespace"]) for f in s.findings)  # noqa: E731
        self.assertEqual(key(live), key(demo))
        self.assertEqual({k: v["status"] for k, v in live.results.items() if k not in ("CL-001", "CL-002", "CL-030", "ND-001")},
                         {k: v["status"] for k, v in demo.results.items() if k not in ("CL-001", "CL-002", "CL-030", "ND-001")})
        methods = {m for m, _ in srv.state["requests"]}
        self.assertTrue(methods <= {"GET", "POST"}, methods)  # POST only for SelfSubjectAccessReview
        self.assertTrue(all("selfsubjectaccessreviews" in p for m, p in srv.state["requests"] if m == "POST"))

    def test_secret_values_never_leave_the_api_server(self):
        srv = fake.make()
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        scan = run_scan(conn.collector, "full", trivy_bin="trivy-not-installed")
        self.assertEqual(scan.results["IMG-005"]["status"], "not_assessed")
        self.assertNotIn(fake.CANARY, json.dumps(scan.findings) + json.dumps(scan.results))
        secrets_req = [p for m, p in srv.state["requests"] if "/secrets" in p]
        self.assertTrue(secrets_req)  # metadata was listed (names/types only), values are dropped by kubectl's jsonpath

    def test_forbidden_resources_are_not_assessed(self):
        srv = fake.make(forbidden={"clusterrolebindings"})
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        scan = run_scan(conn.collector, "quick")
        self.assertEqual(scan.results["RB-001"]["status"], "not_assessed")
        self.assertIn("list clusterrolebindings", scan.summary["missing_permissions"])

    def test_cluster_wide_pod_denial_falls_back_per_namespace(self):
        srv = fake.make(cluster_wide_pods_forbidden=True, forbidden_ns={"payments"})
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        scan = run_scan(conn.collector, "quick")
        self.assertEqual(scan.results["WL-001"]["status"], "failed")  # data from allowed namespaces
        self.assertIn("payments", scan.results["WL-001"]["reason"])    # and the gap is disclosed

    def test_bad_token_is_credentials_expired_and_cleans_up(self):
        srv = fake.make(token="other")
        self.addCleanup(srv.shutdown)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        mgr = ConnectionManager(settings(tmp_dir=tmp))
        with self.assertRaises(ConnectError) as cm:
            mgr.connect_kubeconfig(fake.kubeconfig(srv, "good-token"), "fake")
        self.assertEqual(cm.exception.code, "credentials_expired")
        import os
        self.assertEqual(os.listdir(tmp), [])

    def test_namespace_and_pod_discovery_live(self):
        from kubeshield import discovery
        srv = fake.make()
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        ns = discovery.namespaces(conn.collector)
        self.assertEqual({n["name"]: n["pods"] for n in ns["items"]}["shop"], 3)
        self.assertEqual(discovery.pods(conn.collector, "shop", "api")["total"], 1)
        self.assertEqual(discovery.overview(conn.collector)["provider"], "GKE (Google Cloud)")

    def test_connection_info_has_no_credentials(self):
        srv = fake.make()
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        self.assertNotIn("good-token", json.dumps(conn.info()))


if __name__ == "__main__":
    unittest.main()
