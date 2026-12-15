import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from tests.helpers import *  # noqa: F401,F403
from agent import kubeshield_agent as agent
from kubeshield import hostcli
from kubeshield.connections import AgentClient, ConnectError, ConnectionManager, cloud_kubeconfig
from kubeshield.hostcli import HostCLIError, LocalHost

HAS_KUBECTL = bool(shutil.which("kubectl"))
CA = "QUJDRA=="
FLAT = """apiVersion: v1
kind: Config
current-context: good
clusters:
- {name: c1, cluster: {server: "https://127.0.0.1:1", certificate-authority-data: QUJDRA==}}
users:
- {name: u-token, user: {token: abc}}
- {name: u-exec, user: {exec: {apiVersion: client.authentication.k8s.io/v1beta1, command: gke-gcloud-auth-plugin}}}
- {name: u-file, user: {client-certificate: /home/me/x.crt, client-key: /home/me/x.key}}
contexts:
- {name: good, context: {cluster: c1, user: u-token}}
- {name: gke, context: {cluster: c1, user: u-exec}}
- {name: files, context: {cluster: c1, user: u-file}}
"""


@unittest.skipUnless(HAS_KUBECTL, "kubectl not installed")
class KubeconfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.mgr = ConnectionManager(settings(tmp_dir=self.tmp))

    def test_contexts_are_classified(self):
        info = self.mgr.inspect_kubeconfig(FLAT)
        by = {c["name"]: c for c in info["contexts"]}
        self.assertTrue(by["good"]["usable"])
        self.assertIn("exec", by["gke"]["problem"])
        self.assertIn("flatten", by["files"]["problem"])
        self.assertEqual(os.listdir(self.tmp), [])  # inspection leaves nothing behind

    def test_rejects_garbage_and_oversize(self):
        for bad in ("", "   ", "not: [valid", "x" * (1024 * 1024 + 1)):
            with self.assertRaises(ConnectError):
                self.mgr.inspect_kubeconfig(bad)

    def test_unusable_context_cannot_connect(self):
        with self.assertRaises(ConnectError):
            self.mgr.connect_kubeconfig(FLAT, "gke")

    def test_failed_connect_cleans_temp_credentials(self):
        with self.assertRaises(ConnectError) as cm:
            self.mgr.connect_kubeconfig(FLAT, "good")  # nothing listens on 127.0.0.1:1
        self.assertIn("reach", str(cm.exception).lower())
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertIsNone(self.mgr.current)

    def test_disconnect_removes_credentials(self):
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        (d / "kubeconfig").write_text("secret")
        from kubeshield.connections import Connection
        from kubeshield.demo import DemoKube
        conn = Connection(settings(), DemoKube(), "x", "kubeconfig", None, "c", str(d), demo=True)
        self.mgr.current = conn
        self.mgr.disconnect()
        self.assertFalse(d.exists())
        self.assertIsNone(self.mgr.current)


class CloudKubeconfigTests(unittest.TestCase):
    def test_builds_token_kubeconfig_without_exec(self):
        cfg = cloud_kubeconfig({"server": "https://1.2.3.4", "ca": CA, "token": "tok"})
        self.assertEqual(cfg["users"][0]["user"], {"token": "tok"})
        self.assertNotIn("exec", json.dumps(cfg))

    def test_invalid_ca_rejected(self):
        with self.assertRaises(ConnectError):
            cloud_kubeconfig({"server": "https://x", "ca": "!!notbase64", "token": "t"})

    def test_cloud_credentials_never_in_connection_info(self):
        from kubeshield.connections import Connection
        from kubeshield.demo import DemoKube
        info = Connection(settings(), DemoKube(), "n", "gke", "GKE", None, None, demo=True, expires_at=time.time() + 900).info()
        self.assertNotIn("token", json.dumps(info).lower())
        self.assertLessEqual(info["credentials_expire_in"], 900)

    def test_expired_credentials_are_refreshed_in_place(self):
        from kubeshield.connections import Connection
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = Path(tmp) / "kubeconfig"
        path.write_text("old")
        kube = mock.Mock(kubeconfig=str(path))
        conn = Connection(settings(), kube, "n", "gke", "GKE", None, None, demo=True, expires_at=time.time() + 10,
                          refresher=lambda: {"server": "https://s", "ca": CA, "token": "NEW", "expires_at": time.time() + 1500})
        conn.ensure_fresh()
        self.assertIn("NEW", path.read_text())
        self.assertGreater(conn.expires_at, time.time() + 1000)

    def test_refresh_failure_surfaces_as_credentials_expired(self):
        from kubeshield.connections import Connection

        def bad():
            raise HostCLIError("x", "not_authenticated")
        conn = Connection(settings(), mock.Mock(kubeconfig="/nope"), "n", "gke", "GKE", None, None, demo=True, expires_at=time.time() - 1, refresher=bad)
        with self.assertRaises(ConnectError) as cm:
            conn.ensure_fresh()
        self.assertEqual(cm.exception.code, "credentials_expired")


class HostCLITests(unittest.TestCase):
    def test_argument_validation_blocks_injection(self):
        for kind, bad in [("project", "x; rm -rf /"), ("project", "$(id)"), ("gke_cluster", "a b"), ("location", "../etc"), ("subscription", "not-a-guid"),
                          ("resource_group", "rg`id`"), ("aks_cluster", "-flag"), ("project", None), ("project", ["a"])]:
            with self.assertRaises(HostCLIError, msg=(kind, bad)):
                hostcli.valid(kind, bad)
        hostcli.valid("project", "my-project-123")
        hostcli.valid("location", "us-central1-a")

    def test_only_gcloud_and_az_are_runnable_and_no_shell(self):
        with self.assertRaises(AssertionError):
            hostcli.run("bash", ["-c", "id"])
        seen = {}

        def fake(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return mock.Mock(returncode=0, stdout="[]", stderr="")
        with mock.patch("shutil.which", lambda b: "/usr/bin/" + b), mock.patch("subprocess.run", fake):
            LocalHost().list_clusters("gke", {"project": "my-project-1"})
        self.assertIsInstance(seen["cmd"], list)
        self.assertFalse(seen["kw"].get("shell"))
        self.assertIsNotNone(seen["kw"]["timeout"])

    def test_missing_cli_reports_not_installed(self):
        with mock.patch("shutil.which", lambda b: None):
            with self.assertRaises(HostCLIError) as cm:
                hostcli.run("gcloud", ["version"])
            self.assertEqual(cm.exception.code, "not_installed")
            st = LocalHost().status()
            self.assertFalse(st["gcloud"]["installed"])
            self.assertIn("hint", st["az"])

    def test_not_authenticated_is_detected_and_tokens_redacted(self):
        err = "ERROR: Reauthentication failed. ya29." + "x" * 50
        with mock.patch("shutil.which", lambda b: "/x/" + b), mock.patch("subprocess.run", return_value=mock.Mock(returncode=1, stdout="", stderr=err)):
            with self.assertRaises(HostCLIError) as cm:
                hostcli.run("gcloud", ["auth", "print-access-token"])
        self.assertEqual(cm.exception.code, "not_authenticated")
        self.assertNotIn("ya29", str(cm.exception))

    def test_gke_credentials_shape(self):
        outs = iter([json.dumps({"endpoint": "34.1.2.3", "masterAuth": {"clusterCaCertificate": CA}, "status": "RUNNING"}), "ya29.token\n"])
        with mock.patch("shutil.which", lambda b: "/x/" + b), mock.patch("subprocess.run", lambda *a, **k: mock.Mock(returncode=0, stdout=next(outs), stderr="")):
            c = LocalHost().credentials("gke", {"project": "my-project-1", "cluster": "c1", "location": "us-east4"})
        self.assertEqual(c["server"], "https://34.1.2.3")
        self.assertLess(c["expires_at"] - time.time(), 1600)

    def test_aks_rejects_local_account_clusters(self):
        with mock.patch("shutil.which", lambda b: "/x/" + b), mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout=json.dumps({"location": "x"}), stderr="")):
            with self.assertRaises(HostCLIError) as cm:
                LocalHost().credentials("aks", {"resource_group": "rg", "cluster": "c1"})
        self.assertEqual(cm.exception.code, "unsupported")

    def test_unsupported_provider(self):
        with self.assertRaises(HostCLIError):
            LocalHost().credentials("eks", {})


class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
        cls.srv.token = "agent-token"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_requires_token(self):
        for tok in ("", "wrong"):
            with self.assertRaises(HostCLIError) as cm:
                AgentClient(self.url, tok).status() if tok else AgentClient(self.url, "").status()
            self.assertIn(cm.exception.code, ("agent_unauthorized", "agent_not_configured"))

    def test_no_endpoint_runs_arbitrary_commands(self):
        import urllib.request
        for path in ("/v1/run", "/v1/exec", "/"):
            req = urllib.request.Request(self.url + path, data=b'{"cmd":"id"}', headers={"Authorization": "Bearer agent-token"}, method="POST")
            try:
                urllib.request.urlopen(req)
                self.fail(path)
            except urllib.error.HTTPError as e:
                self.assertEqual(e.code, 404)

    def test_invalid_arguments_rejected_before_any_cli_runs(self):
        with mock.patch("subprocess.run") as run:
            with self.assertRaises(HostCLIError) as cm:
                AgentClient(self.url, "agent-token").credentials("gke", {"project": "x;id", "cluster": "c", "location": "us-east4"})
            self.assertEqual(cm.exception.code, "invalid_argument")
            run.assert_not_called()

    def test_unreachable_agent_message(self):
        with self.assertRaises(HostCLIError) as cm:
            AgentClient("http://127.0.0.1:1", "t").status()
        self.assertEqual(cm.exception.code, "agent_unreachable")

    def test_oversized_body_rejected(self):
        import urllib.request
        req = urllib.request.Request(self.url + "/v1/clusters", data=b"x" * 10000, headers={"Authorization": "Bearer agent-token"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
