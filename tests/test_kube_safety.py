import os
import threading
import time
import unittest
from unittest import mock

from tests.helpers import *  # noqa: F401,F403
from kubeshield.kube import Denied, Kube, KubeError, Snapshot, Unauthorized, classify


class GuardTests(unittest.TestCase):
    def test_mutating_verbs_are_blocked(self):
        for args in (["delete", "pod", "x"], ["apply", "-f", "x.yaml"], ["patch", "deploy", "x"], ["create", "secret", "x"], ["exec", "p", "--", "sh"],
                     ["edit", "deploy", "x"], ["config", "view"], ["auth", "reconcile", "-f", "x"], ["replace", "-f", "x"], []):
            with self.assertRaises(KubeError, msg=args):
                Kube.guard(args)

    def test_read_verbs_and_can_i_allowed(self):
        for args in (["get", "pods", "-o", "json"], ["version"], ["auth", "can-i", "list", "pods"], ["get", "--raw", "/version"]):
            Kube.guard(args)

    def test_secret_contents_cannot_be_read(self):
        for args in (["get", "secrets", "-o", "json"], ["get", "secret", "x", "-o", "yaml"], ["get", "pods,secrets", "-o", "json"], ["get", "secrets.v1", "-o", "json"],
                     ["get", "secrets", "-o", "jsonpath={.items[*].data}"]):
            with self.assertRaises(KubeError, msg=args):
                Kube.guard(args)

    def test_secret_metadata_query_is_allowed(self):
        k = Kube("/tmp/x")
        Kube.guard(k._args("secrets", ["-A"]))

    def test_kubeconfig_is_always_explicit_and_env_is_clean(self):
        seen = {}

        def fake(cmd, **kw):
            seen["cmd"], seen["env"] = cmd, kw["env"]
            return mock.Mock(returncode=0, stdout="{}", stderr="")
        with mock.patch.dict(os.environ, {"KUBECONFIG": "/home/u/.kube/config", "KUBE_FOO": "1"}), mock.patch("subprocess.run", fake):
            Kube("/tmp/private/kubeconfig").run("get", "pods")
        self.assertEqual(seen["cmd"][1:3], ["--kubeconfig", "/tmp/private/kubeconfig"])
        self.assertFalse(any(k.startswith("KUBE") for k in seen["env"]))
        self.assertNotIn(".kube/config", " ".join(seen["cmd"]))

    def test_error_classification(self):
        self.assertIsInstance(classify('Error from server (Forbidden): pods is forbidden: User "x" cannot list'), Denied)
        self.assertIsInstance(classify("error: You must be logged in to the server (Unauthorized)"), Unauthorized)
        self.assertEqual(classify("Unable to connect to the server: dial tcp 1.2.3.4:443: i/o timeout").code, "unreachable")

    def test_errors_never_echo_tokens(self):
        e = classify("Unauthorized: bearer ya29." + "a" * 60)
        self.assertNotIn("ya29", str(e))

    def test_snapshot_single_flight(self):
        calls = []

        class Src:
            def list(self, kind, ns=None):
                calls.append(kind)
                time.sleep(0.05)
                return Fetch([1])
        from kubeshield.kube import Fetch
        snap = Snapshot(Src())
        ts = [threading.Thread(target=lambda: snap.list("pods")) for _ in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(calls, ["pods"])


class PermissionFallbackTests(unittest.TestCase):
    def test_cluster_wide_denied_falls_back_per_namespace(self):
        k = Kube("/tmp/x")

        def fetch(args):
            from kubeshield.kube import Fetch
            if "-A" in args:
                return Fetch(denied=True, error="forbidden")
            ns = args[args.index("-n") + 1] if "-n" in args else None
            if ns == "secret-ns":
                return Fetch(denied=True, error="forbidden")
            return Fetch(items=[{"metadata": {"namespace": ns, "name": "p"}}] if ns else [{"metadata": {"name": "a"}}, {"metadata": {"name": "secret-ns"}}])
        k._fetch = fetch
        k._ns_cache = ["a", "secret-ns"]
        out = k.list("pods")
        self.assertFalse(out.denied)
        self.assertEqual(len(out.items), 1)
        self.assertTrue(any("secret-ns" in p for p in out.partial))


if __name__ == "__main__":
    unittest.main()
