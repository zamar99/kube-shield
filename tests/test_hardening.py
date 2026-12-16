"""One test per attack found in the security review."""
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock

from kubeshield import auth, detector, logscan, server
from kubeshield.config import Settings
from kubeshield.hostcli import HostCLIError, valid
from kubeshield.redact import redact
from kubeshield.scanners import images
from kubeshield.store import Store

from .helpers import start_server

PASSWORD = "correct-horse-battery"


class SignInTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(auth, "ITERATIONS", 1000)
        patch.start()
        self.addCleanup(patch.stop)
        self.accounts = auth.Accounts(Store(":memory:"))
        self.accounts.store.add_user("admin", auth.hash_password(PASSWORD), "admin", must_change=False)

    def attempt(self, user, password, address="10.0.0.1"):
        try:
            self.accounts.authenticate(user, password, address)
            return "in"
        except auth.AuthError as e:
            return e.code

    def test_parallel_guesses_cannot_beat_the_limit(self):
        out = []
        threads = [threading.Thread(target=lambda i=i: out.append(self.attempt("admin", f"guess-{i:04d}-xx"))) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(out.count("invalid_credentials"), auth.MAX_FAILS)
        self.assertEqual(out.count("locked"), 40 - auth.MAX_FAILS)

    def test_a_stranger_cannot_lock_the_admin_out(self):
        for _ in range(20):
            self.attempt("admin", "wrong-password", "203.0.113.9")
        self.assertEqual(self.attempt("admin", PASSWORD, "10.0.0.1"), "in")

    def test_flooding_names_does_not_reset_a_lockout(self):
        for _ in range(auth.MAX_FAILS):
            self.attempt("admin", "wrong-password")
        for i in range(6000):
            self.attempt(f"user{i}", "x", "203.0.113.9")
        self.assertEqual(self.attempt("admin", PASSWORD), "locked")

    def test_oversized_username_is_not_kept(self):
        self.attempt("a" * 100_000, "x")
        self.assertLess(len(repr(self.accounts.fails)), 1000)

    def test_easy_passwords_refused(self):
        for bad in ("aaaaaaaaaaaa", "password123", "ababababab"):
            with self.assertRaises(auth.AuthError):
                auth.check_password_policy(bad, "admin")


class HostileInputTests(unittest.TestCase):
    """Text written by anyone who can run a pod must not stall the scanner. Generous bounds: before the fixes
    these took seconds to minutes."""

    def timed(self, fn, *args):
        start = time.monotonic()
        result = fn(*args)
        self.assertLess(time.monotonic() - start, 2.0)
        return result

    def test_log_line(self):
        for unit in ("a=", "password=", "password=****,"):
            self.timed(logscan.scan_line, (unit * 20000)[:20000])

    def test_configmap_value_and_env_name(self):
        self.timed(detector.candidates, "a=" * 500_000)
        self.timed(detector.candidates, "password=<" * 100_000)
        self.timed(detector.sensitive, "A" * 1_000_000)

    def test_redacting_huge_evidence(self):
        self.timed(redact, "eyJ" * 400_000)

    def test_secret_after_junk_is_still_found(self):
        self.assertTrue(logscan.scan_line("a=" * 5000 + " db_password=Zk8q2LmPx9"))
        self.assertEqual(detector.candidates("a=" * 5000 + " db_password=Zk8q2LmPx9"), {"Zk8q2LmPx9"})

    def test_time_budget_keeps_newest_lines_and_reports_the_gap(self):
        clock = iter([0, 0, 10, 10, 10])
        with mock.patch.object(logscan.time, "monotonic", lambda: next(clock)):
            hits, finished = logscan.scan_text_within("password=Zk8q2LmPx9\nfine\npassword=Qm4t7RsVw1", 5)
        self.assertFalse(finished)
        self.assertEqual([h.line for h in hits], [3])


class ImageScanTests(unittest.TestCase):
    def env_for(self, image, trusted=()):
        data = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"TRIVY_USERNAME": "u", "TRIVY_PASSWORD": "p", "KUBESHIELD_AGENT_TOKEN": "t"}):
            return images._trivy_env(Settings(trusted_registries=list(trusted), data_dir=data), image)

    def test_registry_password_only_for_trusted_registries(self):
        for image in ("evil.example.net/x:1", "nginx", "registry.example.com.evil.net/x"):
            self.assertNotIn("TRIVY_PASSWORD", self.env_for(image, ["registry.example.com"]))
        self.assertNotIn("TRIVY_PASSWORD", self.env_for("evil.example.net/x:1"))
        env = self.env_for("registry.example.com/app:1", ["registry.example.com"])
        self.assertEqual(env["TRIVY_PASSWORD"], "p")
        self.assertNotIn("KUBESHIELD_AGENT_TOKEN", env)

    def test_flag_like_image_never_reaches_trivy(self):
        with mock.patch.object(images.shutil, "which", return_value="/bin/trivy"), mock.patch.object(images.subprocess, "run") as run:
            for image in ("--output=/data/kubeshield.db", "-h", "http://x/y", "a b"):
                self.assertIn("error", images.trivy_scan(Settings(), image))
            run.assert_not_called()


class ServerHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start_server()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def send(self, request: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(request)
            out = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return out
                out += chunk

    def host(self):
        return next(iter(self.srv.app.settings.allowed_hosts))

    def test_security_headers(self):
        head = self.send(f"GET / HTTP/1.0\r\nHost: {self.host()}\r\n\r\n".encode()).split(b"\r\n\r\n")[0]
        self.assertIn(b"X-Frame-Options: DENY", head)
        self.assertNotIn(b"Python", head)

    def test_anonymous_body_is_small(self):
        sid = self.srv.app.new_session()
        # headers only: the server must refuse on the declared size without reading any of it
        reply = self.send(f"POST /api/login HTTP/1.0\r\nHost: {self.host()}\r\nOrigin: http://{self.host()}\r\nCookie: ks_sid={sid}\r\n"
                          f"Content-Type: application/json\r\nContent-Length: 100000\r\n\r\n".encode())
        self.assertIn(b" 413 ", reply.split(b"\r\n")[0])

    def test_trickling_client_is_disconnected(self):
        with mock.patch.object(server, "REQUEST_DEADLINE", 1):
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
                s.sendall(b"GET / HTTP/1.0\r\nX-Slow: ")
                start = time.monotonic()
                try:
                    while s.recv(4096):
                        pass
                except OSError:
                    pass
                self.assertLess(time.monotonic() - start, 5)

    def test_connections_are_capped(self):
        slots, self.srv.slots = self.srv.slots, threading.BoundedSemaphore(1)
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=10):
                time.sleep(0.3)
                try:
                    reply = self.send(f"GET / HTTP/1.0\r\nHost: {self.host()}\r\n\r\n".encode())
                except OSError:
                    reply = b""
                self.assertEqual(reply, b"")
        finally:
            time.sleep(0.3)
            self.srv.slots = slots


class MiscTests(unittest.TestCase):
    def test_database_is_private(self):
        path = os.path.join(tempfile.mkdtemp(), "k.db")
        open(path, "w").close()
        os.chmod(path, 0o644)
        Store(path)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_cloud_arguments(self):
        for kind, value in (("project", "my-project\n"), ("resource_group", "--debug")):
            with self.assertRaises(HostCLIError):
                valid(kind, value)


if __name__ == "__main__":
    unittest.main()
