import base64
import json
import time
import unittest

from kubeshield import logscan, report
from kubeshield.demo import LOGS, DemoKube
from kubeshield.kube import Denied, Kube, KubeError
from tests import fake_apiserver as fake
from tests.helpers import *  # noqa: F401,F403
from tests import test_live_kubectl as live

# Fake credentials are assembled from pieces so secret scanners do not mistake this file for a leak.
A = "Ab3" * 30
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NSJ9" + "." + "s1gnaturevalue123456"
BASIC = base64.b64encode(b"alice:Sup3rS3cret!").decode()

KEYS = {
    "private key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "AWS access key ID": "using key AKIA" + "IOSFODNN7EXAMPLE",
    "GitHub token": "cloning with ghp_" + A[:36],
    "GitLab token": "glpat-" + A[:24],
    "Slack token": "slack xoxb-" + "1234567890-" + A[:16],
    "Slack webhook URL": "post https://hooks.slack.com/services/T" + "00000000/B" + "00000000/" + A[:24],
    "Google API key": "key AIza" + A[:35],
    "Google OAuth access token": "ya29." + A[:60],
    "Stripe live key": "sk_live_" + A[:24],
    "Anthropic API key": "sk-ant-" + A[:40],
    "OpenAI API key": "sk-proj-" + A[:40],
    "SendGrid API key": "SG." + A[:22] + "." + A[:43],
    "npm token": "npm_" + A[:36],
    "Azure storage account key": "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + A[:86] + "==",
}
VALUES = [  # (line, secret that must not be echoed)
    ("password=hunter2hunter", "hunter2hunter"),
    ('Password is Hunter2!x', 'Hunter2!x'),
    ('the password was set to s3cretPass1', 's3cretPass1'),
    ('--password=Sup3rS3cret --user=root', 'Sup3rS3cret'),
    ('mysql -u root -pSup3rS3cret', 'Sup3rS3cret'),
    ('curl -u admin:Sup3rS3cret http://x/y', 'Sup3rS3cret'),
    ('password => Sup3rS3cret9', 'Sup3rS3cret9'),
    ('<password>Sup3rS3cret9</password>', 'Sup3rS3cret9'),
    ('password=Sup3r&S3cret', 'Sup3r&S3cret'),
    ("env: {'DB_PASS': 'Sup3rS3cret9'}", 'Sup3rS3cret9'),
    ('{"log":"{\\"password\\":\\"Sup3rS3cret9\\"}"}', 'Sup3rS3cret9'),
    ('Set-Cookie: session=abc123def456ghi789; HttpOnly', 'abc123def456'),
    ('requirepass Sup3rS3cret9', 'Sup3rS3cret9'),
    ('\x1b[32mpassword\x1b[0m=Sup3rS3cret9', 'Sup3rS3cret9'),
    ("config dump: db_password=hunter2hunter retries=3", "hunter2hunter"),
    ("error: auth: token=Zx81kQp0aa while calling api", "Zx81kQp0aa"),
    ("GET /login?user=a&password=hunter2hunter HTTP/1.1", "hunter2hunter"),
    ("DB_PASSWORD=swordfish", "swordfish"),
    ("2026-01-01 INFO connecting db_password='p@ss w0rd!'", "p@ss w0rd!"),
    ('{"level":"info","password":"correcthorse"}', "correcthorse"),
    ('2026-01-01T00:00:00Z stdout {"user":{"apiKey":"k9d8f7g6h5j4"}}', "k9d8f7g6h5j4"),
    ('{"clientSecret": "Zx9!aaQ1pLm"}', "Zx9!aaQ1pLm"),
    ('{"pwd": 84736251}', "84736251"),
    ("spring.datasource.password=Qwerty123", "Qwerty123"),
    ("AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
    ("x-api-key: 7f3a9c1e5b2d4f60", "7f3a9c1e5b2d4f60"),
    ("refresh_token: 1//0gAbC123def456ghi", "0gAbC123def456"),
    ("postgres://app:S3cr3tPass@db.internal:5432/shop", "S3cr3tPass"),
    ("redis://:onlypassword1@redis:6379/0", "onlypassword1"),
    ("mongodb+srv://u:" + "pA55word@cluster0.mongodb.net/x", "pA55word"),
    ("GET /cb?sig=" + "a1B2c3D4" * 6 + " 200", "a1B2c3D4a1B2"),
    ("Authorization: Basic " + BASIC, BASIC),
    ("headers: {'Authorization': 'Bearer abc123def456ghi789'}", "abc123def456ghi789"),
    ("sending Bearer 9f8e7d6c5b4a39281706abcdef", "9f8e7d6c5b4a"),
    ("token " + JWT, "s1gnaturevalue123456"),
]
BENIGN = [
    "GET /health 200 12ms", "starting server on :8080", "password: incorrect for user alice", "Password reset successfully for bob",
    "token expired, refreshing", "token: expired", "error: token: signature verification failed", "secret \"default/my-tls\" not found",
    "secret=kube-system/bootstrap-token", "loaded secret=my-tls-secret", "secretName=my-tls-secret", "secret_name: db-credentials",
    "token_type=Bearer", "token_count=1500", "total_tokens: 500000", "password_length=16", "password_policy=strict123",
    "credential_id=abc123def456", "session_id=abc123def456 request_id=9f8e7d6c5b", "key_id=AB12CD34EF", "public_key=MIIBIjANBgkqhkiG9w0BAQ",
    "cache key=user:12345:profile", "primary_key=918273645", "next_token=eyJvZmZzZXQiOjEwfQ", "continuation_token=abc123def456",
    "token_file=/var/run/secrets/kubernetes.io/serviceaccount/token", "password_file: /etc/creds/password", "private_key_path=./certs/tls.key",
    "password=***", "password=<redacted>", "password=[FILTERED]", "password=xxxxxxxx", "api_key=${API_KEY}", "password=$(DB_PASSWORD)",
    "token={{ .Values.token }}", "password=%s", "password=null", "token=undefined", "secret=true", "password=", "password=abc",
    "token=12345678", "Authorization: Bearer <token>", "Authorization: Basic authentication required", "WWW-Authenticate: Bearer realm=\"registry\"",
    "using bearer authentication for upstream", "connecting to postgres://app:***@db:5432/shop", "connecting to postgres://db:5432/shop",
    "https://user@example.com/path", "git@github.com:org/repo.git", "http://10.0.0.1:8080/api", "sha256:" + "a" * 64,
    "image digest sha256:9f8e7d6c5b4a39281706abcdefabcdefabcdefabcdefabcdefabcdefabcdefab", "uuid 550e8400-e29b-41d4-a716-446655440000",
    'level=info msg="Successfully acquired lease" lock=kube-system/kube-scheduler', 'I0101 reflector.go:255] Listing and watching *v1.Secret',
    'E0101 secret.go:192] Couldn\'t get secret default/regcred: secret "regcred" not found', "MountVolume.SetUp failed for volume \"token\" : object not registered",
    '{"level":"info","msg":"authenticated","user":"alice","token_ttl":3600}', "bypass: enabled123", "compass=northwest1", "tokenizer: cl100k_base",
    "max_tokens=4096", "AKIAexample is not a key", "ghp_tooShort", "eyJhbGci.truncated", "sk-short",
    'password authentication failed for user "app"',
    'FATAL: password authentication is disabled',
    'secret: kubernetes.io/tls',
    'Secret: resourceVersion=12345678',
    'token=system:serviceaccount',
    'token: rotation enabled',
    'api_key=not_configured',
    'password=not_set',
    'auth_token=anonymous',
    'secret=optional-config',
    'Mounted secret="ns/name"',
    'token: Unauthorized',
    'token_endpoint: https://idp/token',
    'Using token: from-environment',
    'password: ********',
    'secret sync took 123456us token=nil',
    'password=Password',
    'pwd=/home/app',
    'PWD=/usr/src/app',
    'oldpwd=/tmp',
    'token: 0x1f3a9c',
    'token=EOF',
    'password: required, minLength: 8',
    'DB_PASSWORD_FILE=/run/secrets/db',
    'secret_version: 1234567',
    'api_key: missing!',
    'token: n/a',
    'credentials: aws-sdk-default-chain',
    'password: hashed=bcrypt',
    'tests pass: 120/120',
    'pass=true',
    'curl -s http://x/health',
    'mysql -u root -p',
    'mysqld: ready for connections',
    'the password is required',
    'password is incorrect',
    'Cookie: theme=dark; lang=en',
    'session affinity=ClientIP',
]


class DetectionTests(unittest.TestCase):
    def test_every_key_format_is_found(self):
        for label, line in KEYS.items():
            hits = logscan.scan_line("2026-01-01T00:00:00Z " + line)
            self.assertIn(("key", label), hits, label)

    def test_passwords_tokens_and_connection_strings_are_found_without_echoing_them(self):
        for line, secret in VALUES:
            hits = logscan.scan_line(line)
            self.assertTrue(hits, line)
            self.assertNotIn(secret, json.dumps(hits), line)

    def test_ordinary_log_lines_are_not_flagged(self):
        flagged = {line: logscan.scan_line(line) for line in BENIGN if logscan.scan_line(line)}
        self.assertEqual(flagged, {})

    def test_line_numbers(self):
        text = "ok\nok\npassword=hunter2hunter\nok\nkey AKIA" + "IOSFODNN7EXAMPLE\n"
        self.assertEqual(sorted((h.line, h.tier) for h in logscan.scan_text(text)), [(3, "value"), (5, "key")])

    def test_field_names_cannot_smuggle_values(self):
        for tier, label in logscan.scan_line('{"my\\nweird <b> password": "hunter2hunter"}'):
            self.assertNotIn("<", label)
            self.assertNotIn("hunter2", label)

    def test_hostile_input_is_fast_and_does_not_crash(self):
        lines = ["a" * 1_000_000, "a://" + "b" * 500_000, "password=" + "=" * 200_000, "eyJ" + "a." * 100_000,
                 "{" * 100_000 + "}", "[" * 50_000, "x." * 100_000 + "=1", "Authorization: " * 20_000, "\x00\udcff\ufffd" * 10_000,
                 '{"a":' * 5000 + "1" + "}" * 5000, "token:" + " " * 100_000 + "x", "curl " * 10_000, "mysql " * 10_000, "cookie: " * 10_000,
                 "<password>" * 10_000, "password " * 10_000, "a=b&" * 50_000, "\\\"" * 50_000]
        start = time.time()
        for line in lines:
            logscan.scan_line(line)
        self.assertLess(time.time() - start, 8)

    def test_ten_thousand_normal_lines_are_quick(self):
        text = "\n".join(BENIGN) * (10_000 // len(BENIGN))
        start = time.time()
        logscan.scan_text(text)
        self.assertLess(time.time() - start, 8)


class GuardTests(unittest.TestCase):
    def test_only_listed_raw_paths_are_allowed(self):
        ok = ["/version", "/readyz?verbose", "/api/v1/nodes/n1/proxy/configz",
              "/api/v1/namespaces/shop/pods/web-0/log?container=web&tailLines=1000&limitBytes=100",
              "/api/v1/namespaces/shop/pods/web-0/log?container=web&tailLines=1000&limitBytes=100&previous=true"]
        for path in ok:
            Kube.guard(["get", "--raw", path])
        bad = ["/api/v1/secrets", "/api/v1/namespaces/shop/secrets/x", "/api/v1/namespaces/shop/pods/web-0/exec?command=sh",
               "/api/v1/namespaces/shop/pods/web-0/log?container=web&tailLines=1&limitBytes=1&follow=true",
               "/api/v1/namespaces/shop/pods/../secrets/log?container=web&tailLines=1&limitBytes=1", "/api/v1/nodes/n1/proxy/exec"]
        for path in bad:
            with self.assertRaises(KubeError, msg=path):
                Kube.guard(["get", "--raw", path])
        with self.assertRaises(KubeError):
            Kube.guard(["get", "--raw=/api/v1/secrets"])

    def test_log_names_are_validated(self):
        k = Kube("/nonexistent")
        for ns, pod, c in (("a/b", "p", "c"), ("ns", "p?x=1", "c"), ("ns", "p", "c&follow=true")):
            with self.assertRaises(KubeError):
                k.logs(ns, pod, c, 10, 100)


class Source(DemoKube):
    """Demo cluster with controllable log behaviour."""

    def __init__(self, text=None, fail=None):
        super().__init__()
        self.text, self.fail, self.calls = text, fail or (lambda ns, pod: None), []

    def logs(self, ns, pod, container, lines, limit, previous=False):
        self.calls.append((ns, pod, container, previous))
        error = self.fail(ns, pod)
        if error:
            raise error
        return self.text if self.text is not None else super().logs(ns, pod, container, lines, limit, previous)


def statuses(scan):
    return {cid: scan.results[cid]["status"] for cid in ("LOG-001", "LOG-002")}


class CheckTests(unittest.TestCase):
    def test_demo_findings_and_no_values_anywhere(self):
        scan = run_scan(DemoKube(), "quick")
        found = {(f["check_id"], f["resource"], f["namespace"]) for f in scan.findings if f["check_id"].startswith("LOG")}
        self.assertEqual(found, {("LOG-001", "Deployment/api", "shop"), ("LOG-002", "Deployment/api", "shop"),
                                 ("LOG-002", "Deployment/web", "shop"), ("LOG-002", "Deployment/crashy", "monitoring")})
        crashy = next(f for f in scan.findings if f["check_id"] == "LOG-002" and f["name"] == "crashy")
        self.assertIn("previous instance", crashy["evidence"])
        blob = json.dumps([scan.findings, scan.results, scan.summary])
        meta = scan.public()
        blob += report.render(meta, list(scan.results.values()), scan.findings)
        for secret in ("demo-only-credential", "IOSFODNN7EXAMPLE", "demo0only0token0value"):
            self.assertNotIn(secret, blob)

    def test_nothing_from_the_logs_is_written_to_the_database(self):
        engine = Engine(settings(), Store(":memory:"))
        scan = engine.start(FakeConn(Source(text="harmless-marker-line\npassword=Zq9canaryValue77\n")), "quick")
        while scan.status == "running":
            time.sleep(0.05)
        dump = "\n".join(engine.store.db.iterdump())
        self.assertIn("LOG-002", dump)
        self.assertNotIn("Zq9canaryValue77", dump)
        self.assertNotIn("harmless-marker-line", dump)

    def test_clean_logs_pass(self):
        self.assertEqual(statuses(run_scan(Source(text="\n".join(BENIGN)), "quick")), {"LOG-001": "passed", "LOG-002": "passed"})

    def test_denied_everywhere_is_not_assessed_with_the_missing_permission(self):
        scan = run_scan(Source(fail=lambda ns, pod: Denied("forbidden")), "quick")
        self.assertEqual(statuses(scan), {"LOG-001": "not_assessed", "LOG-002": "not_assessed"})
        self.assertIn(("get", "pods/log"), [tuple(m) for m in scan.results["LOG-001"]["missing"]])
        self.assertIn("get pods/log", scan.summary["missing_permissions"][0] + " ".join(scan.summary["missing_permissions"]))

    def test_partial_access_never_passes_but_still_reports_findings(self):
        denied_shop = lambda ns, pod: Denied("forbidden") if ns == "shop" else None
        clean = run_scan(Source(text="ready\n", fail=denied_shop), "quick")
        self.assertEqual(clean.results["LOG-002"]["status"], "not_assessed")
        self.assertIn("denied", clean.results["LOG-002"]["reason"])
        dirty = run_scan(Source(text="password=hunter2hunter\n", fail=denied_shop), "quick")
        self.assertEqual(dirty.results["LOG-002"]["status"], "failed")
        self.assertIn("more findings may exist", dirty.results["LOG-002"]["reason"])

    def test_read_errors_and_budget_are_disclosed(self):
        broken = run_scan(Source(text="ready\n", fail=lambda ns, pod: KubeError("boom") if pod == "web-0" else None), "quick")
        self.assertEqual(broken.results["LOG-001"]["status"], "not_assessed")
        small = run_scan(Source(text="ready\n"), "quick", log_max_containers=2)
        self.assertEqual(small.results["LOG-001"]["status"], "not_assessed")
        self.assertIn("KUBESHIELD_LOG_MAX_CONTAINERS", small.results["LOG-001"]["reason"])
        total = run_scan(Source(fail=lambda ns, pod: KubeError("boom")), "quick")
        self.assertEqual(total.results["LOG-001"]["status"], "not_assessed")

    def test_disabled(self):
        src = Source()
        scan = run_scan(src, "quick", log_lines=0)
        self.assertEqual(statuses(scan), {"LOG-001": "not_assessed", "LOG-002": "not_assessed"})
        self.assertEqual(src.calls, [])

    def test_each_log_is_read_once_and_restarted_containers_include_previous(self):
        src = Source()
        run_scan(src, "quick")
        self.assertEqual(len(src.calls), len(set(src.calls)))
        self.assertIn(("monitoring", "crashy-0", "crashy", True), src.calls)
        self.assertNotIn(("shop", "web-0", "web", True), src.calls)

    def test_namespace_scope_is_respected(self):
        src = Source()
        run_scan(src, "quick", namespaces=["payments"])
        self.assertEqual({c[0] for c in src.calls}, {"payments"})

    def test_replicas_are_sampled_and_merged_and_pending_containers_skipped(self):
        src = Source(text="password=hunter2hunter\n")
        web = next(p for p in src.data["pods"] if p["metadata"]["name"] == "web-0")
        for i in range(1, 6):
            clone = json.loads(json.dumps(web))
            clone["metadata"]["name"] = f"web-{i}"
            src.data["pods"].append(clone)
        waiting = json.loads(json.dumps(web))
        waiting["metadata"].update(name="stuck-0", ownerReferences=[])
        waiting["status"]["containerStatuses"][0]["state"] = {"waiting": {"reason": "ImagePullBackOff"}}
        src.data["pods"].append(waiting)
        scan = run_scan(src, "quick", namespaces=["shop"])
        self.assertEqual(len([c for c in src.calls if c[1].startswith("web-")]), 3)
        self.assertNotIn("stuck-0", [c[1] for c in src.calls])
        self.assertEqual(len([f for f in scan.findings if f["check_id"] == "LOG-002" and f["name"] == "web"]), 1)

    def test_cancel_stops_reading(self):
        class Slow(Source):
            def logs(self, *a, **kw):
                time.sleep(0.3)
                return super().logs(*a, **kw)
        src = Slow()
        for i in range(60):
            src.data["pods"].append({"metadata": {"name": f"extra-{i}", "namespace": "staging"}, "spec": {"containers": [{"name": "c"}]}, "status": {"phase": "Running"}})
        engine = Engine(settings(), Store(":memory:"))
        scan = engine.start(FakeConn(src), "custom", ["secrets"])
        time.sleep(0.5)
        scan.cancel.set()
        end = time.time() + 20
        while scan.status == "running" and time.time() < end:
            time.sleep(0.05)
        self.assertEqual(scan.status, "cancelled")
        self.assertLess(len(src.calls), 40)


class LiveLogTests(unittest.TestCase):
    connect = live.LiveKubectlTests.connect

    def scan(self, **kw):
        srv = fake.make(**kw)
        self.addCleanup(srv.shutdown)
        _, conn = self.connect(srv)
        return srv, run_scan(conn.collector, "quick")

    def test_real_kubectl_reads_logs_read_only(self):
        srv, scan = self.scan()
        self.assertEqual(statuses(scan), {"LOG-001": "failed", "LOG-002": "failed"})
        logs = [p for m, p in srv.state["requests"] if "/log?" in p]
        self.assertTrue(logs and all(m == "GET" for m, p in srv.state["requests"] if "/log?" in p))
        self.assertTrue(all("tailLines=1000" in p and "follow" not in p for p in logs))
        self.assertNotIn("demo-only-credential", json.dumps([scan.findings, scan.results]))

    def test_real_kubectl_forbidden_logs(self):
        _, scan = self.scan(forbidden=("pods/log",))
        self.assertEqual(statuses(scan), {"LOG-001": "not_assessed", "LOG-002": "not_assessed"})

    def test_real_kubectl_non_utf8_log_does_not_break(self):
        key = ("shop", "web-0", "web", False)
        self.addCleanup(LOGS.__setitem__, key, LOGS[key])
        LOGS[key] = b"\xff\xfe\x00binary junk\npassword=hunter2hunter\n"  # invalid UTF-8, sent as-is
        _, scan = self.scan()
        self.assertTrue(any(f["name"] == "web" and f["check_id"] == "LOG-002" for f in scan.findings))


if __name__ == "__main__":
    unittest.main()
