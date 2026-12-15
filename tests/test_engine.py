import json
import unittest

from tests.helpers import *  # noqa: F401,F403
from kubeshield import engine as eng
from kubeshield import registry, standards
from kubeshield.demo import DemoKube
from kubeshield.kube import Fetch
from kubeshield.registry import REGISTRY, Check, CheckError, Fix


class Restricted(DemoKube):
    """Demo cluster whose identity cannot read some resources."""

    def __init__(self, denied=(), broken=()):
        super().__init__()
        self.denied, self.broken = set(denied), set(broken)

    def list(self, kind, namespaces=None):
        if kind in self.denied:
            return Fetch(denied=True, error="forbidden")
        if kind in self.broken:
            return Fetch(error="boom")
        return super().list(kind, namespaces)


def status_of(scan, check_id):
    return scan.results[check_id]["status"]


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan = run_scan(DemoKube())

    def test_detects_expected_misconfigurations(self):
        f = {(x["check_id"], x["resource"], x["namespace"]) for x in self.scan.findings}
        for expected in [("WL-001", "Deployment/web", "shop"), ("WL-004", "Deployment/legacy-app", "default"), ("WL-005", "Deployment/web", "shop"),
                         ("WL-009", "Deployment/api", "shop"), ("RB-001", "ClusterRoleBinding/dev-admins", ""), ("RB-003", "ClusterRoleBinding/public-reader", ""),
                         ("RB-002", "ClusterRole/ops-all", ""), ("NET-001", "Namespace/shop", "shop"), ("NET-007", "Service/proxy", "monitoring"),
                         ("NET-008", "Ingress/shop", "shop"), ("SEC-001", "Deployment/web", "shop"), ("SEC-004", "Secret/legacy-token", "shop"), ("ST-001", "PersistentVolume/pv-local", ""),
                         ("IMG-001", "Deployment/legacy-app", "default"), ("COMP-001", "Namespace/monitoring", "")]:
            self.assertTrue(any(k[0] == expected[0] and k[1] == expected[1] for k in f), expected)

    def test_hardened_workload_is_not_flagged(self):
        flagged = {x["resource"] for x in self.scan.findings if x["check_id"] in ("WL-001", "WL-007", "WL-008", "WL-014")}
        self.assertNotIn("Deployment/ledger", flagged)
        self.assertNotIn("Deployment/worker", flagged)

    def test_unreadable_things_are_not_assessed_not_passed(self):
        for cid in ("CL-010", "CL-020", "SEC-005", "ND-003", "IMG-004", "IMG-005"):
            self.assertEqual(status_of(self.scan, cid), "not_assessed", cid)
        self.assertTrue(all(self.scan.results[c]["reason"] for c in ("CL-010", "ND-003")))

    def test_every_status_is_valid_and_every_check_reported(self):
        self.assertEqual(set(self.scan.results), set(REGISTRY))
        self.assertTrue(all(r["status"] in registry.STATUSES for r in self.scan.results.values()))

    def test_no_secret_value_in_any_output(self):
        blob = json.dumps(self.scan.findings) + json.dumps(self.scan.results) + json.dumps(self.scan.summary)
        self.assertNotIn("demo-only-credential", blob)

    def test_findings_have_required_fields(self):
        for f in self.scan.findings:
            for k in ("title", "description", "severity", "resource", "evidence", "why", "impact", "remediation", "standards", "confidence", "verified", "assessed_at"):
                self.assertIn(k, f)
            self.assertTrue(f["remediation"]["text"])
            self.assertNotIn("{name}", json.dumps(f["remediation"]))  # placeholders are filled

    def test_demo_scan_is_marked_demo(self):
        self.assertEqual(self.scan.source, "demo")


class PermissionTests(unittest.TestCase):
    def test_denied_rbac_never_passes(self):
        scan = run_scan(Restricted(denied={"clusterrolebindings", "rolebindings", "clusterroles", "roles"}), "quick")
        for cid in ("RB-001", "RB-002", "RB-003", "RB-005", "RB-006", "RB-007"):
            self.assertEqual(status_of(scan, cid), "not_assessed", cid)
            self.assertTrue(scan.results[cid]["missing"])
        self.assertIn("list clusterrolebindings", scan.summary["missing_permissions"])
        self.assertFalse(scan.summary["score"]["complete"])

    def test_partial_data_without_violations_is_not_a_pass(self):
        class Partial(DemoKube):
            def list(self, kind, namespaces=None):
                f = super().list(kind, namespaces)
                if kind == "networkpolicies":
                    f.partial = ["networkpolicies: permission denied in namespaces secret-ns"]
                    f.items = [i for i in f.items]
                return f
        scan = run_scan(Partial(), "quick")
        self.assertEqual(status_of(scan, "NET-004"), "failed")  # violations are still reported
        self.assertIn("more findings may exist", scan.results["NET-004"]["reason"])

        class Clean(Partial):
            def list(self, kind, namespaces=None):
                f = super().list(kind, namespaces)
                if kind == "networkpolicies":
                    f.items = []
                return f
        self.assertEqual(status_of(run_scan(Clean(), "quick"), "NET-004"), "not_assessed")

    def test_api_error_in_one_resource_does_not_break_other_checks(self):
        scan = run_scan(Restricted(broken={"services"}), "quick")
        self.assertEqual(status_of(scan, "NET-006"), "error")
        self.assertEqual(status_of(scan, "WL-001"), "failed")
        self.assertIn(scan.status, ("partial", "completed"))

    def test_crashing_check_is_isolated(self):
        def boom(ctx):
            raise RuntimeError("secret internals")
        REGISTRY["ZZ-001"] = Check("ZZ-001", "workload", "crash", "low", "", "", "", [], Fix("x"), boom)
        try:
            scan = run_scan(DemoKube(), "quick")
        finally:
            del REGISTRY["ZZ-001"]
        self.assertEqual(status_of(scan, "ZZ-001"), "error")
        self.assertNotIn("secret internals", scan.results["ZZ-001"]["reason"])
        self.assertEqual(status_of(scan, "WL-001"), "failed")
        self.assertEqual(scan.status, "partial")

    def test_namespace_scope_limits_namespaced_findings(self):
        scan = run_scan(DemoKube(), "quick", namespaces=["payments"])
        ns = {f["namespace"] for f in scan.findings if f["namespace"]}
        self.assertTrue(ns <= {"payments"}, ns)
        self.assertTrue(any(f["check_id"] == "RB-001" for f in scan.findings))  # cluster-scoped checks still run

    def test_profile_skips_are_reported_as_skipped(self):
        scan = run_scan(DemoKube(), "quick")
        self.assertEqual(status_of(scan, "ST-001"), "skipped")
        self.assertNotIn("skipped", {r["status"] for r in scan.results.values() if r["category"] == "workload"})


class ScoreTests(unittest.TestCase):
    def r(self, sev, status):
        return {"severity": sev, "status": status}

    def test_perfect_and_complete(self):
        s = eng.compute_score([self.r("high", "passed"), self.r("low", "passed")])
        self.assertEqual((s["score"], s["coverage"], s["complete"]), (100, 100.0, True))

    def test_unassessed_checks_lower_the_headline_score(self):
        s = eng.compute_score([self.r("high", "passed"), self.r("high", "not_assessed")])
        self.assertEqual(s["score"], 50)
        self.assertEqual(s["assessed_score"], 100)
        self.assertFalse(s["complete"])
        self.assertEqual(s["coverage"], 50.0)

    def test_nothing_assessed_cannot_look_good(self):
        s = eng.compute_score([self.r("critical", "not_assessed"), self.r("high", "error")])
        self.assertEqual(s["score"], 0)
        self.assertIsNone(s["assessed_score"])
        self.assertEqual(s["coverage"], 0.0)

    def test_skipped_and_informational_are_excluded(self):
        s = eng.compute_score([self.r("critical", "passed"), self.r("critical", "skipped"), self.r("info", "failed")])
        self.assertEqual(s["score"], 100)

    def test_failed_earns_nothing(self):
        self.assertEqual(eng.compute_score([self.r("critical", "failed"), self.r("critical", "passed")])["score"], 50)


class CancelTests(unittest.TestCase):
    def test_cancel_marks_remaining_not_assessed(self):
        import threading
        gate = threading.Event()

        def slow(ctx):
            gate.wait(5)
            return []
        saved = dict(REGISTRY)
        REGISTRY.clear()  # put the slow check first so later checks are still queued when we cancel
        REGISTRY["ZZ-002"] = Check("ZZ-002", "workload", "slow", "low", "", "", "", [], Fix("x"), slow)
        REGISTRY.update(saved)
        try:
            engine = Engine(settings(max_parallel=1), Store(":memory:"))
            scan = engine.start(FakeConn(DemoKube()), "quick")
            time.sleep(0.3)
            scan.cancel.set()
            gate.set()
            end = time.time() + 20
            while scan.status == "running" and time.time() < end:
                time.sleep(0.05)
        finally:
            del REGISTRY["ZZ-002"]
        self.assertEqual(scan.status, "cancelled")
        self.assertTrue(any("cancelled" in r["reason"] for r in scan.results.values()))

    def test_second_scan_for_same_cluster_is_rejected(self):
        import threading
        gate = threading.Event()
        REGISTRY["ZZ-003"] = Check("ZZ-003", "workload", "slow", "low", "", "", "", [], Fix("x"), lambda ctx: gate.wait(5) and [])
        engine = Engine(settings(), Store(":memory:"))
        try:
            engine.start(FakeConn(DemoKube()), "quick")
            with self.assertRaises(ValueError):
                engine.start(FakeConn(DemoKube()), "quick")
        finally:
            gate.set()
            time.sleep(0.5)
            del REGISTRY["ZZ-003"]


class StandardsTests(unittest.TestCase):
    def test_report_never_claims_compliance(self):
        scan = run_scan(DemoKube(), "compliance")
        rep = standards.report(list(scan.results.values()))
        self.assertIn("not a full benchmark assessment", rep["CIS"]["note"])
        self.assertTrue(rep["CIS"]["controls"])
        # a control backed only by a not-assessed check must not appear as passed
        for c in rep["CIS"]["controls"]:
            if all(scan.results[i]["status"] == "not_assessed" for i in c["checks"]):
                self.assertEqual(c["status"], "not_assessed")


class HelperTests(unittest.TestCase):
    def test_parse_quantity(self):
        self.assertEqual(registry.parse_quantity("500m"), 0.5)
        self.assertEqual(registry.parse_quantity("1Gi"), 2 ** 30)
        with self.assertRaises(ValueError):
            registry.parse_quantity("abc")

    def test_parse_image(self):
        from kubeshield.scanners.images import parse_image
        self.assertEqual(parse_image("nginx"), ("docker.io", "nginx", "", ""))
        self.assertEqual(parse_image("ghcr.io/a/b:1.2"), ("ghcr.io", "a/b", "1.2", ""))
        self.assertEqual(parse_image("localhost:5000/x:latest")[0], "localhost:5000")
        self.assertEqual(parse_image("r.io/x@sha256:" + "a" * 64)[3], "sha256:" + "a" * 64)

    def test_remediation_placeholders_only_substitute_known_tokens(self):
        v = registry.Violation("Deployment", "web", "shop")
        self.assertEqual(eng.render("kubectl -n {namespace} get {kind_lower} {name} # {cpu: 1}", v), "kubectl -n shop get deployment web # {cpu: 1}")


if __name__ == "__main__":
    unittest.main()
