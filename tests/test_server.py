import json
import unittest

from tests.helpers import *  # noqa: F401,F403


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start_server()
        cls.c = Client(cls.srv)
        cls.c.raw("GET", "/")  # obtains the session cookie

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_wrong_host_rejected(self):
        s, b, _ = Client(self.srv).raw("GET", "/api/config", headers={"Host": "evil.example:80"})
        self.assertEqual(s, 403)

    def test_api_requires_session(self):
        s, d = Client(self.srv).get("/api/config")
        self.assertEqual((s, d["code"]), (401, "no_session"))

    def test_post_requires_same_origin_and_json(self):
        s, _, _ = self.c.raw("POST", "/api/disconnect", {}, headers={"Origin": "http://evil.example"})
        self.assertEqual(s, 403)
        s, _, _ = self.c.raw("POST", "/api/disconnect", {}, headers={"Content-Type": "text/plain"})
        self.assertEqual(s, 403)

    def test_security_headers_and_cookie_flags(self):
        s, _, h = Client(self.srv).raw("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", h["Content-Security-Policy"])
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])

    def test_not_connected(self):
        self.c.post("/api/disconnect")
        s, d = self.c.get("/api/cluster")
        self.assertEqual((s, d["code"]), (409, "not_connected"))

    def test_unknown_and_malformed_scan_ids(self):
        for path in ("/api/scans/zzzz", "/api/scans/..%2f..%2fetc", "/api/scans/000000000000/findings"):
            self.assertEqual(self.c.get(path)[0], 404, path)

    def test_demo_flow_end_to_end(self):
        s, d = self.c.post("/api/connect/demo")
        self.assertTrue(d["connection"]["demo"])
        s, ov = self.c.get("/api/cluster")
        self.assertEqual(ov["nodes"]["total"], 3)
        s, ns = self.c.get("/api/namespaces")
        self.assertIn("shop", [n["name"] for n in ns["items"]])
        s, pods = self.c.get("/api/pods?namespace=shop&limit=1")
        self.assertEqual((len(pods["items"]), pods["total"]), (1, 3))
        self.assertEqual(self.c.get("/api/pods?namespace=BAD..NS")[0], 400)
        s, scan = self.c.post("/api/scans", {"profile": "quick"})
        self.assertEqual(s, 200)
        self.assertIn(self.c.post("/api/scans", {"profile": "quick"})[0], (200, 409))  # 409 while the first still runs
        done = wait_scan(self.c, scan["id"])
        self.assertIn(done["status"], ("completed", "partial"))
        s, f = self.c.get(f"/api/scans/{scan['id']}/findings?severity=critical")
        self.assertTrue(f["items"] and all(x["severity"] == "critical" for x in f["items"]))
        s, f = self.c.get(f"/api/scans/{scan['id']}/findings?q=privileged&limit=2")
        self.assertLessEqual(len(f["items"]), 2)
        raw = json.dumps(self.c.get(f"/api/scans/{scan['id']}")[1]) + json.dumps(self.c.get(f"/api/scans/{scan['id']}/findings?limit=200")[1])
        self.assertNotIn("demo-only-credential", raw)
        s, body, h = self.c.raw("GET", f"/api/scans/{scan['id']}/report.html")
        self.assertIn(b"DEMO DATA", body)
        self.assertIn("default-src 'none'", h["Content-Security-Policy"])
        s, body, h = self.c.raw("GET", f"/api/scans/{scan['id']}/export.json")
        self.assertIn("attachment", h["Content-Disposition"])
        s, hist = self.c.get("/api/scans")
        self.assertTrue(any(x["id"] == scan["id"] for x in hist["items"]))
        s, cmp = self.c.get(f"/api/compare?a={scan['id']}&b={scan['id']}")
        self.assertEqual((cmp["new"], cmp["resolved"]), ([], []))
        self.assertEqual(self.c.post(f"/api/scans/{scan['id']}/delete")[0], 200)
        self.assertEqual(self.c.get(f"/api/scans/{scan['id']}")[0], 404)

    def test_invalid_scan_requests(self):
        self.c.post("/api/connect/demo")
        self.assertEqual(self.c.post("/api/scans", {"profile": "nope"})[0], 400)
        self.assertEqual(self.c.post("/api/scans", {"profile": "custom", "categories": []})[0], 400)
        self.assertEqual(self.c.post("/api/scans", {"namespaces": ["Bad Name!"]})[0], 400)

    def test_cloud_endpoints_validate_provider(self):
        self.assertEqual(self.c.post("/api/connect/cloud", {"provider": "rm -rf"})[0], 400)
        self.assertEqual(self.c.post("/api/connect/clusters", {"provider": "x"})[0], 400)


class AccessTokenTests(unittest.TestCase):
    def test_login_required_when_token_configured(self):
        srv = start_server(access_token="s3cret-token")
        try:
            c = Client(srv)
            c.raw("GET", "/")
            self.assertEqual(c.get("/api/cluster")[1]["code"], "login_required")
            self.assertEqual(c.post("/api/login", {"token": "wrong"})[0], 401)
            self.assertEqual(c.get("/api/namespaces")[0], 401)
            self.assertEqual(c.post("/api/login", {"token": "s3cret-token"})[0], 200)
            self.assertEqual(c.get("/api/checks")[0], 200)
            self.assertEqual(Client(srv).raw("GET", "/api/scans/x/export.json")[0], 401)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
