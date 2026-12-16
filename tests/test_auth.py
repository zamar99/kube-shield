import unittest

from kubeshield import auth
from tests.helpers import *  # noqa: F401,F403


class AuthUnitTests(unittest.TestCase):
    def test_hash_roundtrip_and_salt(self):
        a, b = auth.hash_password("correct horse battery"), auth.hash_password("correct horse battery")
        self.assertNotEqual(a, b)
        self.assertTrue(auth.verify_password("correct horse battery", a))
        self.assertFalse(auth.verify_password("wrong", a))
        self.assertFalse(auth.verify_password("x", "garbage"))
        self.assertNotIn("correct horse", a)

    def test_generated_password_shape(self):
        pw = auth.generate_password()
        self.assertRegex(pw, r"^[a-z2-9]{4}(-[a-z2-9]{4}){3}$")
        self.assertNotEqual(pw, auth.generate_password())

    def test_bootstrap_creates_one_admin_once(self):
        acc = auth.Accounts(Store(":memory:"))
        pw = acc.bootstrap()
        self.assertTrue(pw)
        self.assertIsNone(acc.bootstrap())  # second start: nothing new, nothing printed
        u = acc.store.get_user("admin")
        self.assertEqual((u["role"], u["must_change"]), ("admin", True))
        self.assertNotIn(pw, u["pw_hash"])

    def test_reset_admin_replaces_password_and_reenables(self):
        acc = auth.Accounts(Store(":memory:"))
        old = acc.bootstrap()
        acc.store.update_user(acc.store.get_user("admin")["id"], disabled=True)
        new = acc.reset_admin()
        self.assertNotEqual(old, new)
        with self.assertRaises(auth.AuthError):
            acc.authenticate("admin", old)
        self.assertEqual(acc.authenticate("admin", new)["username"], "admin")

    def test_throttle_locks_after_repeated_failures(self):
        acc = auth.Accounts(Store(":memory:"))
        pw = acc.bootstrap()
        for _ in range(auth.MAX_FAILS):
            with self.assertRaises(auth.AuthError) as e:
                acc.authenticate("admin", "nope")
            self.assertEqual(e.exception.code, "invalid_credentials")
        with self.assertRaises(auth.AuthError) as e:
            acc.authenticate("admin", pw)  # even the right password is refused while locked
        self.assertEqual((e.exception.status, e.exception.code), (429, "locked"))


    def test_last_active_admin_is_protected(self):
        acc = auth.Accounts(Store(":memory:"))
        acc.bootstrap()
        ghost = {"id": 999, "username": "ghost"}  # an actor that is not the target
        for call in (lambda: acc.delete(ghost, "admin"), lambda: acc.update(ghost, "admin", disabled=True), lambda: acc.update(ghost, "admin", role="viewer")):
            with self.assertRaises(auth.AuthError) as e:
                call()
            self.assertEqual(e.exception.code, "last_admin")
        acc.create(ghost, "second1", "admin", "temp-password-1")
        acc.delete(ghost, "admin")  # allowed now: another active admin remains
        self.assertEqual(acc.store.active_admins(), 1)


class AuthHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = start_server()
        cls.app = cls.srv.app
        cls.admin = Client(cls.srv)
        cls.admin.login()
        s, d = cls.admin.post("/api/users", {"username": "viewer1", "role": "viewer"})
        assert s == 200, d
        cls.temp = d["temporary_password"]
        cls.viewer = Client(cls.srv)
        cls.viewer.raw("GET", "/")
        cls.viewer.post("/api/login", {"username": "viewer1", "password": cls.temp})
        cls.viewer.post("/api/password", {"current_password": cls.temp, "new_password": "viewer-pass-123"})
        cls.admin.post("/api/connect/demo")
        s, scan = cls.admin.post("/api/scans", {"profile": "quick"})
        cls.scan_id = scan["id"]
        wait_scan(cls.admin, cls.scan_id)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_everything_needs_sign_in(self):
        anon = Client(self.srv)
        anon.raw("GET", "/")
        self.assertEqual(anon.get("/api/config")[1], {"version": anon.get("/api/config")[1]["version"], "authenticated": False})
        for path in ("/api/scans", "/api/checks", "/api/users", "/api/namespaces", "/api/cluster"):
            s, d = anon.get(path)
            self.assertEqual((s, d["code"]), (401, "login_required"), path)
        self.assertEqual(anon.post("/api/scans", {})[0], 401)
        for tail in ("export.json", "report.html"):
            self.assertEqual(anon.raw("GET", f"/api/scans/{self.scan_id}/{tail}")[0], 401)

    def test_wrong_password_and_unknown_user_look_the_same(self):
        a, b = Client(self.srv), Client(self.srv)
        a.raw("GET", "/"), b.raw("GET", "/")
        r1 = a.post("/api/login", {"username": "admin", "password": "wrong-password"})
        r2 = b.post("/api/login", {"username": "nobody", "password": "wrong-password"})
        self.assertEqual(r1, r2)
        self.assertEqual(r1[0], 401)

    def test_password_never_in_responses(self):
        users = self.admin.get("/api/users")[1]
        blob = json.dumps(users) + json.dumps(self.admin.get("/api/config")[1])
        self.assertNotIn("pw_hash", blob)
        self.assertNotIn("pbkdf2", blob)
        self.assertNotIn("pw_stamp", blob)

    def test_viewer_can_read_reports(self):
        v = self.viewer
        self.assertEqual(v.get("/api/config")[1]["user"]["role"], "viewer")
        s, hist = v.get("/api/scans")
        self.assertTrue(any(x["id"] == self.scan_id for x in hist["items"]))
        self.assertEqual(v.get(f"/api/scans/{self.scan_id}")[0], 200)
        self.assertEqual(v.get(f"/api/scans/{self.scan_id}/findings?limit=3")[0], 200)
        self.assertEqual(v.get(f"/api/scans/{self.scan_id}/compliance")[0], 200)
        self.assertEqual(v.get("/api/checks")[0], 200)
        self.assertEqual(v.raw("GET", f"/api/scans/{self.scan_id}/report.html")[0], 200)
        self.assertEqual(v.raw("GET", f"/api/scans/{self.scan_id}/export.json")[0], 200)

    def test_viewer_cannot_touch_connections_scans_or_users(self):
        v = self.viewer
        for path in ("/api/cluster", "/api/namespaces", "/api/pods?namespace=shop", "/api/permissions", "/api/connect/host-status", "/api/users"):
            self.assertEqual(v.get(path)[1]["code"], "forbidden", path)
        for path, body in (("/api/connect/demo", {}), ("/api/connect/kubeconfig", {"config": "x"}), ("/api/connect/kubeconfig/inspect", {"config": "x"}),
                           ("/api/connect/cloud", {"provider": "gke"}), ("/api/connect/clusters", {"provider": "gke"}), ("/api/disconnect", {}),
                           ("/api/scans", {"profile": "quick"}), (f"/api/scans/{self.scan_id}/cancel", {}), (f"/api/scans/{self.scan_id}/delete", {}),
                           ("/api/users", {"username": "evil1", "role": "admin"}), ("/api/users/admin/reset-password", {}),
                           ("/api/users/admin/update", {"disabled": True}), ("/api/users/admin/delete", {})):
            s, d = v.post(path, body)
            self.assertEqual((s, d["code"]), (403, "forbidden"), path)
        self.assertEqual(self.admin.get(f"/api/scans/{self.scan_id}")[0], 200)  # still there
        self.assertIsNotNone(self.app.store.get_user("admin"))
        self.assertIsNone(self.app.store.get_user("evil1"))

    def test_viewer_sees_no_connection_details_and_all_clusters(self):
        s, d = self.viewer.get("/api/config")
        self.assertNotIn("connection", d)
        self.assertNotIn("tools", d)
        self.assertNotIn("connection", self.viewer.get(f"/api/scans/{self.scan_id}")[1])
        self.assertNotIn("connection", json.loads(self.viewer.raw("GET", f"/api/scans/{self.scan_id}/export.json")[1])["scan"])
        self.admin.post("/api/disconnect")  # no active connection: viewers still see history
        self.assertTrue(self.viewer.get("/api/scans")[1]["items"])
        self.admin.post("/api/connect/demo")

    def test_temporary_password_must_be_changed_before_anything_else(self):
        self.admin.post("/api/users", {"username": "fresh1", "role": "viewer", "password": "temp-password-1"})
        c = Client(self.srv)
        user = c.login("fresh1", "temp-password-1")
        self.assertTrue(user["must_change"])
        self.assertEqual(c.get("/api/scans")[1]["code"], "password_change_required")
        self.assertEqual(c.raw("GET", f"/api/scans/{self.scan_id}/report.html")[0], 403)
        self.assertEqual(c.post("/api/password", {"current_password": "temp-password-1", "new_password": "short"})[1]["code"], "weak_password")
        self.assertEqual(c.post("/api/password", {"current_password": "bad", "new_password": "a-long-new-password"})[1]["code"], "invalid_credentials")
        self.assertEqual(c.post("/api/password", {"current_password": "temp-password-1", "new_password": "a-long-new-password"})[0], 200)
        self.assertEqual(c.get("/api/scans")[0], 200)

    def test_password_change_ends_other_sessions(self):
        self.admin.post("/api/users", {"username": "multi1", "role": "viewer", "password": "temp-password-1"})
        a, b = Client(self.srv), Client(self.srv)
        a.login("multi1", "temp-password-1"), b.login("multi1", "temp-password-1")
        a.post("/api/password", {"current_password": "temp-password-1", "new_password": "a-long-new-password"})
        self.assertEqual(a.get("/api/scans")[0], 200)
        self.assertEqual(b.get("/api/scans")[1]["code"], "login_required")

    def test_disable_role_change_reset_and_delete_take_effect_immediately(self):
        self.admin.post("/api/users", {"username": "temp1", "role": "admin", "password": "temp-password-1"})
        c = Client(self.srv)
        c.login("temp1", "temp-password-1")
        c.post("/api/password", {"current_password": "temp-password-1", "new_password": "a-long-new-password"})
        self.assertEqual(c.get("/api/users")[0], 200)
        self.admin.post("/api/users/temp1/update", {"role": "viewer"})
        self.assertEqual(c.get("/api/users")[1]["code"], "forbidden")  # demoted mid-session
        self.admin.post("/api/users/temp1/update", {"disabled": True})
        self.assertEqual(c.get("/api/scans")[1]["code"], "login_required")
        self.assertEqual(Client(self.srv).raw("GET", "/")[0], 200)
        d = Client(self.srv)
        d.raw("GET", "/")
        self.assertEqual(d.post("/api/login", {"username": "temp1", "password": "a-long-new-password"})[0], 401)  # disabled
        self.admin.post("/api/users/temp1/update", {"disabled": False})
        s, r = self.admin.post("/api/users/temp1/reset-password")
        self.assertRegex(r["temporary_password"], r"^[a-z2-9]{4}(-[a-z2-9]{4}){3}$")
        self.assertEqual(d.post("/api/login", {"username": "temp1", "password": "a-long-new-password"})[0], 401)  # old password dead
        self.assertEqual(d.post("/api/login", {"username": "temp1", "password": r["temporary_password"]})[0], 200)
        self.assertEqual(self.admin.post("/api/users/temp1/delete")[0], 200)
        self.assertEqual(d.get("/api/scans")[1]["code"], "login_required")

    def test_admin_cannot_lock_themselves_out(self):
        self.assertEqual(self.admin.post("/api/users/admin/delete")[1]["code"], "self_change")
        self.assertEqual(self.admin.post("/api/users/admin/update", {"disabled": True})[1]["code"], "self_change")
        self.assertEqual(self.admin.post("/api/users/admin/update", {"role": "viewer"})[1]["code"], "self_change")
        self.assertEqual(self.app.store.get_user("admin")["role"], "admin")

    def test_user_creation_validation(self):
        for body, code in (({"username": "A", "role": "viewer"}, "bad_username"), ({"username": "bad name", "role": "viewer"}, "bad_username"),
                           ({"username": "okname", "role": "root"}, "bad_role"), ({"username": "admin", "role": "viewer"}, "exists"),
                           ({"username": "okname", "role": "viewer", "password": "short"}, "weak_password")):
            self.assertEqual(self.admin.post("/api/users", body)[1]["code"], code, body)
        self.assertEqual(self.admin.post("/api/users/nobody/delete")[1]["code"], "not_found")

    def test_logout_ends_session_and_login_rotates_session_id(self):
        c = Client(self.srv)
        c.raw("GET", "/")
        before = {ck.name: ck.value for ck in c.jar}["ks_sid"]
        c.post("/api/login", {"username": "admin", "password": ADMIN_PASSWORD})
        after = {ck.name: ck.value for ck in c.jar}["ks_sid"]
        self.assertNotEqual(before, after)
        # the pre-login session id is dead
        old = Client(self.srv)
        old.jar.set_cookie(__import__("http.cookiejar").cookiejar.Cookie(0, "ks_sid", before, None, False, "127.0.0.1", False, False, "/", True, False, None, False, None, None, {}))
        self.assertEqual(old.get("/api/config")[1]["code"], "no_session")
        self.assertEqual(c.post("/api/logout")[0], 200)
        self.assertFalse(c.get("/api/config")[1]["authenticated"])
        self.assertEqual(c.get("/api/scans")[1]["code"], "login_required")

    def test_login_is_throttled_over_http(self):
        c = Client(self.srv)
        c.raw("GET", "/")
        codes = [c.post("/api/login", {"username": "throttled1", "password": "x" * 12})[1]["code"] for _ in range(auth.MAX_FAILS + 1)]
        self.assertEqual(codes[-1], "locked")
        self.assertEqual(set(codes[:-1]), {"invalid_credentials"})

    def test_public_origin_is_accepted_and_marks_cookie_secure(self):
        srv = start_server(public_origin="https://ks.example.com")
        try:
            c = Client(srv)
            s, _, h = c.raw("GET", "/")
            self.assertIn("Secure", h["Set-Cookie"])
            ck = {"Cookie": h["Set-Cookie"].split(";")[0], "Origin": "https://ks.example.com"}  # the jar rightly will not send Secure cookies over http
            login = {"username": "admin", "password": ADMIN_PASSWORD}
            self.assertEqual(c.raw("POST", "/api/login", login, headers=ck)[0], 200)
            fresh = {"Cookie": c.raw("GET", "/")[2]["Set-Cookie"].split(";")[0]}
            self.assertEqual(c.raw("POST", "/api/login", login, headers={**fresh, "Origin": "https://evil.example.com"})[0], 403)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
