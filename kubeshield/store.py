"""SQLite persistence for scan history. Findings contain redacted evidence only."""
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path


class Store:
    def __init__(self, path):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        if path != ":memory:":
            try:
                os.chmod(path, 0o600)  # also tightens a database made by an earlier version
            except OSError:
                pass  # not the owner: leave it as the operator set it up
        self.lock = threading.Lock()
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, cluster_id TEXT, cluster_name TEXT, source TEXT,
            profile TEXT, status TEXT, started TEXT, finished TEXT, error TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS results(scan_id TEXT, check_id TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS findings(scan_id TEXT, fid TEXT, check_id TEXT, severity TEXT, category TEXT,
            namespace TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS f_scan ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS s_cluster ON scans(cluster_id, started);
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
            role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 1,
            pw_stamp TEXT NOT NULL, created TEXT NOT NULL, last_login TEXT);""")

    def save(self, scan):
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO scans VALUES(?,?,?,?,?,?,?,?,?,?)", (
                scan.id, scan.cluster_id, scan.cluster_name, scan.source, scan.profile, scan.status, scan.started,
                scan.finished, scan.error, json.dumps({
                    "summary": scan.summary, "namespaces": scan.namespaces, "connection": scan.conn_info})))
            self.db.execute("DELETE FROM results WHERE scan_id=?", (scan.id,))
            self.db.execute("DELETE FROM findings WHERE scan_id=?", (scan.id,))
            self.db.executemany("INSERT INTO results VALUES(?,?,?)", [(scan.id, k, json.dumps(v)) for k, v in scan.results.items()])
            self.db.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?)", [
                (scan.id, f["id"], f["check_id"], f["severity"], f["category"], f["namespace"], json.dumps(f)) for f in scan.findings])

    def list(self, cluster_id=None, limit=50):
        q, args = "SELECT id,cluster_id,cluster_name,source,profile,status,started,finished,error,data FROM scans", []
        if cluster_id:
            q, args = q + " WHERE cluster_id=?", [cluster_id]
        with self.lock:
            rows = self.db.execute(q + " ORDER BY started DESC LIMIT ?", args + [limit]).fetchall()
        keys = ("id", "cluster_id", "cluster_name", "source", "profile", "status", "started", "finished", "error")
        return [{**dict(zip(keys, r[:9])), **json.loads(r[9])} for r in rows]

    def get(self, scan_id):
        with self.lock:
            r = self.db.execute("SELECT id,cluster_id,cluster_name,source,profile,status,started,finished,error,data FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not r:
            return None
        keys = ("id", "cluster_id", "cluster_name", "source", "profile", "status", "started", "finished", "error")
        return {**dict(zip(keys, r[:9])), **json.loads(r[9])}

    def results(self, scan_id):
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM results WHERE scan_id=?", (scan_id,))]

    def findings(self, scan_id):
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM findings WHERE scan_id=?", (scan_id,))]

    def delete(self, scan_id):
        with self.lock, self.db:
            for t in ("scans", "results", "findings"):
                self.db.execute(f"DELETE FROM {t} WHERE {'id' if t == 'scans' else 'scan_id'}=?", (scan_id,))

    # ---- users (password hashes never leave the server; see auth.public_user)
    _USER_COLS = "id,username,pw_hash,role,disabled,must_change,pw_stamp,created,last_login"

    @staticmethod
    def _user(r):
        if not r:
            return None
        u = dict(zip(("id", "username", "pw_hash", "role", "disabled", "must_change", "pw_stamp", "created", "last_login"), r))
        u["disabled"], u["must_change"] = bool(u["disabled"]), bool(u["must_change"])
        return u

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def count_users(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def active_admins(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0]

    def get_user(self, username):
        with self.lock:
            return self._user(self.db.execute(f"SELECT {self._USER_COLS} FROM users WHERE username=?", (username,)).fetchone())

    def get_user_by_id(self, uid):
        with self.lock:
            return self._user(self.db.execute(f"SELECT {self._USER_COLS} FROM users WHERE id=?", (uid,)).fetchone())

    def list_users(self):
        with self.lock:
            return [self._user(r) for r in self.db.execute(f"SELECT {self._USER_COLS} FROM users ORDER BY username")]

    def add_user(self, username, pw_hash, role, must_change=True):
        with self.lock, self.db:
            self.db.execute("INSERT INTO users(username,pw_hash,role,must_change,pw_stamp,created) VALUES(?,?,?,?,?,?)",
                            (username, pw_hash, role, int(must_change), secrets.token_hex(8), self._now()))

    def set_password(self, uid, pw_hash, must_change):
        """A new pw_stamp ends every other session of this user."""
        with self.lock, self.db:
            self.db.execute("UPDATE users SET pw_hash=?, must_change=?, pw_stamp=? WHERE id=?", (pw_hash, int(must_change), secrets.token_hex(8), uid))

    def update_user(self, uid, role=None, disabled=None):
        with self.lock, self.db:
            if role is not None:
                self.db.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
            if disabled is not None:
                self.db.execute("UPDATE users SET disabled=? WHERE id=?", (int(disabled), uid))

    def touch_login(self, uid):
        with self.lock, self.db:
            self.db.execute("UPDATE users SET last_login=? WHERE id=?", (self._now(), uid))

    def delete_user(self, uid):
        with self.lock, self.db:
            self.db.execute("DELETE FROM users WHERE id=?", (uid,))
