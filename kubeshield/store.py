"""SQLite persistence for scan history. Findings contain redacted evidence only."""
import json
import sqlite3
import threading
from pathlib import Path


class Store:
    def __init__(self, path):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, cluster_id TEXT, cluster_name TEXT, source TEXT,
            profile TEXT, status TEXT, started TEXT, finished TEXT, error TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS results(scan_id TEXT, check_id TEXT, data TEXT);
        CREATE TABLE IF NOT EXISTS findings(scan_id TEXT, fid TEXT, check_id TEXT, severity TEXT, category TEXT,
            namespace TEXT, data TEXT);
        CREATE INDEX IF NOT EXISTS f_scan ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS s_cluster ON scans(cluster_id, started);""")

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
