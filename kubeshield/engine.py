"""Runs checks against a cluster snapshot, in the background, and scores the result honestly."""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import scanners  # noqa: F401  (registers checks)
from .kube import Snapshot, Unauthorized
from .redact import redact
from .registry import CATEGORIES, REGISTRY, SEVERITIES, SEVERITY_WEIGHT, CheckCtx, CheckError, NotAssessed

log = logging.getLogger("kubeshield.engine")
MAX_FINDINGS_PER_CHECK = 200
CLUSTER_ONLY = {"nodes", "controlplane", "webhooks", "clusterroles", "clusterrolebindings", "persistentvolumes", "storageclasses"}


def needs_cluster_access(chk) -> bool:
    """True if the check cannot say anything with access to a single namespace."""
    needs = set(chk.needs)
    return bool(needs & {"nodes", "controlplane"}) or bool(needs) and needs <= CLUSTER_ONLY
PROFILES = {
    "quick": {"label": "Quick (workloads, RBAC, network, secrets including recent logs)", "categories": ["workload", "rbac", "network", "secrets", "compliance"]},
    "full": {"label": "Full (every category, including image CVEs)", "categories": list(CATEGORIES)},
    "compliance": {"label": "Compliance (checks mapped to CIS / NSA-CISA / PSS)", "categories": list(CATEGORIES), "mapped_only": True},
    "custom": {"label": "Custom categories", "categories": []},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_TOKEN = re.compile(r"\{(name|namespace|kind|kind_lower|container)\}")


def render(text: str, v) -> str:
    values = {"name": v.name, "namespace": v.namespace or "<namespace>", "kind": v.kind, "kind_lower": v.kind.lower(), "container": v.container or "<container>"}
    return _TOKEN.sub(lambda m: values[m.group(1)], text)


def fingerprint(check_id, v) -> str:
    return hashlib.sha1("|".join([check_id, v.kind, v.namespace, v.name, v.container]).encode()).hexdigest()[:16]


def select_checks(profile: str, categories: Optional[List[str]]):
    spec = PROFILES[profile]
    cats = set(categories if profile == "custom" else spec["categories"])
    for c in REGISTRY.values():
        wanted = c.category in cats and (not spec.get("mapped_only") or any(
            s.startswith(("CIS", "NSA", "PSS")) for s in c.standards))
        yield c, wanted


def compute_score(results: List[dict]) -> dict:
    """Coverage-aware score.

    headline = earned weight / weight of ALL checks in scope, so checks that could not be assessed
    count as unearned. A cluster with poor coverage can therefore never look better than the evidence
    allows. assessed_score shows the optimistic view for transparency.
    """
    scoped = [r for r in results if r["status"] != "skipped" and SEVERITY_WEIGHT[r["severity"]] > 0]
    total = sum(SEVERITY_WEIGHT[r["severity"]] for r in scoped)
    assessed = [r for r in scoped if r["status"] in ("passed", "failed")]
    assessed_w = sum(SEVERITY_WEIGHT[r["severity"]] for r in assessed)
    earned = sum(SEVERITY_WEIGHT[r["severity"]] for r in assessed if r["status"] == "passed")
    in_scope = [r for r in results if r["status"] != "skipped"]
    coverage = 100.0 * len([r for r in in_scope if r["status"] in ("passed", "failed")]) / len(in_scope) if in_scope else 0.0
    return {
        "score": round(100.0 * earned / total) if total else None,
        "assessed_score": round(100.0 * earned / assessed_w) if assessed_w else None,
        "coverage": round(coverage, 1),
        "earned_weight": earned, "total_weight": total, "assessed_weight": assessed_w,
        "complete": bool(in_scope) and all(r["status"] in ("passed", "failed") for r in in_scope),
    }


def summarize(results: List[dict], findings: List[dict]) -> dict:
    failed = [f for f in findings if f["status"] == "failed"]
    sev = Counter(f["severity"] for f in failed)
    priorities = sorted((r for r in results if r["status"] == "failed"),
                        key=lambda r: (SEVERITIES.index(r["severity"]), -r["affected"]))[:5]
    return {
        "score": compute_score(results),
        "checks": dict(Counter(r["status"] for r in results)),
        "severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "categories": {c: dict(Counter(r["status"] for r in results if r["category"] == c)) for c in CATEGORIES},
        "findings_by_category": dict(Counter(f["category"] for f in failed)),
        "findings_by_namespace": dict(Counter(f["namespace"] or "(cluster-wide)" for f in failed).most_common(15)),
        "total_findings": len(failed),
        "priorities": [{"check_id": r["id"], "title": r["title"], "severity": r["severity"], "affected": r["affected"]} for r in priorities],
        "missing_permissions": sorted({f"{v} {k}" for r in results for v, k in r.get("missing", [])}),
    }


class Scan:
    def __init__(self, conn, profile, categories, namespaces, excluded):
        self.id = uuid.uuid4().hex[:12]
        self.conn_info = conn.info()
        self.cluster_id, self.cluster_name = conn.cluster_id, conn.name
        self.source = "demo" if conn.demo else "live"
        self.profile, self.categories, self.namespaces, self.excluded = profile, categories, namespaces, excluded
        self.status, self.error = "running", ""
        self.started, self.finished = now_iso(), ""
        self.total = self.done = 0
        self.current: List[str] = []
        self.results: Dict[str, dict] = {}
        self.findings: List[dict] = []
        self.summary: dict = {}
        self.cancel = threading.Event()
        self.lock = threading.RLock()

    def public(self) -> dict:
        with self.lock:
            return {"id": self.id, "cluster_id": self.cluster_id, "cluster_name": self.cluster_name, "source": self.source,
                    "profile": self.profile, "namespaces": self.namespaces, "status": self.status, "error": self.error,
                    "started": self.started, "finished": self.finished, "total": self.total, "done": self.done,
                    "current": list(self.current), "summary": self.summary}


class Engine:
    def __init__(self, settings, store):
        self.settings, self.store = settings, store
        self.scans: Dict[str, Scan] = {}
        self._lock = threading.Lock()

    def start(self, conn, profile="quick", categories=None, namespaces=None, excluded=()) -> Scan:
        if profile not in PROFILES:
            raise ValueError("Unknown scan profile.")
        categories = [c for c in (categories or []) if c in CATEGORIES]
        if profile == "custom" and not categories:
            raise ValueError("Choose at least one category.")
        with self._lock:
            if any(s.status == "running" and s.cluster_id == conn.cluster_id for s in self.scans.values()):
                raise ValueError("A scan is already running for this cluster.")
            only = getattr(conn.collector, "namespace", None)
            scan = Scan(conn, profile, categories, [only] if only else namespaces, set(excluded))
            self.scans[scan.id] = scan
        threading.Thread(target=self._run, args=(scan, conn), daemon=True, name="scan-" + scan.id).start()
        return scan

    def get(self, scan_id: str) -> Optional[Scan]:
        return self.scans.get(scan_id)

    def _run(self, scan: Scan, conn) -> None:
        deadline = time.monotonic() + self.settings.scan_timeout
        try:
            conn.ensure_fresh()
            snap = Snapshot(conn.collector)
            ctx_ns = list(scan.namespaces) if scan.namespaces else None
            plan = list(select_checks(scan.profile, scan.categories))
            plan.sort(key=lambda p: p[0].category == "images")  # slow Trivy work last
            scan.total = len(plan)
            timed_out = False

            def run_one(item):
                chk, wanted = item
                if not wanted or chk.id in scan.excluded:
                    return self._result(chk, "skipped", "Excluded by the scan profile or by the user.")
                if getattr(conn.collector, "namespace", None) and needs_cluster_access(chk):
                    return self._result(chk, "skipped", "Needs cluster-wide access. This install can only read its own namespace.")
                if scan.cancel.is_set():
                    return self._result(chk, "not_assessed", "Scan was cancelled before this check ran.")
                if time.monotonic() > deadline:
                    return self._result(chk, "not_assessed", "Scan timed out before this check ran.")
                with scan.lock:
                    scan.current.append(chk.id)
                try:
                    return self._evaluate(chk, snap, ctx_ns, scan, lambda: scan.cancel.is_set() or time.monotonic() > deadline)
                finally:
                    with scan.lock:
                        scan.current.remove(chk.id)

            with ThreadPoolExecutor(self.settings.max_parallel) as pool:
                for result, findings in pool.map(run_one, plan):
                    with scan.lock:
                        scan.results[result["id"]] = result
                        scan.findings.extend(findings)
                        scan.done += 1
            timed_out = time.monotonic() > deadline
            results = list(scan.results.values())
            scan.summary = summarize(results, scan.findings)
            if scan.status == "running":
                scan.status = "cancelled" if scan.cancel.is_set() else "failed" if scan.error else \
                    "partial" if timed_out or any(r["status"] == "error" for r in results) else "completed"
        except Unauthorized:
            scan.status, scan.error = "failed", "Credentials expired. Reconnect to the cluster."
        except Exception as exc:  # last-resort: a scan thread must never die silently
            log.exception("scan failed")
            scan.status, scan.error = "failed", redact(f"Unexpected error: {type(exc).__name__}")
        finally:
            scan.finished = now_iso()
            with scan.lock:
                scan.current.clear()
            try:
                self.store.save(scan)
            except Exception:
                log.exception("could not persist scan")

    @staticmethod
    def _result(chk, status, reason="", **extra) -> tuple:
        r = {"id": chk.id, "category": chk.category, "title": chk.title, "severity": chk.severity, "status": status,
             "reason": reason, "missing": [], "affected": 0, "evaluated": 0, "partial": [], "duration_ms": 0,
             "standards": chk.standards, "needs": chk.needs}
        r.update(extra)
        return r, []

    def _evaluate(self, chk, snap, namespaces, scan, stop):
        ctx = CheckCtx(snap, namespaces, self.settings, stop)
        started = time.monotonic()
        try:
            violations = list(chk.fn(ctx))
        except NotAssessed as e:
            result, _ = self._result(chk, "not_assessed", e.reason, missing=e.missing)
            return result, []
        except Unauthorized:
            scan.error = "Credentials expired during the scan. Reconnect and rescan."
            scan.cancel.set()
            return self._result(chk, "error", "Credentials expired.")
        except CheckError as e:
            return self._result(chk, "error", redact(str(e))[:200])
        except Exception as e:
            log.exception("check %s failed", chk.id)
            return self._result(chk, "error", f"Unexpected {type(e).__name__} while evaluating this check.")
        ms = int((time.monotonic() - started) * 1000)
        if violations:
            status, reason = "failed", ""
        elif ctx.partial:
            status, reason = "not_assessed", "Data was incomplete, so absence of issues cannot be confirmed: " + "; ".join(ctx.partial[:3])
        else:
            status, reason = "passed", ""
        extra = dict(affected=len(violations), evaluated=ctx.evaluated, partial=ctx.partial[:5], duration_ms=ms)
        if violations and ctx.partial:
            extra["reason"] = "Some data was unavailable, so more findings may exist: " + "; ".join(ctx.partial[:3])
            reason = extra.pop("reason")
        result, _ = self._result(chk, status, reason, **extra)
        findings, ts = [], now_iso()
        for v in violations[:MAX_FINDINGS_PER_CHECK]:
            findings.append({
                "id": fingerprint(chk.id, v), "check_id": chk.id, "title": chk.title, "category": chk.category,
                "severity": chk.severity, "status": "failed", "description": chk.description,
                "resource": f"{v.kind}/{v.name}", "kind": v.kind, "name": v.name, "namespace": v.namespace,
                "container": v.container, "evidence": redact(v.evidence), "why": chk.why, "impact": chk.impact,
                "remediation": {"text": chk.fix.text, "yaml": render(chk.fix.yaml, v),
                                "commands": [render(c, v) for c in chk.fix.commands], "impact": chk.fix.impact},
                "standards": chk.standards, "confidence": chk.confidence, "verified": chk.verified, "assessed_at": ts})
        if len(violations) > MAX_FINDINGS_PER_CHECK:
            result["reason"] = f"Showing the first {MAX_FINDINGS_PER_CHECK} of {len(violations)} findings. " + result.get("reason", "")
        return result, findings
