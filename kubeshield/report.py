"""Self-contained printable HTML report (use the browser's Print > Save as PDF)."""
from html import escape as e

from .registry import SEVERITIES


def render(scan: dict, results: list, findings: list) -> str:
    s = scan.get("summary", {})
    sc = s.get("score", {})
    demo = '<p class="demo"><b>DEMO DATA.</b> This report was generated from a fictional cluster.</p>' if scan.get("source") == "demo" else ""
    rows = "".join(
        f"<tr><td>{e(f['severity'])}</td><td>{e(f['check_id'])}</td><td>{e(f['title'])}</td><td>{e(f['resource'])}</td><td>{e(f['namespace'] or '-')}</td>"
        f"<td>{e(f['evidence'])}</td><td>{e(f['remediation']['text'])}</td></tr>"
        for f in sorted(findings, key=lambda f: SEVERITIES.index(f["severity"])))
    na = "".join(f"<tr><td>{e(r['id'])}</td><td>{e(r['title'])}</td><td>{e(r['status'])}</td><td>{e(r['reason'])}</td></tr>"
                 for r in results if r["status"] in ("not_assessed", "error"))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>KubeShield report {e(scan['id'])}</title>
<style>body{{font:14px system-ui;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border:1px solid #ccc;padding:4px 6px;vertical-align:top;text-align:left}}
.demo{{background:#fff6a9;padding:8px}}h1,h2{{margin:.6em 0 .2em}}</style>
<h1>KubeShield security assessment</h1>{demo}
<p>Cluster: <b>{e(scan['cluster_name'])}</b> &middot; Profile: {e(scan['profile'])} &middot; Started: {e(scan['started'])} &middot; Status: {e(scan['status'])}</p>
<h2>Score: {e(str(sc.get('score')))} / 100 &middot; Coverage: {e(str(sc.get('coverage')))}%</h2>
<p>The score counts checks that could not be assessed as unearned, so incomplete coverage lowers it. Score over assessed checks only: {e(str(sc.get('assessed_score')))}.
Weights: critical 10, high 5, medium 3, low 1, informational 0. A check fails if any resource violates it.</p>
<h2>Findings ({len(findings)})</h2><table><tr><th>Severity</th><th>Check</th><th>Title</th><th>Resource</th><th>Namespace</th><th>Evidence</th><th>Fix</th></tr>{rows}</table>
<h2>Not assessed or errored</h2><table><tr><th>Check</th><th>Title</th><th>Status</th><th>Reason</th></tr>{na}</table></html>"""
