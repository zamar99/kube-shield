"""Maps check results onto the standards each check references. Only mapped controls are listed,
and the output says so: this is never a claim of benchmark compliance."""
from collections import defaultdict

FAMILIES = [("CIS", "CIS Kubernetes Benchmark"), ("NSA-CISA", "NSA/CISA Kubernetes Hardening Guidance"),
            ("PSS", "Pod Security Standards")]
RANK = {"failed": 4, "error": 3, "not_assessed": 2, "passed": 1}


def report(results):
    out = {}
    for prefix, title in FAMILIES:
        controls = defaultdict(lambda: {"status": "passed", "checks": []})
        for r in results:
            if r["status"] == "skipped":
                continue
            for std in r.get("standards", []):
                if std.startswith(prefix):
                    c = controls[std]
                    c["checks"].append(r["id"])
                    if RANK[r["status"]] > RANK[c["status"]]:
                        c["status"] = r["status"]
        rows = [{"control": k, **v} for k, v in sorted(controls.items())]
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in RANK}
        out[prefix] = {"title": title, "controls": rows, "counts": counts,
                       "note": "Only controls that map to implemented checks are listed. This is not a full benchmark assessment "
                               "and does not indicate compliance."}
    return out
