"""Credentials exposed in recent container logs. Log text is scanned in memory and dropped: findings keep only the
kind of credential, the field name, the pod and the line numbers."""
from concurrent.futures import ThreadPoolExecutor

from ..kube import Denied, KubeError, Unauthorized
from ..logscan import scan_text_within
from ..registry import Fix, NotAssessed, Violation, check, owner_of

PODS_PER_WORKLOAD = 3
LIMIT_BYTES = 4 * 1024 * 1024
SCAN_SECONDS = 5  # pattern matching time per log read
MISSING = ("get", "pods/log")


def _started(pod, container, init):
    """(has logs, restarted). Containers that never ran have no log to read."""
    statuses = pod.get("status", {}).get("initContainerStatuses" if init else "containerStatuses")
    if statuses is None:
        return True, False
    s = next((x for x in statuses if x.get("name") == container), None)
    if not s:
        return False, False
    state, restarted = s.get("state"), bool(s.get("restartCount"))
    return state is None or "running" in state or "terminated" in state or restarted, restarted


def _targets(ctx):
    """One entry per (workload, container), sampling a few replicas each. Order: every workload's first pod before any
    second replica, so a tight budget still covers as many workloads as possible."""
    pods_by_workload = {}
    for pod in ctx.items("pods"):
        meta = pod["metadata"]
        pods_by_workload.setdefault((meta.get("namespace", ""),) + owner_of(pod), []).append(pod)
    targets = []
    for rank in range(PODS_PER_WORKLOAD):
        for (ns, kind, name), pods in sorted(pods_by_workload.items()):
            if rank >= len(pods):
                continue
            pod = sorted(pods, key=lambda p: p["metadata"]["name"])[rank]
            for field, init in (("containers", False), ("initContainers", True)):
                for c in pod["spec"].get(field, []):
                    has_logs, restarted = _started(pod, c["name"], init)
                    if has_logs:
                        targets.append((ns, kind, name, pod["metadata"]["name"], c["name"], restarted))
    return targets


def _collect(ctx):
    lines = ctx.settings.log_lines
    targets = _targets(ctx)
    budget = ctx.settings.log_max_containers
    picked, over_budget = targets[:budget], len(targets) - budget

    def read(target):
        ns, kind, name, pod, container, restarted = target
        if ctx.stop():
            return target, "stopped", [], False
        hits, truncated, finished = [], False, True
        for previous in ((False, True) if restarted else (False,)):
            try:
                text = ctx.snap.logs(ns, pod, container, lines, LIMIT_BYTES, previous)
            except Unauthorized:
                raise
            except Denied:
                return target, "denied", [], False
            except KubeError:
                if previous:  # "previous terminated container not found" is normal
                    continue
                return target, "error", [], False
            truncated |= len(text.encode("utf-8", "replace")) >= LIMIT_BYTES
            found, done = scan_text_within(text, SCAN_SECONDS)
            finished &= done
            hits += [(previous, h) for h in found]
        return target, "ok" if finished else "slow", hits, truncated

    with ThreadPoolExecutor(ctx.settings.max_parallel) as pool:
        results = list(pool.map(read, picked))
    outcome = [status for _, status, _, _ in results]
    notes = []
    if over_budget > 0:
        notes.append(f"{over_budget} container(s) beyond KUBESHIELD_LOG_MAX_CONTAINERS were not read")
    for status, text in (("denied", "log access denied"), ("error", "logs could not be read"), ("slow", "log was too slow to scan in full"), ("stopped", "scan stopped before reading")):
        if status in outcome:
            notes.append(f"{text} for {outcome.count(status)} container(s)")
    if any(t for *_, t in results):
        notes.append("some logs exceeded the size limit, newest lines may be missing")
    return results, notes


def _scan(ctx, tier):
    if ctx.settings.log_lines <= 0:
        raise NotAssessed("Log scanning is disabled (KUBESHIELD_LOG_LINES=0).")
    results, notes = ctx.snap.memo("logscan", lambda: _collect(ctx))
    outcomes = {status for _, status, _, _ in results}
    if results and not outcomes & {"ok", "slow"}:
        if outcomes == {"denied"}:
            raise NotAssessed("Permission denied reading pod logs.", [MISSING])
        raise NotAssessed("No container log could be read: " + "; ".join(notes))
    ctx.partial.extend(notes)

    found = {}  # one finding per workload container, merging replicas
    for (ns, kind, name, pod, container, _), status, hits, _ in results:
        if status not in ("ok", "slow"):
            continue
        ctx.evaluated += 1
        for previous, hit in hits:
            if hit.tier == tier:
                where = pod + (" (previous instance)" if previous else "")
                found.setdefault((ns, kind, name, container), {}).setdefault((hit.what, where), []).append(hit.line)
    for (ns, kind, name, container), per_type in sorted(found.items()):
        parts = []
        for (what, where), numbers in list(per_type.items())[:6]:
            shown = ", ".join(map(str, numbers[:5])) + ("…" if len(numbers) > 5 else "")
            parts.append(f"{what} in {len(numbers)} line(s) of {where} (line {shown})")
        more = f"; and {len(per_type) - 6} more" if len(per_type) > 6 else ""
        yield Violation(kind, name, ns, "; ".join(parts) + more + ". Values are not stored.", container)


_FIX = Fix("Treat the credential as compromised: rotate it first. Then stop the application logging it (log the field name, "
           "not the value; redact request headers and connection strings), redeploy, and purge copies in your log store.",
           "# example: keep the value out of the log line\nlog.info(\"connecting to database host=%s\", db_host)  # never the URL with its password",
           ["kubectl -n {namespace} logs <pod> -c {container} --tail=1000   # line numbers are relative to this window"],
           "Rotating a credential can interrupt clients still using the old value. Deleting pods removes their local logs but not copies already shipped elsewhere.")
_WHY = ("Logs are copied to log platforms, support bundles and terminals, and are readable by anyone with `get pods/log`. "
        "Only the most recent lines (KUBESHIELD_LOG_LINES) of up to 3 pods per workload are examined, so older or rarer leaks can be missed.")


@check("LOG-001", "secrets", "Private keys or provider API keys in container logs", "critical", ["pods", "pods/log"],
       why=_WHY, impact="Anyone who can read the logs can use the key against the provider or impersonate the service.", fix=_FIX)
def keys_in_logs(ctx):
    return _scan(ctx, "key")


@check("LOG-002", "secrets", "Passwords or tokens in container logs", "high", ["pods", "pods/log"],
       why=_WHY, impact="Leaked passwords, tokens and connection strings give direct access to databases and APIs.", fix=_FIX,
       confidence="medium", verified=False)
def passwords_in_logs(ctx):
    return _scan(ctx, "value")
