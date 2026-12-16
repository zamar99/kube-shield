"""Container image supply-chain checks, plus optional Trivy vulnerability scanning."""
import json
import os
import re
import shutil
import subprocess

from ..redact import redact
from ..registry import Fix, NotAssessed, Violation, check, containers, violation

SC = "NSA-CISA: Supply chain"
# A pod's image field is free text written by whoever can create pods: it must not reach Trivy looking like a flag or URL.
IMAGE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,511}(@sha256:[A-Fa-f0-9]{64})?")
CREDENTIAL_VARS = ("TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN")


def parse_image(ref: str):
    """-> (registry, repository, tag, digest). Docker Hub is the default registry."""
    digest = ref.split("@", 1)[1] if "@" in ref else ""
    name = ref.split("@", 1)[0]
    tag = ""
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    first = name.split("/", 1)[0]
    if "/" in name and ("." in first or ":" in first or first == "localhost"):
        return first, name.split("/", 1)[1], tag, digest
    return "docker.io", name, tag, digest


def _images(ctx):
    for w in ctx.workloads():
        ctx.evaluated += 1
        for c in containers(w["spec"]):
            yield w, c, c.get("image", "")


@check("IMG-001", "images", "Mutable image tags (latest or no tag)", "medium", ["pods"],
       [SC, "CIS 5.5.x"],
       why="`latest` or an untagged image can change under you, so what runs in production is not what was reviewed.",
       impact="Unreviewed or malicious image updates are deployed on the next restart; rollbacks are unreliable.",
       fix=Fix("Pin an immutable version tag, ideally with a digest.", "image: registry.example.com/app:1.4.2@sha256:<digest>",
               ["docker buildx imagetools inspect registry.example.com/app:1.4.2  # find the digest"]))
def mutable_tag(ctx):
    for w, c, image in _images(ctx):
        _, _, tag, digest = parse_image(image)
        if not digest and tag in ("", "latest"):
            yield violation(w, f"image {image} uses " + ("the latest tag" if tag else "no tag"), c["name"])


@check("IMG-002", "images", "Images not pinned by digest", "low", ["pods"],
       [SC],
       why="A tag can be re-pointed by whoever controls the registry. A digest cannot.",
       impact="Supply-chain attacks on the registry or CI can swap the image silently.",
       fix=Fix("Reference images by digest.", "image: registry.example.com/app@sha256:<digest>"))
def no_digest(ctx):
    for w, c, image in _images(ctx):
        if "@sha256:" not in image:
            yield violation(w, f"image {image} has no digest", c["name"])


@check("IMG-003", "images", "Images from untrusted registries", "medium", ["pods"],
       [SC],
       why="Pulling from public registries bypasses scanning and provenance controls.",
       impact="Typosquatted or compromised images run inside the cluster.",
       fix=Fix("Mirror approved images into your trusted registry and update the references.",
               "image: registry.example.com/mirror/nginx:1.27.0"),
       confidence="medium")
def registries(ctx):
    trusted = [t.lower() for t in ctx.settings.trusted_registries]
    if not trusted:
        raise NotAssessed("No trusted registries configured. Set KUBESHIELD_TRUSTED_REGISTRIES to enable this check.")
    for w, c, image in _images(ctx):
        registry = parse_image(image)[0].lower()
        if registry not in trusted:
            yield violation(w, f"registry {registry} is not in the trusted list", c["name"])


@check("IMG-004", "images", "Image signature verification", "info", ["webhooks"],
       [SC, "NSA-CISA: Supply chain"], confidence="low", verified=False,
       why="Signature verification (Sigstore/cosign) proves an image came from your pipeline.",
       impact="Without it nothing prevents unsigned or tampered images from running.",
       fix=Fix("Enforce signatures with an admission controller such as Kyverno, Sigstore policy-controller or Ratify."))
def signatures(ctx):
    hooks = [h["metadata"]["name"] for h in ctx.items("webhooks", optional=True)]
    known = [h for h in hooks if any(k in h.lower() for k in ("kyverno", "policy-controller", "sigstore", "ratify", "connaisseur", "gatekeeper"))]
    reason = ("Found admission controller(s) " + ", ".join(known) + ". Their policies are not inspected, so signature enforcement cannot be confirmed."
              if known else "No signature-verifying admission controller was detected, but this cannot be proven from the API alone.")
    raise NotAssessed(reason)


# ------------------------------------------------------------------ Trivy
def _trivy_env(settings, image):
    """Registry credentials go only to registries the operator listed as trusted. Trivy would otherwise send them to
    whatever host an image name points at, including one an attacker controls."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("KUBESHIELD_")}
    if parse_image(image)[0].lower() not in {t.lower() for t in settings.trusted_registries}:
        for name in CREDENTIAL_VARS:
            env.pop(name, None)
    # Trivy unpacks its database (hundreds of MB) in TMPDIR: the container's small /tmp cannot hold it
    env["TMPDIR"] = os.path.abspath(os.path.join(settings.data_dir, "trivy-tmp"))
    os.makedirs(env["TMPDIR"], exist_ok=True)
    return env


def trivy_scan(settings, image):
    """Run Trivy against the registry (no docker pull). Returns parsed JSON; raises NotAssessed on tool problems."""
    if not shutil.which(settings.trivy_bin):
        raise NotAssessed("Trivy is not installed. Install it or use the Docker image that bundles it.")
    if "://" in image or not IMAGE_REF.fullmatch(image):
        return {"error": "not a valid image reference"}
    try:
        done = subprocess.run([settings.trivy_bin, "image", "--quiet", "--format", "json", "--scanners", "vuln",
                               "--image-src", "remote", "--timeout", "300s",
                               "--cache-dir", os.path.join(settings.data_dir, "trivy-cache"), "--", image],
                              capture_output=True, text=True, timeout=330, env=_trivy_env(settings, image))
    except subprocess.TimeoutExpired:
        return {"error": "timed out"}
    if done.returncode != 0:
        return {"error": redact(done.stderr.strip().splitlines()[-1] if done.stderr.strip() else "trivy failed")[:200]}
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {"error": "unreadable trivy output"}


def _scan_all(ctx):
    def run():
        images = {}
        for w, c, image in _images(ctx):
            images.setdefault(image, w)
        picked = list(images)[: ctx.settings.max_images]
        results = {}
        from concurrent.futures import ThreadPoolExecutor
        # shortcut: serial, parallel Trivy runs contend for the shared cache lock; raise once the DB is pre-warmed
        with ThreadPoolExecutor(1) as pool:
            for image, res in zip(picked, pool.map(lambda i: trivy_scan(ctx.settings, i), picked)):
                results[image] = (images[image], res)
        return results, len(images) - len(picked)
    return ctx.snap.memo("trivy", run)


def _trivy(ctx):
    if getattr(ctx.snap.source, "demo", False):
        raise NotAssessed("Image vulnerability scanning is disabled in demo mode: the demo images are fictional and no CVE data is invented.")
    results, skipped = _scan_all(ctx)
    failed = [i for i, (_, r) in results.items() if "error" in r]
    if results and len(failed) == len(results):
        raise NotAssessed(f"Trivy could not scan any image ({results[failed[0]][1]['error']}). Registry credentials or network access may be missing.")
    if failed:
        ctx.partial.append(f"{len(failed)} image(s) could not be scanned")
    if skipped:
        ctx.partial.append(f"{skipped} image(s) beyond KUBESHIELD_MAX_IMAGES were not scanned")
    return results


@check("IMG-005", "images", "Critical and high CVEs in running images", "high", ["pods"],
       [SC, "CIS 5.5.1"], confidence="high",
       why="Images contain OS and library packages with published vulnerabilities.",
       impact="Known exploits against these packages can give attackers code execution inside the container.",
       fix=Fix("Rebuild on an updated base image and upgrade the affected packages (fixed versions are listed in the evidence).",
               "# Dockerfile\nFROM debian:12-slim  # use a current, supported base\nRUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*",
               ["trivy image --severity HIGH,CRITICAL <image>"], "Requires a rebuild and rollout; check for behaviour changes in upgraded packages."))
def cves(ctx):
    for image, (w, res) in _trivy(ctx).items():
        if "error" in res:
            continue
        ctx.evaluated += 1
        vulns = [v for r in res.get("Results", []) for v in r.get("Vulnerabilities") or [] if v.get("Severity") in ("CRITICAL", "HIGH")]
        if vulns:
            crit = sum(v["Severity"] == "CRITICAL" for v in vulns)
            fixable = [f"{v['VulnerabilityID']} {v.get('PkgName')} {v.get('InstalledVersion')}→{v.get('FixedVersion')}" for v in vulns if v.get("FixedVersion")][:5]
            yield violation(w, f"{image}: {crit} critical, {len(vulns) - crit} high. Fixable examples: " + ("; ".join(fixable) or "none have a fix yet"))


@check("IMG-006", "images", "Images built on an end-of-life OS", "high", ["pods"],
       [SC],
       why="End-of-life distributions no longer receive security fixes.",
       impact="Every new vulnerability in the base OS stays unpatched.",
       fix=Fix("Rebase onto a supported distribution release.", "FROM debian:12-slim"))
def eol(ctx):
    for image, (w, res) in _trivy(ctx).items():
        os_meta = ((res.get("Metadata") or {}).get("OS") or {}) if "error" not in res else {}
        if os_meta.get("EOSL"):
            yield violation(w, f"{image} uses {os_meta.get('Family')} {os_meta.get('Name')} which is end-of-life")
