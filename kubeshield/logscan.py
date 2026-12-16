"""Find exposed credentials in log text. Pure functions: they report what kind of credential is on which line and
never return the value, so nothing downstream can store or show it."""
from __future__ import annotations

import base64
import json
import re
import time
from typing import Iterator, List, NamedTuple, Tuple

from .detector import words

MAX_LINE = 20_000  # bound regex work on pathological lines


class Hit(NamedTuple):
    tier: str   # "key": recognised credential format; "value": password / token / header / connection string
    what: str   # human label, never contains the value
    line: int   # 1-based, within the text that was scanned


# ---- recognised formats. Every quantifier is bounded or anchored by a literal prefix.
FORMATS = [(label, re.compile(rx)) for label, rx in (
    ("private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,255}"),
    ("Slack token", r"\bxox[abprs]-[0-9A-Za-z-]{10,255}"),
    ("Slack webhook URL", r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{6,20}/B[A-Za-z0-9_]{6,20}/[A-Za-z0-9_]{18,40}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("Google OAuth access token", r"\bya29\.[0-9A-Za-z_-]{20,2048}"),
    ("Stripe live key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,255}"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{30,255}"),
    ("OpenAI API key", r"\bsk-(?:proj-[A-Za-z0-9_-]{30,255}|[A-Za-z0-9]{40,255}\b)"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{20,30}\.[A-Za-z0-9_-]{40,50}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("Azure storage account key", r"(?i)\bAccountKey=[A-Za-z0-9+/]{40,512}={0,2}"),
)]
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,2048}\.eyJ[A-Za-z0-9_-]{2,8192}\.[A-Za-z0-9_-]{8,2048}")
URL_PASSWORD = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,30}://[^/\s:@'\"]{0,128}:(?P<secret>[^/\s@'\"]{1,256})@[A-Za-z0-9\[\]_.-]")
AUTH_HEADER = re.compile(r"(?i)\b(?:proxy-)?authorization[\"']?\s{0,3}[:=]\s{0,3}[\"'\[]{0,2}(?P<scheme>basic|bearer|token|apikey)\s{1,3}(?P<secret>[A-Za-z0-9._~+/=-]{8,4096})")
BEARER = re.compile(r"(?i)\bbearer[ \t]{1,3}(?P<secret>[A-Za-z0-9._~+/=-]{16,4096})")
SIGNED_URL = re.compile(r"(?i)[?&](?:sig|x-amz-signature|x-goog-signature)=(?P<secret>[A-Za-z0-9%+/=_-]{30,512})")

# command lines, prose, XML and cookies. The secret is group "secret"; the flag says whether it must contain a digit.
SHAPES = [(label, needle, re.compile(rx), digit) for label, needle, rx, digit in (
    ("password on a curl command line", "curl", r"\bcurl\b.{0,300}?\s(?:-u|--user)[ =][\"']?[^\s:\"']{1,64}:(?P<secret>[^\s\"']{4,256})", False),
    ("password on a mysql command line", "mysql", r"\bmysql(?:dump|admin)?\b.{0,300}?\s-p(?P<secret>[^\s\-=][^\s]{3,255})", False),
    ("Redis requirepass value", "requirepass", r"\brequirepass[ \t]{1,8}[\"']?(?P<secret>[^\s\"']{6,256})", False),
    ("password written in a sentence", "ass", r"(?i)\b(?:password|passwd|passphrase)[ \t]{1,3}(?:(?:was|has been)[ \t]{1,3})?(?:is|set to|changed to)[ \t]{1,3}[\"']?(?P<secret>[^\s\"']{6,256})", True),
    ("password in an XML element", "</", r"(?i)<(?P<tag>[\w.:-]{0,40}(?:password|passwd|secret|token))>(?P<secret>[^<]{6,512})</(?P=tag)>", False),
    ("session cookie", "ookie", r"(?i)\b(?:set-)?cookie[\"']?[ \t]{0,3}:.{0,500}?\b[\w.-]{0,40}(?:sess|sid|token|auth)[\w.-]{0,40}=(?P<secret>[A-Za-z0-9%._~+/=-]{16,4096})", True),
)]
ANSI = re.compile(r"\x1b\[[0-9;]{0,20}[A-Za-z]")

# name = value / "name": "value" / name: value. The name's last word(s) decide whether it is a credential.
PAIR = re.compile(r"""(?<![\w.-])-{0,2}["']?(?P<field>[A-Za-z_][\w.-]{0,100})["']?(?P<sep>[ \t]{0,3}(?:=>|:=|[:=])[ \t]{0,3})""")
VALUE = re.compile(r""""(?P<double>[^"\r\n]{0,4096})"|'(?P<single>[^'\r\n]{0,4096})'|(?P<bare>[^\s,;{}\[\]()"'<>|]{1,4096})""")
# PAIR stops at the separator so pairs can overlap: in "dump: db_password=x" the second pair must still be seen.
# The value is read only for credential-like names: reading it for every "a=" made a hostile line quadratic.
MAX_CREDENTIAL_PAIRS = 200
LAST_WORD = {"password", "passwd", "passphrase", "pwd", "pass", "secret", "token", "apikey", "secretkey", "accesskey", "privatekey",
             "credential", "credentials", "authtoken", "accesstoken", "clientsecret"}
LAST_TWO = {"api_key", "secret_key", "access_key", "private_key", "account_key", "auth_key", "signing_key", "encryption_key"}
PASSWORDISH = {"password", "passwd", "passphrase", "pwd", "pass"}
NOT_CREDENTIAL_PREFIX = {"next", "page", "continuation", "sync", "resume", "public", "cancel", "cancellation"}  # pagination cursors etc.
PLACEHOLDER = re.compile(r"(?i)\*{2,}|x{4,}|\.{3,}|redacted|filtered|hidden|masked|removed|omitted|sensitive|changeme|example\.com|^<|>$|^\$|\$\{|\$\(|\{\{|%[sdv]|^\{")
ORDINARY = {"absent", "added", "admin", "anonymous", "basic", "bearer", "changed", "configured", "correct", "created", "deleted", "disabled",
            "empty", "enabled", "expired", "failed", "failure", "false", "found", "incorrect", "invalid", "loaded", "malformed",
            "mismatch", "missing", "none", "null", "password", "provided", "rejected", "required", "reset", "revoked",
            "rotated", "secret", "string", "success", "successful", "successfully", "token", "true", "undefined", "unknown",
            "updated", "valid", "wrong"}


def _credential_field(field: str):
    parts = words(field)[:-1]  # words() appends a "field=..." token
    if not parts or parts[0] in NOT_CREDENTIAL_PREFIX:
        return None
    if parts[-1] in LAST_WORD or "_".join(parts[-2:]) in LAST_TWO:
        return parts[-1]
    return None


def _real_value(value: str, kind: str, explicit: bool) -> bool:
    """explicit: the value was quoted or assigned with '=', as opposed to prose such as `token: expired`."""
    v = value.strip().rstrip(".:!?")
    if not 6 <= len(v) <= 4096 or PLACEHOLDER.search(v) or v.lower() in ORDINARY:
        return False
    if v.startswith(("/", "./", "~/")) or "://" in v:  # file paths and URLs (URL passwords are handled separately)
        return False
    if re.fullmatch(r"[a-z][a-z0-9.-]{0,62}/[a-z0-9][a-z0-9.-]{0,252}", v):  # namespace/name, or a type like kubernetes.io/tls
        return False
    if re.fullmatch(r"0x[0-9A-Fa-f]+|(?i:not)[_-]\w+|[a-z]+(?::[a-z-]+)+", v):  # addresses, not_set, system:serviceaccount
        return False
    if re.fullmatch(r"\d+(?:/\d+)+", v):  # "pass: 120/120"
        return False
    if not explicit and re.match(r"[A-Za-z_]\w{0,60}=[^=]", v):  # "Secret: resourceVersion=123" names another field
        return False
    if kind not in PASSWORDISH and re.fullmatch(r"[a-z]+(?:-[a-z]+)+", v):  # secret=my-tls-secret is a name, not a value
        return False
    if re.fullmatch(r"\d+", v):
        return kind in PASSWORDISH
    if not explicit and v.isalpha():  # "password: incorrect", "token: signature"
        return False
    return True


def _walk(record, depth=0) -> Iterator[tuple]:
    if depth > 30:
        return
    if isinstance(record, dict):
        for key, value in record.items():
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                yield str(key), str(value)
            else:
                yield from _walk(value, depth + 1)
    elif isinstance(record, list):
        for item in record:
            yield from _walk(item, depth + 1)


def _pairs(line: str) -> Iterator[tuple]:
    """(field, value, explicit) from a JSON log line, or from key=value / key: value text."""
    start = line.find("{")
    if start >= 0 and line.rstrip().endswith("}"):
        try:
            for field, value in _walk(json.loads(line[start:])):
                yield field, value, True
        except (ValueError, RecursionError):
            pass
    for text in (line, line.replace('\\"', '"')) if '\\"' in line else (line,):  # also JSON escaped inside JSON
        read = 0
        for match in PAIR.finditer(text):
            if not _credential_field(match["field"]):
                continue
            m = VALUE.match(text, match.end())
            if not m:
                continue
            read += 1
            if read > MAX_CREDENTIAL_PAIRS:
                break
            value = next(x for x in (m["double"], m["single"], m["bare"]) if x is not None)
            if m["bare"] is not None:  # "a=1&b=2" is two pairs, but "p&ss" is one password
                value = re.split(r"&(?=[\w.%-]{1,50}=)", value, maxsplit=1)[0]
            yield match["field"], value, "=" in match["sep"] or m["bare"] is None


def _basic_is_real(value: str) -> bool:
    try:
        return b":" in base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except ValueError:
        return False


def scan_line(line: str) -> List[tuple]:
    """[(tier, label)] for one line, each label at most once."""
    line = line[:MAX_LINE]
    if "\x1b" in line:  # colour codes would split "password" from its value
        line = ANSI.sub("", line)
    found = {}
    for label, needle, rx, digit in SHAPES:
        if needle in line.lower():
            for m in rx.finditer(line):
                v = m["secret"]
                if not PLACEHOLDER.search(v) and v.lower().rstrip(".,:!?") not in ORDINARY and (not digit or any(c.isdigit() for c in v)):
                    found[label] = "value"
    for label, rx in FORMATS:
        if rx.search(line):
            found[label] = "key"
    if "eyJ" in line and JWT.search(line):
        found["JSON Web Token"] = "value"
    if "://" in line:
        for m in URL_PASSWORD.finditer(line):
            if not PLACEHOLDER.search(m["secret"]):
                found["password in a connection URL"] = "value"
    for m in AUTH_HEADER.finditer(line):
        if PLACEHOLDER.search(m["secret"]) or m["secret"].lower() in ORDINARY:
            continue
        if m["scheme"].lower() != "basic" or _basic_is_real(m["secret"]):
            found[f"Authorization header ({m['scheme'].title()})"] = "value"
    if not any(k.startswith("Authorization") for k in found):
        for m in BEARER.finditer(line):
            if any(c.isdigit() for c in m["secret"]) and not PLACEHOLDER.search(m["secret"]):
                found["bearer token"] = "value"
    if SIGNED_URL.search(line):
        found["signed URL signature"] = "value"
    for field, value, explicit in _pairs(line):
        kind = _credential_field(field)
        if kind and _real_value(value, kind, explicit):
            name = re.sub(r"[^\w.-]", "", field)[:40]
            found[f"value of '{name}'"] = "value"
    return [(tier, label) for label, tier in found.items()]


def scan_text(text: str) -> List[Hit]:
    return scan_text_within(text, 0)[0]


def scan_text_within(text: str, seconds: float) -> Tuple[List[Hit], bool]:
    """(hits, finished). Newest lines first, so a log crafted to be slow to scan cannot stall the server: after
    `seconds` the rest is left unread and the caller reports the gap."""
    deadline = time.monotonic() + seconds if seconds else None
    lines, hits = text.splitlines(), []
    for n in range(len(lines), 0, -1):
        if deadline and time.monotonic() > deadline:
            return hits[::-1], False
        hits += [Hit(tier, label, n) for tier, label in reversed(scan_line(lines[n - 1]))]
    return hits[::-1], True
