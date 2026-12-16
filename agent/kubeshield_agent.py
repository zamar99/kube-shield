#!/usr/bin/env python3
"""KubeShield host companion agent.

Run this on the machine where you did `gcloud auth login` / `az login`. It lets the containerised app obtain a
short-lived cluster access token WITHOUT mounting your home directory or the Docker socket.

Security properties:
  * a fixed set of endpoints (status, clusters, credentials), nothing that runs arbitrary commands;
  * every argument is validated against a strict pattern in kubeshield/hostcli.py;
  * every request needs `Authorization: Bearer <token>` (random per start, compared in constant time);
  * binds to 127.0.0.1 by default; no CORS headers, so web pages cannot call it;
  * request size and CLI runtime are bounded; logs never contain tokens.

Usage:  python agent/kubeshield_agent.py [--bind 127.0.0.1] [--port 7788]
"""
import argparse
import hmac
import json
import logging
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kubeshield.hostcli import HostCLIError, LocalHost  # noqa: E402
from kubeshield.redact import RedactingFilter  # noqa: E402

log = logging.getLogger("kubeshield.agent")
HOST = LocalHost()
MAX_BODY = 4096
MIN_TOKEN = 24


class Handler(BaseHTTPRequestHandler):
    server_version = "KubeShieldAgent"
    timeout = 15

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)

    def _send(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        given = self.headers.get("Authorization", "")
        return hmac.compare_digest(given.encode(), ("Bearer " + self.server.token).encode())

    def _handle(self, body):
        try:
            if self.path == "/v1/status":
                return self._send(200, HOST.status())
            if self.path == "/v1/clusters":
                return self._send(200, {"clusters": HOST.list_clusters(body.get("provider"), body)})
            if self.path == "/v1/credentials":
                return self._send(200, HOST.credentials(body.get("provider"), body))
            self._send(404, {"error": "not found"})
        except HostCLIError as e:
            self._send(400, {"error": str(e), "code": e.code})
        except Exception:
            log.exception("agent error")
            self._send(500, {"error": "internal error", "code": "internal"})

    def do_GET(self):
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        if self.path != "/v1/status":
            return self._send(404, {"error": "not found"})
        self._handle({})

    def do_POST(self):
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "invalid request", "code": "invalid_argument"})
        self._handle(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bind", default="127.0.0.1", help="interface to listen on (Linux Docker: the docker0 address, e.g. 172.17.0.1)")
    parser.add_argument("--port", type=int, default=7788)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger().handlers[0].addFilter(RedactingFilter())
    token = os.environ.get("KUBESHIELD_AGENT_TOKEN", "")
    if token and len(token) < MIN_TOKEN:
        sys.exit(f"KUBESHIELD_AGENT_TOKEN must be at least {MIN_TOKEN} characters: it can obtain access to your clusters.")
    if args.bind in ("0.0.0.0", "::", ""):
        print("WARNING: listening on every interface. Anyone on your network can reach the agent, over unencrypted HTTP. "
              "Use the default, or on Linux the docker0 address.", file=sys.stderr, flush=True)
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.token = token or secrets.token_urlsafe(32)
    print(f"KubeShield agent listening on http://{args.bind}:{args.port}")
    print(f"Agent token (put in .env as KUBESHIELD_AGENT_TOKEN): {server.token}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
