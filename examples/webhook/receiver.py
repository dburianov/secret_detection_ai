#!/usr/bin/env python3
"""Push-webhook receiver — triggers AI Secret Detection scans on git push.

A small stdlib-only HTTP server that GitLab/GitHub call on push events.
After authenticating the delivery it starts the secret-scan client
(`push-repo`, diff mode when both SHAs are known) in a background thread
and answers 202 Accepted immediately, so the platform never times out.

Usage:
  export WEBHOOK_SECRET="<shared secret configured on the git platform>"
  export SECRETSCAN_URL="https://secretscan.example.com"
  export SECRETSCAN_TOKEN="<client token>"
  python3 receiver.py [--host 127.0.0.1] [--port 8080] [--path /webhook]
                      [--client clients/bash/secret-scan.sh]

Environment:
  WEBHOOK_SECRET   Required. HMAC key for GitHub (X-Hub-Signature-256) or
                   plain shared token for GitLab (X-Gitlab-Token).
  SECRETSCAN_CLIENT  Client to invoke (default clients/bash/secret-scan.sh;
                   paths not ending in .sh are executed directly, so a
                   compiled Go/Rust binary works too).
  SECRETSCAN_SCAN_TIMEOUT  Seconds before a scan subprocess is killed
                   (default 900).
  SECRETSCAN_URL / SECRETSCAN_TOKEN / SECRETSCAN_GIT_TOKEN are passed to
  the client unchanged.

Security notes:
  - Refuses to start without WEBHOOK_SECRET.
  - Signatures/tokens are compared in constant time.
  - Only http(s) clone URLs are accepted; the client is invoked with an
    argument list (no shell), so payload data cannot inject commands.
  - Bind to 127.0.0.1 and put a TLS-terminating reverse proxy in front
    for anything beyond local testing.
"""

import argparse
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_CLIENT = "clients/bash/secret-scan.sh"
MAX_BODY_BYTES = 1_000_000
ZERO_SHA = "0" * 40


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def valid_sha(sha):
    return (isinstance(sha, str) and len(sha) == 40 and sha != ZERO_SHA
            and all(c in "0123456789abcdef" for c in sha.lower()))


def extract_push(payload):
    """Return (url, sha, base_sha_or_None) for a scannable push, else None."""
    repository = payload.get("repository") or {}
    project = payload.get("project") or {}
    url = (repository.get("clone_url") or project.get("git_http_url")
           or repository.get("git_http_url") or "")
    after = payload.get("after") or payload.get("checkout_sha") or ""
    before = payload.get("before") or ""
    if not url.startswith(("http://", "https://")):
        return None
    if not valid_sha(after):  # branch/tag deletion or unknown payload
        return None
    return url, after, (before if valid_sha(before) else None)


def run_scan(url, sha, base):
    """Invoke the client in this (background) thread and log the outcome."""
    client = os.environ.get("SECRETSCAN_CLIENT", DEFAULT_CLIENT)
    argv = (["bash", client] if client.endswith(".sh") else [client])
    argv += ["push-repo", url, "--ref", sha]
    if base:
        argv += ["--base-ref", base]
    timeout = int(os.environ.get("SECRETSCAN_SCAN_TIMEOUT", "900"))
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log(f"scan failed to start: {type(exc).__name__}: {exc}")
        return
    tail = "\n".join(proc.stdout.splitlines()[-20:])
    log(f"scan finished (exit {proc.returncode}):\n{tail}")


class Handler(BaseHTTPRequestHandler):
    server_version = "SecretScanWebhook/1.0"

    def _reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authenticated(self, raw):
        secret = self.server.webhook_secret.encode()
        sig = self.headers.get("X-Hub-Signature-256", "")
        if sig:  # GitHub: HMAC-SHA256 of the raw body
            expected = "sha256=" + hmac.new(secret, raw, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, sig)
        token = self.headers.get("X-Gitlab-Token")
        if token is not None:  # GitLab: plain shared token header
            return hmac.compare_digest(self.server.webhook_secret, token)
        return False

    def do_POST(self):
        if self.path.split("?")[0] != self.server.webhook_path:
            return self._reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return self._reply(400, {"error": "bad content length"})
        if length <= 0:
            return self._reply(400, {"error": "empty body"})
        if length > MAX_BODY_BYTES:
            return self._reply(413, {"error": "body too large"})
        raw = self.rfile.read(length)

        if not self._authenticated(raw):
            return self._reply(403, {"error": "authentication failed"})
        if self.headers.get("X-GitHub-Event") == "ping":
            return self._reply(200, {"msg": "ping acknowledged"})

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._reply(400, {"error": "invalid JSON"})

        push = extract_push(payload)
        if push is None:
            return self._reply(200, {"msg": "ignored (not a scannable push)"})
        url, sha, base = push
        log(f"push accepted: url={url} ref={sha[:12]} "
            f"base={base[:12] if base else '-'}")
        threading.Thread(target=run_scan, args=(url, sha, base),
                         daemon=True).start()
        return self._reply(202, {"status": "accepted", "ref": sha})

    def do_GET(self):
        if self.path.split("?")[0] in ("/health", "/healthz"):
            return self._reply(200, {"status": "ok"})
        return self._reply(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        log("http: " + (fmt % args))


def main():
    parser = argparse.ArgumentParser(
        description="Push-webhook receiver for AI Secret Detection scans.")
    parser.add_argument("--host", default=os.environ.get("WEBHOOK_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("WEBHOOK_PORT", "8080")))
    parser.add_argument("--path", default=os.environ.get("WEBHOOK_PATH", "/webhook"))
    parser.add_argument("--client", default=os.environ.get("SECRETSCAN_CLIENT", DEFAULT_CLIENT),
                        help="secret-scan client to invoke (see module docstring)")
    args = parser.parse_args()

    secret = os.environ.get("WEBHOOK_SECRET", "")
    if not secret:
        print("ERROR: WEBHOOK_SECRET must be set (the shared secret "
              "configured on the git platform).", file=sys.stderr)
        return 2
    os.environ["SECRETSCAN_CLIENT"] = args.client

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.webhook_secret = secret
    server.webhook_path = args.path if args.path.startswith("/") else "/" + args.path
    log(f"listening on {args.host}:{server.server_port}{server.webhook_path} "
        f"(client: {args.client})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())