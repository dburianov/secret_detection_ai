"""Tests for webhook callback signing and URL policy."""

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secretscan.callbacks import deliver_callback, is_callback_url_allowed, sign_payload


def test_sign_payload_matches_manual_hmac():
    body = b'{"status":"ok"}'
    secret = "s3cret"
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert sign_payload(secret, body) == expected


def test_is_callback_url_allowed_policy():
    assert is_callback_url_allowed("https://example.com/hook", False)
    assert is_callback_url_allowed("http://127.0.0.1:9/hook", False)
    assert is_callback_url_allowed("http://localhost:9/hook", False)
    assert not is_callback_url_allowed("http://example.com/hook", False)
    assert is_callback_url_allowed("http://example.com/hook", True)
    assert not is_callback_url_allowed("ftp://example.com/hook", True)


class _Receiver:
    """Tiny HTTP server capturing the last callback POST."""

    def __init__(self):
        self.received = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                outer.received.append({
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": self.rfile.read(length),
                })
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def test_deliver_callback_success_and_signature():
    import asyncio

    with _Receiver() as receiver:
        payload = {"status": "ok", "blocking_findings": 0}
        delivered = asyncio.run(
            deliver_callback(
                f"http://127.0.0.1:{receiver.port}/hook",
                payload,
                "hook-secret",
                job_id="job-123",
                timeout=5,
                retries=1,
            )
        )
        assert delivered
        assert len(receiver.received) == 1
        got = receiver.received[0]
        assert got["path"] == "/hook"
        assert json.loads(got["body"]) == payload
        assert got["headers"]["X-SecretScan-Job-Id"] == "job-123"
        assert got["headers"]["X-SecretScan-Signature"] == sign_payload(
            "hook-secret", got["body"]
        )


def test_deliver_callback_rejects_disallowed_url():
    import asyncio

    with pytest.raises(ValueError):
        asyncio.run(
            deliver_callback(
                "http://example.com/hook", {}, "s", job_id="j",
                timeout=5, retries=1, allow_insecure_http=False,
            )
        )


def test_deliver_callback_gives_up_after_retries():
    import asyncio

    # Port 1 on loopback: connection refused immediately.
    delivered = asyncio.run(
        deliver_callback(
            "http://127.0.0.1:1/hook", {"status": "ok"}, "",
            job_id="j", timeout=1, retries=2,
        )
    )
    assert delivered is False