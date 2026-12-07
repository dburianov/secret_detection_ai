#!/usr/bin/env python3
"""Mock OpenAI-compatible chat completions endpoint for local smoke tests.

Reports one finding per chunk whose content looks credential-like, so you
can exercise the full scan pipeline (and client exit codes) without a real
LLM:

    python3 mock_llm_server.py 8899
    # config.yaml: llm.endpoint = "http://127.0.0.1:8899/v1/chat/completions"

Stdlib only.
"""

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CREDENTIAL_RE = re.compile(
    r"(TOKEN|API[_-]?KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE[_-]?KEY"
    r"|ACCESS[_-]?KEY)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            request = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            request = {}

        user_content = ""
        for message in request.get("messages", []):
            if message.get("role") == "user":
                user_content = str(message.get("content", ""))

        findings = []
        try:
            payload = json.loads(user_content.split("\n\n", 1)[1])
            for chunk in payload.get("files", []):
                source = str(chunk.get("source_code", ""))
                if CREDENTIAL_RE.search(source):
                    findings.append({
                        "file": chunk.get("file", "unknown"),
                        "line": chunk.get("start_line", 1),
                        "type": "API key",
                        "confidence": "high",
                        "redacted_evidence": "TOKEN=********",
                        "explanation": "mock detector: credential-like assignment found",
                        "recommendation": "move the value to a secret manager",
                    })
        except (IndexError, ValueError, TypeError):
            pass

        body = json.dumps({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": json.dumps({"findings": findings}),
                }
            }],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "total_tokens": 120,
            },
        }).encode()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    # Optional second arg to bind elsewhere (e.g. 0.0.0.0 for container
    # smoke tests reaching the mock via host.docker.internal).
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"mock LLM listening on {host}:{port}", file=sys.stderr)
    server.serve_forever()