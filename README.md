# AI Secret Detection

Scan files, folders, archives and git repositories for hardcoded secrets
using an LLM — as a self-hosted REST service, from CLI clients, or as a
pre-commit / CI / push-webhook gate.

The detection engine ports the logic of GitLab's `gitlab/ai_secret_scan.yml`
CI script (chunking with line-number preservation, batching, ignore patterns,
finding validation, evidence masking, dedup and confidence gating) behind an
async job API with signed webhook callbacks. **Findings are always masked —
full secret values are never stored or returned**, so reports are safe to
archive in CI artifacts.

## How it works

```
 clients (bash / python / go / rust)          examples
 ┌────────────────────────────┐        ┌─────────────────────────┐
 │ push-file / push-folder /  │        │ CI pipelines (GitLab,   │
 │ push-repo / status         │        │ GitHub Actions),        │
 └─────────────┬──────────────┘        │ pre-commit hook,        │
               │ HTTPS + bearer token  │ push-webhook receiver   │
               ▼                       └────────────┬────────────┘
 ┌────────────────────────────┐                     │
 │ app/ — FastAPI service     │◄────────────────────┘
 │  • async scan jobs, in-memory queue
 │  • OpenAI-compatible LLM endpoint
 │  • finding validation + evidence masking
 │  • signed webhook callbacks (HMAC-SHA256)
 └────────────────────────────┘
```

Everything talks JSON over HTTP. Scan endpoints return `202 Accepted` with a
job id; clients either poll `/v1/jobs/{id}` or receive the final report via
an HMAC-signed webhook callback.

## Repository layout

```
app/        FastAPI scan service (Python 3.9+, stdlib + fastapi/uvicorn)
clients/    CLI clients: bash, Python (stdlib-only), Go (stdlib-only),
            Rust (source-only reference, untested)
examples/
  ci/       GitLab CI + GitHub Actions pipeline examples (action refs
            pinned to commit SHAs)
  pre-commit/  pre-commit framework hook / classic git hook for staged files
  webhook/  stdlib-only push-webhook receiver (GitHub/GitLab) that triggers
            diff or full scans on push
```

## Quick start

Service (full instructions in [`app/README.md`](app/README.md)):

```bash
cd app
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp config.yaml.example config.yaml        # edit; secrets via ${ENV_VAR}
export OPENAI_API_KEY="<llm key>"
export SECRETSCAN_CLIENT_TOKEN="$(openssl rand -hex 32)"
.venv/bin/python -m uvicorn secretscan.main:app --host 0.0.0.0 --port 8000
```

Scan something with any client (full matrix in
[`clients/README.md`](clients/README.md)):

```bash
export SECRETSCAN_URL="http://localhost:8000"
export SECRETSCAN_TOKEN="<client token from config.yaml>"

bash    clients/bash/secret-scan.sh        push-folder .
python3 clients/python/secret_scan_client.py push-file app.py
go      (cd clients/golang && go build -o secret-scan .) && ./secret-scan push-repo <git-url> --ref main
```

## Exit-code contract (all clients and hooks)

| Code | Meaning |
|------|---------|
| `0`  | scan completed, no blocking findings |
| `1`  | blocking findings detected (fail the build / commit) |
| `2`  | client or transport error |

## Security properties

- Per-client bearer tokens, constant-time comparison; tokens live only in
  config/env, never in code or logs.
- LLM output is treated as untrusted: findings are validated against real
  chunk ranges, evidence is re-masked, responses are never logged.
- Folder scans are jailed to `scanning.scan_root`; archives with traversal
  paths are rejected; git tokens are stripped from error text.
- Callbacks are HMAC-signed (`X-SecretScan-Signature`); the example webhook
  receiver verifies GitHub/GitLab push-event signatures.
- CI examples pin GitHub Actions to full commit SHAs.

## Versioning

Service and all clients are versioned **0.0.1** and kept in sync (see
`app/secretscan/__init__.py` and the `## Versioning` section of
[`clients/README.md`](clients/README.md)). Every client prints its version
without a token: `secret-scan version`.

## Tests

```bash
cd app
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q
```

The suite (58 tests) covers config interpolation, prompt building,
chunk/batch correctness, finding validation and masking, path-traversal
guards, a real local git repo, callback HMAC signing and end-to-end API
flows against a mocked LLM (`app/tests/mock_llm_server.py`).

## License

[MIT](LICENSE) © 2026 Dmytro Burianov
