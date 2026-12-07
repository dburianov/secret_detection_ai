# AI Secret Detection Service

FastAPI REST service that scans files, folders, archives and git
repositories for hardcoded secrets using an OpenAI-compatible LLM endpoint.
It ports the detection logic of the `gitlab/ai_secret_scan.yml_` CI script
(chunking with line-number preservation, batching, ignore patterns, finding
validation, evidence masking, dedup, confidence gating) behind an async job
API with signed webhook callbacks.

## Quick start

```bash
cd app
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cp config.yaml.example config.yaml       # then edit; secrets come from env
export OPENAI_API_KEY="<key from your LLM provider or gateway>"   # referenced as ${OPENAI_API_KEY}
export SECRETSCAN_CLIENT_TOKEN="$(openssl rand -hex 32)"          # client token — generate once, share the value with clients
export SECRETSCAN_WEBHOOK_SECRET="$(openssl rand -hex 32)"        # optional, callback signing key for the receiver

.venv/bin/python -m uvicorn secretscan.main:app --host 0.0.0.0 --port 8000
```

Config file location can be overridden with `SECRETSCAN_CONFIG=/path/to.yaml`.
The real `config.yaml` is gitignored; only `config.yaml.example` is committed.
Every string value in the config supports `${ENV_VAR}` interpolation, and
load fails loudly if a referenced variable is missing. Strings **without**
`${...}` are used as-is — `token: "MY_TOKEN"` sets the literal token
`MY_TOKEN`, it does not read an environment variable.

## Docker

```bash
cd app
docker build -t secretscan-app .

docker run --rm -p 8000:8000 \
  -v "$PWD/config.yaml:/etc/secretscan/config.yaml:ro" \
  secretscan-app
```

- The image includes `git` for repository scans; clones land in the
  container's `/tmp`, so no extra volumes are needed.
- `SECRETSCAN_CONFIG` defaults to `/etc/secretscan/config.yaml` — mount
  your config there (read-only). Config `${ENV_VAR}` references can be
  supplied with `docker run -e OPENAI_API_KEY=...` etc.
- Folder scans need the target tree inside the container: mount it and
  point `scanning.scan_root` at the mount point, e.g.
  `-v /tmp/secretscan-roots:/scan-roots` with `scan_root: /scan-roots`.
- The container runs as a non-root user (uid 10001), exposes port 8000
  and has a `/health` HEALTHCHECK built in.
- Interactive docs (Swagger UI at `/docs`) work the same as local; see
  `server.enable_docs` to disable them.

## API

Authenticate with `Authorization: Bearer <client token>` or `X-API-Key`.
Clients and their tokens are defined under `clients:` in config.yaml.

| Endpoint | Method | Body | Purpose |
|---|---|---|---|
| `/health` | GET | – | Liveness probe (no auth) |
| `/v1/scan/file` | POST | multipart: `files` (1+), optional `callback_url`, `callback_secret`, `options` (JSON) | Scan uploaded files |
| `/v1/scan/archive` | POST | multipart: `archive` (zip/tar/tar.gz), optional `filename`, `callback_url`, `callback_secret`, `options` | Scan an archive |
| `/v1/scan/folder` | POST | JSON: `path`, optional `callback_url`, `callback_secret`, `options` | Scan a server-side folder (must be under `scanning.scan_root`) |
| `/v1/scan/repository` | POST | JSON: `url`, optional `ref` (branch, tag or commit SHA), `base_ref`, `git_token`, `callback_url`, `callback_secret`, `options` | Clone and scan a git repo (`base_ref` enables diff-only mode) |
| `/v1/jobs/{job_id}` | GET | – | Fallback status/report fetch if a callback was lost |

All scan endpoints return `202 Accepted` with `{"job_id", "status", "status_url"}`.
Job statuses: `queued` → `running` → `completed` | `failed`.

### Interactive API docs (Swagger UI)

FastAPI serves interactive docs out of the box:

- `/docs` — Swagger UI: try every endpoint from the browser. Click
  **Authorize** and paste your client token (both `httpBearer` and the
  `X-API-Key` schemes are declared, so the token is attached to every
  request you fire from the UI).
- `/redoc` — read-only reference view.
- `/openapi.json` — the OpenAPI 3 schema.

Docs are **unauthenticated** by design (they expose the schema, not data —
every scan endpoint still requires a client token). To hide them entirely,
set `server.enable_docs: false` in config.yaml; `/docs`, `/redoc`,
`/docs/oauth2-redirect` and `/openapi.json` then return 404.

### Scan options (per-request false-positive control)

```json
{
  "exclude_paths": ["docs/", "*.min.js"],
  "exclude_finding_types": ["placeholder"],
  "allowlist": ["src/config.py:42"],
  "extra_prompt": "Also check SQL connection strings."
}
```

- `exclude_paths` — glob patterns skipped **before** scanning (same semantics
  as the CI scanner's `.ai_security_ignore_files`).
- `exclude_finding_types` — finding types dropped **after** validation.
- `allowlist` — exact `file:line` locations dropped from results *and*
  injected into the system prompt as known false positives.
- `extra_prompt` — appended to the generated system prompt.

The system prompt is built from: hardened base prompt (anti prompt-injection
+ strict JSON contract, ported from the CI script) → operator prompt from
`prompt.system` in config → per-request `extra_prompt` → allowlist section.

### Report shape

`GET /v1/jobs/{id}` (and the webhook payload) contain a report compatible
with the CI artifact `ai-secret-report.json`:

```json
{
  "status": "ok | warn | fail",
  "model": "...", "client_id": "...",
  "scan": {"kind": "file|folder|archive|repository", "note": "...",
           "files_ignored_by_patterns": 0, "files_skipped": 0},
  "files_scanned": 1, "batches_scanned": 1,
  "total_findings": 0, "blocking_findings": 0,
  "minimum_blocking_confidence": "medium",
  "detailed_results": [
    {"file": "...", "line": 1, "type": "...", "confidence": "high",
     "redacted_evidence": "API_KEY=********", "explanation": "...",
     "recommendation": "..."}
  ],
  "token_usage": {"prompt_tokens": 0, "completion_tokens": 0,
                  "total_tokens": 0, "api_reported_usage": true,
                  "per_batch": []}
}
```

`fail` means at least one finding meets `scanning.min_confidence`.
Findings are always masked — full secret values are never stored or returned.

## Webhook callbacks

If `callback_url` is provided, the final report is POSTed as JSON when the
job finishes (completed **or** failed), with:

- `X-SecretScan-Signature: sha256=<HMAC-SHA256 of the raw body>` — signed
  with the request's `callback_secret` or the client's `webhook_secret`.
- `X-SecretScan-Job-Id: <job id>`

Delivery retries with exponential backoff (`server.callback_retries`).
HTTPS is enforced for non-loopback callback URLs unless
`server.allow_insecure_http_callbacks: true` (development only).

## Security notes

- Per-client bearer tokens, constant-time comparison; tokens live only in
  config/env, never in code or logs.
- LLM responses are treated as untrusted: findings are validated against
  the actual chunk ranges and line counts; evidence is re-masked; response
  bodies are never logged.
- Folder scans are restricted to `scanning.scan_root`; archive entries with
  absolute paths or `..` components are rejected; binary and oversized files
  are skipped.
- Git tokens are injected into clone URLs in-memory and stripped from any
  error text.
- Jobs are held **in memory** — a restart loses running jobs. Rely on
  callbacks or re-scan after a restart. A persistent queue is a known
  future extension.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests/ -q
```

The suite covers config interpolation, prompt building, chunk/batch
correctness, finding validation & masking, false-positive filtering,
folder/archive/repository resolution (incl. traversal guards and a real
local git repo), callback HMAC signing against a live local receiver, and
end-to-end API flows with a mocked LLM.

For manual end-to-end runs without a real LLM, start
`tests/mock_llm_server.py` (reports one finding per credential-like chunk)
and point `llm.endpoint` at it.

## Clients

See `../clients/README.md` for bash, Python, Go (tested) and Rust
(source-only, untested) command-line clients.