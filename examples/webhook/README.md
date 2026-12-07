# Push-webhook receiver — scan on git push

`receiver.py` is a stdlib-only HTTP server (Python 3.9+) that your git
platform calls on **push events**. It authenticates the delivery, answers
`202 Accepted` immediately, and runs a client `push-repo` scan in the
background — as a **diff scan** (`--base-ref before --ref after`) when both
SHAs are present, otherwise a full scan of the pushed commit. Branch/tag
deletions and non-push events are ignored.

## Run it

```bash
export WEBHOOK_SECRET="$(openssl rand -hex 32)"     # required, shared with the platform
export SECRETSCAN_URL="https://secretscan.example.com"
export SECRETSCAN_TOKEN="<client token>"
# export SECRETSCAN_GIT_TOKEN="<token for private repos>"
python3 receiver.py --host 0.0.0.0 --port 8080 --client /path/to/secret-scan.sh
```

| Env / flag | Purpose | Default |
|------------|---------|---------|
| `WEBHOOK_SECRET` | Shared secret: GitHub HMAC key / GitLab token | *required* |
| `SECRETSCAN_URL`, `SECRETSCAN_TOKEN`, `SECRETSCAN_GIT_TOKEN` | Passed to the client unchanged | — |
| `SECRETSCAN_CLIENT` / `--client` | Client to invoke; non-`.sh` paths are executed directly (Go/Rust binaries work) | `clients/bash/secret-scan.sh` |
| `SECRETSCAN_SCAN_TIMEOUT` | Kill the scan subprocess after N seconds | 900 |
| `WEBHOOK_HOST` / `--host` | Bind address | `127.0.0.1` |
| `WEBHOOK_PORT` / `--port` | Bind port | 8080 |
| `WEBHOOK_PATH` / `--path` | Webhook URL path | `/webhook` |

`GET /health` answers `200 {"status":"ok"}` for your own monitoring.

## GitLab setup

1. Project → **Settings → Webhooks**.
2. URL: `https://your-receiver.example/webhook` (must be reachable from
   GitLab; put a TLS-terminating reverse proxy in front of the receiver).
3. **Secret token**: the same value as `WEBHOOK_SECRET` (sent as
   `X-Gitlab-Token`).
4. Trigger: **Push events** only.

## GitHub setup

1. Repository → **Settings → Webhooks → Add webhook**.
2. Payload URL: `https://your-receiver.example/webhook`.
3. Content type: `application/json`.
4. **Secret**: the same value as `WEBHOOK_SECRET` (GitHub sends
   `X-Hub-Signature-256: sha256=<hmac>`; the receiver verifies it against
   the raw body in constant time).
5. Events: **Push** events only (the `ping` event sent on creation is
   acknowledged with 200).

## Results and limitations

- Scan outcomes are logged to the receiver's stderr (last 20 lines of the
  client output, including the job id and final status). For richer
  delivery, point the service's own callbacks at another system instead —
  see the callback-signature section in `../../clients/README.md`.
- The receiver runs **one scan thread per delivery** and keeps no queue;
  protect it with a reverse proxy if you expect bursts.
- The machine running the receiver (or the service behind it) must be able
  to reach the repository URL; private repos need `SECRETSCAN_GIT_TOKEN`.
- Only `http(s)` clone URLs are accepted, and the client is spawned with an
  argument list (no shell) — payload data cannot inject commands.
- For production, run behind HTTPS and restrict `--host` appropriately;
  the default `127.0.0.1` bind assumes a reverse proxy.