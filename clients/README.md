# Secret Detection Clients

CLI clients for the AI Secret Detection service (`../app`). Three tested
implementations (bash, Python, Go) and one **source-only, untested**
reference (Rust — no Rust toolchain was available when it was written).

All clients share the same contract:

| Environment variable            | Purpose                                        |
|---------------------------------|------------------------------------------------|
| `SECRETSCAN_URL`                | Service base URL (default `http://localhost:8000`) |
| `SECRETSCAN_TOKEN`              | Client token from `config.yaml` (required)     |
| `SECRETSCAN_CALLBACK_URL`       | Optional webhook URL for push results          |
| `SECRETSCAN_CALLBACK_SECRET`    | Optional HMAC secret for callback signatures   |
| `SECRETSCAN_GIT_TOKEN`          | Optional token for private git repos (push-repo) |
| `SECRETSCAN_POLL_INTERVAL`      | Poll interval seconds (default 3; bash/Rust)   |
| `SECRETSCAN_POLL_TIMEOUT`       | Poll timeout seconds (default 600; bash/Rust)  |

Commands: `push-file`, `push-folder`, `push-repo`, `status`.

**Exit codes (all clients):** `0` = scan completed without blocking
findings, `1` = blocking findings detected, `2` = client/transport error.

`push-folder` archives the directory to tar.gz (skipping `.git`,
`node_modules`, `__pycache__`, venvs, build outputs) and submits it to
`/v1/scan/archive`.

## Versioning

All clients are versioned `0.0.1`, aligned with the service version
(`app/secretscan/__init__.py`, also reported by `GET /health`). Every client
prints its version without needing a token:

```bash
./secret-scan.sh version         # bash  → secret-scan-bash 0.0.1
./secret_scan_client.py version  # python → secret-scan-python 0.0.1
secret-scan version              # Go/Rust binary → secret-scan-go / secret-scan-rust 0.0.1
```

## bash (`bash/secret-scan.sh`)

Dependencies: bash 4+, curl, tar. python3 or jq only for pretty-printing.

```bash
export SECRETSCAN_URL="https://secretscan.example.com"
export SECRETSCAN_TOKEN="<client token>"

./secret-scan.sh push-file app.py settings.py
./secret-scan.sh push-folder ./my-project
./secret-scan.sh push-repo https://git.example.com/group/repo.git --ref main
./secret-scan.sh status <job-id>
```

## Python (`python/secret_scan_client.py`)

Dependencies: none (Python 3.9+ standard library only).

```bash
python3 secret_scan_client.py push-file app.py --exclude "tests/fixtures/*"
python3 secret_scan_client.py push-folder ./my-project
python3 secret_scan_client.py push-repo https://git.example.com/group/repo.git \
    --ref main --base-ref origin/main     # diff mode: only changed files
python3 secret_scan_client.py --no-poll push-file app.py   # fire and forget
python3 secret_scan_client.py status <job-id>
```

Flags: `--url`, `--token`, `--callback-url`, `--callback-secret`,
`--exclude PAT` (repeatable), `--extra-prompt TEXT`, `--poll-interval`,
`--poll-timeout`, `--no-poll`.

## Go (`golang/`)

Dependencies: Go 1.22+ (standard library only).

```bash
go build -o secret-scan .
export SECRETSCAN_TOKEN="<client token>"

./secret-scan push-file app.py
./secret-scan push-folder ./my-project
./secret-scan push-repo https://git.example.com/group/repo.git --ref main
./secret-scan status <job-id>
```

Note: Go's `flag` package requires flags **before** the subcommand:
`./secret-scan --no-poll --exclude "docs/*" push-file app.py`.

## Rust (`rust/`) — UNTESTED

Source-only reference implementation. It has never been compiled (no cargo
in the development environment). Verify before use:

```bash
cargo build --release
./target/release/secret-scan push-file app.py
```

## CI/CD integration

Ready-to-use pipeline files live in [`../examples/ci/`](../examples/ci/):

| File | Platform | Client |
|------|----------|--------|
| `gitlab-ci-secret-scan.yml` | GitLab CI | bash (Go/Python variants included as commented jobs) |
| `github-actions-secret-scan.yml` | GitHub Actions | bash (Go/Python variants included as commented jobs) |

All clients share the same CI contract: put the client token in a masked CI
secret (`SECRETSCAN_TOKEN`) and the service URL in `SECRETSCAN_URL`. The
client blocks until the final report is ready and exits `0` (clean), `1`
(blocking findings) or `2` (client error), so a non-zero exit fails the
pipeline by design.

### GitLab CI

Vendor `bash/secret-scan.sh` into the project (single file; needs only
`bash`, `curl`, `tar`), then:

```yaml
secret_scan:
  stage: test
  image: python:3.12-slim
  before_script:
    - apt-get update -qq && apt-get install -y -qq curl ca-certificates
  script:
    # pipefail so the client's exit code survives the pipe into tee
    - set -o pipefail
    - bash ci/secret-scan.sh push-folder . | tee secret-scan-report.txt
  artifacts:
    when: always
    paths: [secret-scan-report.txt]
```

Go-binary and Python-client variants are included as commented jobs in the
example file. The Python client is the only one supporting `--exclude` for
skipping test fixtures; add `allow_failure: true` for a warn-only gate.

### GitHub Actions

Copy `github-actions-secret-scan.yml` to `.github/workflows/` and configure
`SECRETSCAN_URL` (repository variable) and `SECRETSCAN_TOKEN` (secret):

```yaml
- name: Scan checkout
  shell: bash   # enables pipefail so the exit code propagates
  env:
    SECRETSCAN_URL: ${{ vars.SECRETSCAN_URL }}
    SECRETSCAN_TOKEN: ${{ secrets.SECRETSCAN_TOKEN }}
  run: |
    bash clients/bash/secret-scan.sh push-folder . | tee secret-scan-report.txt
```

### Other CI (Jenkins, CircleCI, …)

Any system that runs a shell can rely on the universal exit-code contract:

```bash
export SECRETSCAN_URL="https://secretscan.example.com"
export SECRETSCAN_TOKEN="<from the CI credentials store, never hardcoded>"
bash secret-scan.sh push-folder "$WORKSPACE"
# exit 0 = clean, 1 = blocking findings (fail the build), 2 = client error
```

### Notes

- **Reports are safe to archive**: the service masks evidence, so report
  files never contain full secret values.
- **Polling vs. callbacks in CI**: the clients poll until the report is ready,
  which is all a pipeline needs; webhook callbacks
  (`SECRETSCAN_CALLBACK_URL`/`SECRETSCAN_CALLBACK_SECRET`) are for pushing
  results into other systems.
- **Scanning the checkout** (`push-folder .`) is usually the right CI target:
  it skips `.git`, `node_modules`, venvs and build outputs. Use `push-repo`
  when the service should clone the repository itself (e.g. `--base-ref` for
  diff scans of a merge request).
- The **Rust client is not covered** by CI examples (untested, no released
  binary).

## Pre-commit hook

Scan staged files locally before each commit with the
[`pre-commit`](https://pre-commit.com) framework — or as a classic git hook.

Files: [`../examples/pre-commit/secret-scan-hook.sh`](../examples/pre-commit/secret-scan-hook.sh)
and [`../examples/pre-commit/pre-commit-config.yaml`](../examples/pre-commit/pre-commit-config.yaml).

```yaml
# .pre-commit-config.yaml in the protected project (adjust paths)
repos:
  - repo: local
    hooks:
      - id: secret-scan
        name: AI secret detection (staged files)
        entry: bash examples/pre-commit/secret-scan-hook.sh
        language: system
        pass_filenames: true
```

The wrapper scans exactly the staged content (while hooks run, pre-commit
checks staged versions out into the worktree), blocks the commit on
blocking findings (exit 1), and by default *allows* the commit with a
warning when the service is unreachable (exit 2) — set
`SECRETSCAN_STRICT=1` to block on transport errors too. Configure
`SECRETSCAN_URL`/`SECRETSCAN_TOKEN` in the environment and point
`SECRETSCAN_CLIENT` at the vendored client (a compiled binary works too).

The same script doubles as a classic hook: copy it to
`.git/hooks/pre-commit` and `chmod +x` — with no arguments it derives the
staged file list itself from `git diff --cached`.

## Push webhook receiver

[`../examples/webhook/receiver.py`](../examples/webhook/receiver.py) is a
stdlib-only HTTP server that GitLab/GitHub call on push events. It
verifies the webhook secret (GitHub `X-Hub-Signature-256` HMAC or GitLab
`X-Gitlab-Token`, constant-time), answers `202 Accepted` immediately, and
runs `push-repo` in the background — diff scan (`--base-ref before --ref
after`) when both SHAs are known, full scan of the pushed commit otherwise.
See [`../examples/webhook/README.md`](../examples/webhook/README.md) for
platform setup, environment variables and limitations.

## Callback signature verification

When `SECRETSCAN_CALLBACK_URL`/`SECRETSCAN_CALLBACK_SECRET` are set, the
service POSTs the final report and signs the raw body:

```
X-SecretScan-Signature: sha256=<HMAC-SHA256 hex of the request body>
X-SecretScan-Job-Id: <job id>
```

Verify with your webhook secret (e.g. in Python):

```python
import hmac, hashlib
expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
assert hmac.compare_digest(expected, request.headers["X-SecretScan-Signature"])
```
