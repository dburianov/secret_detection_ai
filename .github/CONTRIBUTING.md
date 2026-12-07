# Contributing

Thanks for your interest in improving `secret_detection_ai`!

## Ground rules

- **Never commit real secrets, tokens, hostnames or API keys** — not in
  code, tests, docs or issues. The project is about secret detection; use
  obvious dummies (`sk-<REDACTED>`, `ghp_EXAMPLE`).
- Keep changes focused; one logical change per PR (the PR template has a
  checklist that mirrors the conventions below).
- Report security vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Development setup

```bash
# Service
cd app
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
cp config.yaml.example config.yaml   # then edit; only ${VAR} strings are interpolated
.venv/bin/python -m secretscan serve --config config.yaml --port 8000

# Tests (run from app/)
.venv/bin/python -m pytest tests/ -q
```

The test suite uses a mock LLM server (`tests/mock_llm_server.py`) — no
real LLM endpoint or API key is needed to run it.

## Client conventions

- **Exit codes are a contract**: `0` clean, `1` blocking findings,
  `2` client/transport error. Every client, hook and CI example relies on
  it — don't break it.
- **Python and Go clients stay stdlib-only** (no third-party deps).
- **Env vars** are prefixed `SECRETSCAN_` (`SECRETSCAN_URL`,
  `SECRETSCAN_TOKEN`, ...). New settings follow the same prefix.
- **Versioning**: all clients and the service share one version
  (`0.0.x`). If you bump it, update `app/secretscan/__init__.py`, every
  client's version constant, and both READMEs in the same PR.
- **Go CLI quirk**: flags must come *before* the subcommand
  (`secret-scan --no-poll push-file f`).
- **Rust client** is a reference implementation and currently untested
  (no published crates); PRs that keep it compiling in spirit are welcome,
  but state in the PR if you could not build it.

## Checks before pushing

```bash
cd app && .venv/bin/python -m pytest tests/ -q      # app tests
cd clients/golang && go build ./... && go vet ./... && gofmt -l .
python3 -m py_compile clients/python/secret_scan_client.py
bash -n clients/bash/secret-scan.sh
yamllint -d relaxed examples/ .github/              # if YAML changed
```

CI (`.github/workflows/tests.yml`) runs the same checks on `main` and PRs.

## YAML / CI examples

Action refs in workflow files are pinned to **full commit SHAs** with the
version kept as a trailing comment. Resolve SHAs with:

```bash
git ls-remote https://github.com/OWNER/REPO.git 'refs/tags/vN*'
```

## Commits

Short, imperative subject lines (e.g. `fix webhook retries`,
`add go client`). No required format beyond that — keep the history readable.

## License

By contributing you agree that your contributions are licensed under the
[MIT License](../LICENSE).