<!--
Thanks for contributing to secret_detection_ai!
Keep PRs focused; one logical change per PR.
-->

## What does this PR do?

-

## Checklist

- [ ] Tests pass: `cd app && .venv/bin/python -m pytest tests/ -q`
- [ ] Client changes keep the exit-code contract (0 = clean, 1 = blocking
      findings, 2 = client error) or update `clients/README.md` accordingly
- [ ] Client version bumps stay aligned: `app/secretscan/__init__.py`,
      each client's version constant, and both READMEs
- [ ] Python/Go clients stay stdlib-only (no new dependencies)
- [ ] No real secrets, tokens, or hostnames committed — including in tests
      and docs (use obvious dummies)
- [ ] If CI YAML changed: action refs pinned to full SHAs with version
      comments, and `yamllint -d relaxed` is clean
- [ ] `go vet ./...` and `gofmt -l .` clean if `clients/golang/` changed

## Related issues

Closes #