# Security Policy

This project is a *security tool*, so handling of vulnerabilities and
secret exposure in issues/PRs matters even more than usual.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.0.x   | yes (latest release only; pre-1.0) |

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.

- Preferred: GitHub → Security → *Report a vulnerability*
  (private vulnerability reporting) on
  `dburianov/secret_detection_ai`.
- Alternative: email `dmytro@burianov.net`.

Include: affected component (service / client / example), version
(`GET /health` or `secret-scan.sh --version`), reproduction steps, and
impact assessment.

## Scope notes

- **Never paste real secrets** into reports, issues or PRs — including in
  "proof of concept" payloads. Use obvious dummies (`sk-<REDACTED>`, etc.).
  The repository itself is scanned by the tool's own philosophy: evidence
  is always masked, tokens are write-only in the service config.
- Findings about the *service* (auth bypass, prompt-injection amplification,
  path traversal in file sources, callback forgery) are highest priority.
- Client-side issues (bash/python/go/rust) are in scope too.

## Response

This is a single-maintainer project: expect an ack within a few days and a
fix or mitigation plan within a couple of weeks for confirmed issues.