#!/usr/bin/env bash
# secret-scan-hook.sh — scan staged files with the AI Secret Detection
# service before allowing a commit.
#
# Works both as a `pre-commit` framework hook (which passes the staged
# filenames as arguments; pre-commit checks out staged content into the
# worktree while hooks run, so scanning worktree files == scanning staged
# content) and as a classic .git/hooks/pre-commit (which receives no
# arguments — the staged list is then derived from `git diff --cached`).
#
# Environment:
#   SECRETSCAN_URL       service base URL (default http://localhost:8000)
#   SECRETSCAN_TOKEN     client token (required)
#   SECRETSCAN_CLIENT    client to invoke (default clients/bash/secret-scan.sh;
#                        paths not ending in .sh are executed directly, so a
#                        compiled Go/Rust binary works too)
#   SECRETSCAN_STRICT    1 = also block the commit when the service is
#                        unreachable (transport error); default 0 = warn only
#
# Exit codes: 0 = allow commit, 1 = blocking findings (commit blocked),
# 2 = transport error in strict mode.
set -euo pipefail

CLIENT="${SECRETSCAN_CLIENT:-clients/bash/secret-scan.sh}"

# Prefer filenames passed by the pre-commit framework; fall back to the
# git-staged list (A/C/M/R, i.e. anything present in the index).
files=("$@")
if [ "${#files[@]}" -eq 0 ]; then
    while IFS= read -r -d '' f; do
        files+=("$f")
    done < <(git diff --cached --name-only --diff-filter=ACMR -z)
fi

# Keep only existing regular files (renames/deletes may leave stale names).
existing=()
for f in "${files[@]}"; do
    [ -f "$f" ] && existing+=("$f")
done
[ "${#existing[@]}" -gt 0 ] || exit 0

if [ ! -r "$CLIENT" ]; then
    echo "secret-scan: client not found: $CLIENT (set SECRETSCAN_CLIENT)" >&2
    echo "secret-scan: allowing commit — scan not configured" >&2
    exit 0
fi

if [ "$CLIENT" = "${CLIENT%.sh}" ]; then
    # Not a .sh path: assume an executable binary.
    set +e
    "$CLIENT" push-file "${existing[@]}"
    rc=$?
    set -e
else
    set +e
    bash "$CLIENT" push-file "${existing[@]}"
    rc=$?
    set -e
fi

case "$rc" in
    0)
        exit 0
        ;;
    1)
        echo "secret-scan: blocking secret findings — commit rejected" >&2
        exit 1
        ;;
    *)
        if [ "${SECRETSCAN_STRICT:-0}" = "1" ]; then
            echo "secret-scan: scan failed and SECRETSCAN_STRICT=1 — commit rejected" >&2
            exit 2
        fi
        echo "secret-scan: WARNING — scan unavailable (exit $rc); allowing commit" >&2
        exit 0
        ;;
esac