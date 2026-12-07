#!/usr/bin/env bash
#
# secret-scan.sh — minimal bash/curl client for the AI Secret Detection service.
#
# Usage:
#   export SECRETSCAN_URL="https://secretscan.example.com"   # default: http://localhost:8000
#   export SECRETSCAN_TOKEN="<client token>"                 # required
#   export SECRETSCAN_CALLBACK_URL="https://ci.example/hook" # optional
#   export SECRETSCAN_CALLBACK_SECRET="<hmac secret>"        # optional
#
#   ./secret-scan.sh push-file <file> [file...]
#   ./secret-scan.sh push-folder <dir>
#   ./secret-scan.sh push-repo <git-url> [--ref BRANCH] [--base-ref BASE]
#   ./secret-scan.sh status <job-id>
#   ./secret-scan.sh version
#
# Exit codes: 0 = scan completed without blocking findings,
#             1 = blocking findings detected,
#             2 = client/transport error.
#
# Dependencies: bash 4+, curl, tar; python3 or jq is used for pretty-printing
# when available (plain grep/sed JSON extraction otherwise).

set -euo pipefail

VERSION="0.0.1"

URL="${SECRETSCAN_URL:-http://localhost:8000}"
TOKEN="${SECRETSCAN_TOKEN:-}"
CALLBACK_URL="${SECRETSCAN_CALLBACK_URL:-}"
CALLBACK_SECRET="${SECRETSCAN_CALLBACK_SECRET:-}"
POLL_INTERVAL="${SECRETSCAN_POLL_INTERVAL:-3}"
POLL_TIMEOUT="${SECRETSCAN_POLL_TIMEOUT:-600}"

die() { echo "ERROR: $*" >&2; exit 2; }

need_token() { [ -n "$TOKEN" ] || die "SECRETSCAN_TOKEN is not set"; }

# Extract a string field from JSON without jq (first match, flat scan).
json_string() {
  local body="$1" field="$2"
  printf '%s' "$body" \
    | tr ',' '\n' \
    | grep -o "\"$field\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" \
    | head -n1 \
    | sed -E 's/.*"[[:space:]]*:[[:space:]]*"(.*)"[[:space:]]*$/\1/'
}

# Extract a numeric field from JSON without jq (first match, flat scan).
json_number() {
  local body="$1" field="$2"
  printf '%s' "$body" \
    | tr ',' '\n' \
    | grep -o "\"$field\"[[:space:]]*:[[:space:]]*-?[0-9]*" \
    | head -n1 \
    | grep -o -- '-\?[0-9]*$'
}

pretty() {
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$1" | python3 -m json.tool 2>/dev/null || printf '%s\n' "$1"
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "$1" | jq . 2>/dev/null || printf '%s\n' "$1"
  else
    printf '%s\n' "$1"
  fi
}

# Print the report and exit with 0 (clean) or 1 (blocking findings).
finish_from_status() {
  local body="$1"
  local report_status blocking
  # The report is nested; take the LAST "status" value (the report's own).
  report_status="$(printf '%s' "$body" | grep -o '"status"[[:space:]]*:[[:space:]]*"[a-z]*"' | tail -n1 | sed -E 's/.*"([a-z]+)"$/\1/')"
  blocking="$(json_number "$body" blocking_findings || true)"
  pretty "$body"
  case "$report_status" in
    fail)
      echo "RESULT: blocking findings detected (exit 1)" >&2
      exit 1
      ;;
    ok|warn)
      echo "RESULT: scan finished (status=$report_status)" >&2
      exit 0
      ;;
    *)
      echo "RESULT: unknown report status '$report_status' (exit 2)" >&2
      exit 2
      ;;
  esac
}

poll_job() {
  local job_id="$1"
  local waited=0 body job_status
  while :; do
    body="$(curl -sS -H "Authorization: Bearer $TOKEN" "$URL/v1/jobs/$job_id")" \
      || die "status request failed for job $job_id"
    job_status="$(json_string "$body" status)"
    case "$job_status" in
      completed) finish_from_status "$body" ;;
      failed)
        pretty "$body" >&2
        echo "RESULT: job failed (exit 2)" >&2
        exit 2
        ;;
      queued|running)
        sleep "$POLL_INTERVAL"
        waited=$((waited + POLL_INTERVAL))
        if [ "$waited" -ge "$POLL_TIMEOUT" ]; then
          die "timed out after ${POLL_TIMEOUT}s waiting for job $job_id"
        fi
        ;;
      *)
        pretty "$body" >&2
        die "unexpected job status: '$job_status'"
        ;;
    esac
  done
}

submit_and_wait() {
  local response="$1"
  local job_id
  job_id="$(json_string "$response" job_id)"
  [ -n "$job_id" ] || { pretty "$response" >&2; die "no job_id in response"; }
  echo "Job accepted: $job_id" >&2
  poll_job "$job_id"
}

cmd_push_file() {
  need_token
  [ $# -gt 0 ] || die "usage: push-file <file> [file...]"
  local args=( -sS -X POST "$URL/v1/scan/file" -H "Authorization: Bearer $TOKEN" )
  local f
  for f in "$@"; do
    [ -f "$f" ] || die "file not found: $f"
    args+=( -F "files=@$f" )
  done
  [ -n "$CALLBACK_URL" ] && args+=( -F "callback_url=$CALLBACK_URL" )
  [ -n "$CALLBACK_SECRET" ] && args+=( -F "callback_secret=$CALLBACK_SECRET" )
  local response
  response="$(curl "${args[@]}")" \
    || die "scan request failed — is the service reachable at $URL?"
  submit_and_wait "$response"
}

cmd_push_folder() {
  need_token
  [ $# -eq 1 ] || die "usage: push-folder <dir>"
  local dir="${1%/}"
  [ -d "$dir" ] || die "directory not found: $1"
  local name
  name="$(basename "$dir")"
  local tmp
  tmp="$(mktemp)"
  tar -czf "$tmp" \
    --exclude='.git' --exclude='node_modules' --exclude='__pycache__' \
    --exclude='.venv' --exclude='venv' --exclude='dist' --exclude='build' \
    --exclude='coverage' --exclude='vendor' --exclude='.terraform' \
    -C "$(dirname "$dir")" "$name"
  local args=(
    -sS -X POST "$URL/v1/scan/archive"
    -H "Authorization: Bearer $TOKEN"
    -F "archive=@$tmp;filename=$name.tar.gz;type=application/gzip"
    -F "filename=$name.tar.gz"
  )
  [ -n "$CALLBACK_URL" ] && args+=( -F "callback_url=$CALLBACK_URL" )
  [ -n "$CALLBACK_SECRET" ] && args+=( -F "callback_secret=$CALLBACK_SECRET" )
  local response
  response="$(curl "${args[@]}")" \
    || { rm -f "$tmp"; die "scan request failed — is the service reachable at $URL?"; }
  rm -f "$tmp"
  submit_and_wait "$response"
}

cmd_push_repo() {
  need_token
  [ $# -ge 1 ] || die "usage: push-repo <git-url> [--ref BRANCH] [--base-ref BASE]"
  local repo_url="$1"; shift
  local ref="" base_ref=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --ref) ref="${2:-}"; shift 2 ;;
      --base-ref) base_ref="${2:-}"; shift 2 ;;
      *) die "unknown option: $1" ;;
    esac
  done
  local payload="{\"url\": \"$repo_url\""
  [ -n "$ref" ] && payload="$payload, \"ref\": \"$ref\""
  [ -n "$base_ref" ] && payload="$payload, \"base_ref\": \"$base_ref\""
  [ -n "$CALLBACK_URL" ] && payload="$payload, \"callback_url\": \"$CALLBACK_URL\""
  [ -n "$CALLBACK_SECRET" ] && payload="$payload, \"callback_secret\": \"$CALLBACK_SECRET\""
  payload="$payload}"
  local response
  response="$(curl -sS -X POST "$URL/v1/scan/repository" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "$payload")" \
    || die "scan request failed — is the service reachable at $URL?"
  submit_and_wait "$response"
}

cmd_status() {
  need_token
  [ $# -eq 1 ] || die "usage: status <job-id>"
  local body
  body="$(curl -sS -H "Authorization: Bearer $TOKEN" "$URL/v1/jobs/$1")" \
    || die "status request failed — is the service reachable at $URL?"
  pretty "$body"
  local job_status
  job_status="$(json_string "$body" status)"
  case "$job_status" in
    completed) finish_from_status "$body" ;;
    failed) exit 2 ;;
    *) exit 0 ;;
  esac
}

main() {
  [ $# -ge 1 ] || { sed -n '3,23p' "$0"; exit 2; }
  local cmd="$1"; shift
  case "$cmd" in
    push-file) cmd_push_file "$@" ;;
    push-folder) cmd_push_folder "$@" ;;
    push-repo) cmd_push_repo "$@" ;;
    status) cmd_status "$@" ;;
    version) echo "secret-scan-bash $VERSION" ;;
    -h|--help|help) sed -n '3,23p' "$0" ;;
    *) die "unknown command: $cmd" ;;
  esac
}

main "$@"