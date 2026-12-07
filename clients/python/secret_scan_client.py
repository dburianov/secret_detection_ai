#!/usr/bin/env python3
"""secret_scan_client.py — stdlib-only CLI client for the AI Secret Detection service.

Usage:
  export SECRETSCAN_URL="https://secretscan.example.com"   # default: http://localhost:8000
  export SECRETSCAN_TOKEN="<client token>"                 # required
  export SECRETSCAN_CALLBACK_URL="https://ci.example/hook" # optional
  export SECRETSCAN_CALLBACK_SECRET="<hmac secret>"        # optional

  ./secret_scan_client.py push-file FILE [FILE...] [--exclude PAT]... [--no-poll]
  ./secret_scan_client.py push-folder DIR [--exclude PAT]... [--no-poll]
  ./secret_scan_client.py push-repo GIT_URL [--ref BRANCH] [--base-ref BASE]
                          [--git-token TOKEN] [--no-poll]
  ./secret_scan_client.py status JOB_ID
  ./secret_scan_client.py version

Exit codes: 0 = scan completed without blocking findings,
            1 = blocking findings detected,
            2 = client/transport error.

Only the Python standard library is used (urllib, tarfile, json, argparse).
"""

import argparse
import io
import json
import os
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit

__version__ = "0.0.1"

DEFAULT_URL = "http://localhost:8000"
EXCLUDED_DIR_NAMES = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "coverage",
    "vendor",
    ".terraform",
}


class ClientError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------


def _request(url, token, method="GET", data=None, content_type=None, timeout=60):
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise ClientError(f"unsupported URL scheme {scheme!r} (only http/https): {url}")
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "secret-scan-client/1.0",
    }
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        # Scheme is allowlisted to http/https above, so urllib can never be
        # pointed at file:// or other local-scheme URLs; suppression is scoped
        # to this single audit-rule false positive.
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ClientError(f"HTTP {exc.code} from {url}: {body[:500]}") from exc
    except urllib.error.URLError as exc:
        raise ClientError(f"cannot reach {url}: {exc.reason}") from exc


def _build_multipart(fields, files):
    """fields: {name: str}; files: [(field_name, filename, bytes)]."""
    boundary = f"----secretscan{uuid.uuid4().hex}"
    out = io.BytesIO()
    for name, value in fields.items():
        out.write(f"--{boundary}\r\n".encode())
        out.write(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        out.write(f"{value}\r\n".encode())
    for field_name, filename, data in files:
        out.write(f"--{boundary}\r\n".encode())
        out.write(
            f'Content-Disposition: form-data; name="{field_name}"; '
            f'filename="{filename}"\r\n'.encode()
        )
        out.write(b"Content-Type: application/octet-stream\r\n\r\n")
        out.write(data)
        out.write(b"\r\n")
    out.write(f"--{boundary}--\r\n".encode())
    return f"multipart/form-data; boundary={boundary}", out.getvalue()


def _options_json(args):
    options = {}
    excludes = getattr(args, "exclude", None) or []
    if excludes:
        options["exclude_paths"] = excludes
    if getattr(args, "extra_prompt", None):
        options["extra_prompt"] = args.extra_prompt
    return json.dumps(options) if options else None


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_push_file(args, base, token):
    files = []
    for path in args.paths:
        if not os.path.isfile(path):
            raise ClientError(f"file not found: {path}")
        with open(path, "rb") as fh:
            files.append(("files", os.path.basename(path), fh.read()))
    fields = {}
    if args.callback_url:
        fields["callback_url"] = args.callback_url
    if args.callback_secret:
        fields["callback_secret"] = args.callback_secret
    options = _options_json(args)
    if options:
        fields["options"] = options
    content_type, body = _build_multipart(fields, files)
    _, raw = _request(f"{base}/v1/scan/file", token, "POST", body, content_type)
    return json.loads(raw)


def _tar_gz_directory(path):
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        raise ClientError(f"directory not found: {path}")
    buf = io.BytesIO()
    name = os.path.basename(path)
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for root, dirs, filenames in os.walk(path):
            dirs[:] = [d for d in dirs if d not in EXCLUDED_DIR_NAMES]
            for filename in filenames:
                file_path = os.path.join(root, filename)
                if os.path.islink(file_path) or not os.path.isfile(file_path):
                    continue
                arcname = os.path.join(name, os.path.relpath(file_path, path))
                tf.add(file_path, arcname=arcname)
    return buf.getvalue(), name


def cmd_push_folder(args, base, token):
    data, name = _tar_gz_directory(args.path)
    fields = {"filename": f"{name}.tar.gz"}
    if args.callback_url:
        fields["callback_url"] = args.callback_url
    if args.callback_secret:
        fields["callback_secret"] = args.callback_secret
    options = _options_json(args)
    if options:
        fields["options"] = options
    content_type, body = _build_multipart(fields, [("archive", f"{name}.tar.gz", data)])
    _, raw = _request(f"{base}/v1/scan/archive", token, "POST", body, content_type)
    return json.loads(raw)


def cmd_push_repo(args, base, token):
    payload = {"url": args.url}
    if args.ref:
        payload["ref"] = args.ref
    if args.base_ref:
        payload["base_ref"] = args.base_ref
    git_token = args.git_token or os.environ.get("SECRETSCAN_GIT_TOKEN")
    if git_token:
        payload["git_token"] = git_token
    if args.callback_url:
        payload["callback_url"] = args.callback_url
    if args.callback_secret:
        payload["callback_secret"] = args.callback_secret
    options = _options_json(args)
    if options:
        payload["options"] = json.loads(options)
    _, raw = _request(
        f"{base}/v1/scan/repository",
        token,
        "POST",
        json.dumps(payload).encode(),
        "application/json",
    )
    return json.loads(raw)


def cmd_status(args, base, token, job_id):
    _, raw = _request(f"{base}/v1/jobs/{job_id}", token)
    return json.loads(raw)


# --------------------------------------------------------------------------
# Job polling and result handling
# --------------------------------------------------------------------------


def print_json(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))


def handle_completed(job):
    """Print the job/report; return the process exit code."""
    print_json(job)
    report = job.get("report") or {}
    report_status = report.get("status", "")
    if report_status == "fail":
        print("RESULT: blocking findings detected (exit 1)", file=sys.stderr)
        return 1
    if report_status in ("ok", "warn"):
        print(f"RESULT: scan finished (status={report_status})", file=sys.stderr)
        return 0
    print(f"RESULT: unknown report status {report_status!r} (exit 2)", file=sys.stderr)
    return 2


def poll_job(args, base, token, job_id):
    interval = args.poll_interval
    deadline = time.time() + args.poll_timeout
    while True:
        job = cmd_status(args, base, token, job_id)
        status = job.get("status")
        if status == "completed":
            return handle_completed(job)
        if status == "failed":
            print_json(job)
            print("RESULT: job failed (exit 2)", file=sys.stderr)
            return 2
        if status not in ("queued", "running"):
            print_json(job)
            raise ClientError(f"unexpected job status: {status}")
        if time.time() >= deadline:
            raise ClientError(
                f"timed out after {args.poll_timeout}s waiting for {job_id}"
            )
        time.sleep(interval)


def run_command(args, base, token):
    if args.command == "push-file":
        accepted = cmd_push_file(args, base, token)
    elif args.command == "push-folder":
        accepted = cmd_push_folder(args, base, token)
    elif args.command == "push-repo":
        accepted = cmd_push_repo(args, base, token)
    elif args.command == "status":
        return handle_completed(cmd_status(args, base, token, args.job_id))
    else:
        raise ClientError(f"unknown command: {args.command}")

    job_id = accepted.get("job_id")
    if not job_id:
        print_json(accepted)
        raise ClientError("no job_id in response")
    print(f"Job accepted: {job_id}", file=sys.stderr)

    if args.no_poll:
        print_json(accepted)
        return 0
    return poll_job(args, base, token, job_id)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        description="CLI client for the AI Secret Detection service (stdlib only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("SECRETSCAN_URL", DEFAULT_URL),
        help="service base URL (env: SECRETSCAN_URL)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("SECRETSCAN_TOKEN", ""),
        help="client token (env: SECRETSCAN_TOKEN)",
    )
    parser.add_argument(
        "--callback-url",
        default=os.environ.get("SECRETSCAN_CALLBACK_URL", ""),
        help="webhook URL for push results (env: SECRETSCAN_CALLBACK_URL)",
    )
    parser.add_argument(
        "--callback-secret",
        default=os.environ.get("SECRETSCAN_CALLBACK_SECRET", ""),
        help="HMAC secret for callback signature (env: SECRETSCAN_CALLBACK_SECRET)",
    )
    parser.add_argument("--poll-interval", type=float, default=3.0)
    parser.add_argument("--poll-timeout", type=float, default=600.0)
    parser.add_argument(
        "--no-poll",
        action="store_true",
        help="print the acceptance response and exit without waiting",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_file = sub.add_parser("push-file", help="upload files for scanning")
    p_file.add_argument("paths", nargs="+")
    p_file.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="exclude path pattern (repeatable)",
    )
    p_file.add_argument("--extra-prompt", default=None)

    p_folder = sub.add_parser("push-folder", help="archive and upload a folder")
    p_folder.add_argument("path")
    p_folder.add_argument("--exclude", action="append", default=[])
    p_folder.add_argument("--extra-prompt", default=None)

    p_repo = sub.add_parser("push-repo", help="scan a git repository by URL")
    p_repo.add_argument("url")
    p_repo.add_argument("--ref", default=None)
    p_repo.add_argument("--base-ref", default=None)
    p_repo.add_argument(
        "--git-token",
        default=None,
        help="token for private repos (env: SECRETSCAN_GIT_TOKEN)",
    )
    p_repo.add_argument("--exclude", action="append", default=[])
    p_repo.add_argument("--extra-prompt", default=None)

    p_status = sub.add_parser("status", help="fetch a job's status/report")
    p_status.add_argument("job_id")

    sub.add_parser("version", help="print the client version and exit")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "version":
        print(f"secret-scan-python {__version__}")
        return 0
    base = args.url.rstrip("/")
    if not args.token:
        print("ERROR: SECRETSCAN_TOKEN is not set", file=sys.stderr)
        return 2
    try:
        return run_command(args, base, args.token)
    except ClientError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
