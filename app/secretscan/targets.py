"""Scan target resolution: uploads, folders, archives and git repositories.

Every resolver returns a TargetResult of text FileItems with relative paths,
after applying size limits, binary detection, excluded directories and
ignore/exclude patterns.
"""

import asyncio
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from .scanning import EXCLUDED_DIRS, FileItem, decode_text, is_ignored
from .settings import AppSettings

_CLONE_TIMEOUT = 600
# Abbreviated or full commit SHA — `git clone --branch` rejects these, so
# such refs are checked out after a plain clone (CI/webhook payloads pass
# commit SHAs as the ref).
_SHA_REF = re.compile(r"^[0-9a-fA-F]{7,40}$")


@dataclass
class TargetResult:
    items: List[FileItem] = field(default_factory=list)
    ignored: int = 0
    skipped: int = 0
    note: str = ""


@dataclass
class _Stats:
    ignored: int = 0
    skipped: int = 0


def _sanitize_relpath(name: str) -> Optional[str]:
    """Normalize a path, rejecting absolute paths and traversal components."""
    name = name.replace("\\", "/").lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    if not parts:
        return None
    return "/".join(parts)


def _has_unsafe_components(name: str) -> bool:
    """True for absolute paths or names containing '..' components.

    Archive entries with these names are rejected outright rather than
    silently rewritten, because they signal a malicious or broken archive.
    """
    normalized = name.replace("\\", "/")
    if normalized.startswith("/"):
        return True
    return any(part == ".." for part in normalized.split("/"))


def _consider(
    stats: _Stats,
    name: str,
    raw: bytes,
    max_file_size: int,
    patterns: List[str],
) -> Optional[FileItem]:
    """Apply all guards to one candidate file; return a FileItem or None."""
    rel = _sanitize_relpath(name)
    if rel is None:
        stats.skipped += 1
        return None
    if is_ignored(rel, patterns):
        stats.ignored += 1
        return None
    if len(raw) <= 0 or len(raw) > max_file_size:
        stats.skipped += 1
        return None
    text = decode_text(raw)
    if text is None:
        stats.skipped += 1
        return None
    return FileItem(file=rel, content=text, line_count=max(1, len(text.splitlines())))


def resolve_uploads(
    uploads: List[Tuple[str, bytes]],
    settings: AppSettings,
    extra_patterns: List[str],
) -> TargetResult:
    """Files uploaded directly through the API."""
    patterns = list(settings.scanning.ignore_patterns) + list(extra_patterns)
    stats = _Stats()
    items: List[FileItem] = []
    seen: Dict[str, int] = {}

    for raw_name, data in uploads:
        # Keep the sanitized relative path so exclude_patterns can match
        # directories; traversal and absolute components are stripped.
        name = _sanitize_relpath(raw_name) or "upload.bin"
        # De-duplicate repeated file names.
        if name in seen:
            seen[name] += 1
            stem, ext = os.path.splitext(name)
            name = f"{stem}-{seen[name]}{ext}"
        else:
            seen[name] = 0
        item = _consider(stats, name, data, settings.limits.max_file_size, patterns)
        if item is not None:
            items.append(item)

    return TargetResult(items=items, ignored=stats.ignored, skipped=stats.skipped)


def resolve_folder(
    path: str,
    settings: AppSettings,
    extra_patterns: List[str],
) -> TargetResult:
    """A server-side folder; must live under scanning.scan_root."""
    scan_root = settings.scanning.scan_root
    if not scan_root:
        raise ValueError(
            "Folder scanning is disabled: set scanning.scan_root in the configuration"
        )

    root = Path(scan_root).resolve()
    target = Path(path)
    if not target.is_absolute():
        target = root / target
    target = target.resolve()

    if target != root and root not in target.parents:
        raise PermissionError("Folder is outside the configured scanning.scan_root")
    if not target.is_dir():
        raise ValueError(f"Folder not found: {path}")

    patterns = list(settings.scanning.ignore_patterns) + list(extra_patterns)
    stats = _Stats()
    items: List[FileItem] = []
    excluded = set(settings.scanning.excluded_dirs) | EXCLUDED_DIRS

    for dir_path, dir_names, file_names in os.walk(target):
        dir_names[:] = [d for d in dir_names if d not in excluded]
        for file_name in file_names:
            file_path = Path(dir_path) / file_name
            rel = str(file_path.relative_to(target))
            try:
                if file_path.is_symlink() or not file_path.is_file():
                    stats.skipped += 1
                    continue
                if file_path.stat().st_size > settings.limits.max_file_size:
                    stats.skipped += 1
                    continue
                raw = file_path.read_bytes()
            except OSError:
                stats.skipped += 1
                continue
            item = _consider(stats, rel, raw, settings.limits.max_file_size, patterns)
            if item is not None:
                items.append(item)

    return TargetResult(items=items, ignored=stats.ignored, skipped=stats.skipped)


def _is_tar(data: bytes) -> bool:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:"):
            return True
    except (tarfile.TarError, OSError):
        return False


def resolve_archive(
    filename: str,
    data: bytes,
    settings: AppSettings,
    extra_patterns: List[str],
) -> TargetResult:
    """An uploaded zip or tar/tar.gz archive, read fully in memory."""
    patterns = list(settings.scanning.ignore_patterns) + list(extra_patterns)
    stats = _Stats()
    items: List[FileItem] = []
    excluded = set(settings.scanning.excluded_dirs) | EXCLUDED_DIRS

    def _excluded_by_dir(rel: str) -> bool:
        return any(part in excluded for part in rel.split("/")[:-1])

    def _handle(name: str, size: int, reader) -> None:
        if _has_unsafe_components(name):
            stats.skipped += 1
            return
        rel = _sanitize_relpath(name)
        if rel is None or _excluded_by_dir(rel):
            stats.skipped += 1
            return
        if size > settings.limits.max_file_size:
            stats.skipped += 1
            return
        try:
            raw = reader()
        except (zipfile.BadZipFile, tarfile.TarError, OSError):
            stats.skipped += 1
            return
        item = _consider(stats, rel, raw, settings.limits.max_file_size, patterns)
        if item is not None:
            items.append(item)

    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                _handle(info.filename, info.file_size, lambda i=info: zf.read(i))
    elif (
        data[:2] == b"\x1f\x8b"
        or filename.endswith((".tar", ".tar.gz", ".tgz"))
        or _is_tar(data)
    ):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            for member in tf:
                if not member.isfile():
                    if not member.isdir():
                        stats.skipped += 1
                    continue

                def _read(m=member):
                    handle = tf.extractfile(m)
                    return handle.read() if handle else b""

                _handle(member.name, member.size, _read)
    else:
        raise ValueError(
            "Unsupported archive: upload a .zip, .tar, .tar.gz or .tgz file"
        )

    return TargetResult(items=items, ignored=stats.ignored, skipped=stats.skipped)


def _inject_token(url: str, token: Optional[str]) -> str:
    """Embed a git token into an http(s) URL without logging it."""
    if not token:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    if parsed.scheme not in ("http", "https"):
        return url
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    netloc = f"oauth2:{token}@{host}{port}"
    return urlunsplit(
        (parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _run_git(args: List[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git"] + args,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=_CLONE_TIMEOUT,
    )


def _clone_and_collect(
    url: str,
    ref: Optional[str],
    base_ref: Optional[str],
    git_token: Optional[str],
    settings: AppSettings,
    extra_patterns: List[str],
) -> TargetResult:
    auth_url = _inject_token(url, git_token)

    def _sanitize(text: str) -> str:
        if git_token:
            text = text.replace(git_token, "***")
        return text.replace(auth_url, url)

    tmp_dir = Path(tempfile.mkdtemp(prefix="secretscan-repo-"))
    try:
        workdir = tmp_dir / "repo"
        clone_args = ["clone", "--quiet"]
        if ref and not _SHA_REF.match(ref):
            clone_args += ["--branch", ref]
        clone_args += [url, str(workdir)]
        proc = _run_git(clone_args, tmp_dir)
        if proc.returncode != 0:
            raise RuntimeError(
                f"git clone failed: {_sanitize(proc.stderr.strip())[:300]}"
            )
        if ref:
            # No-op when clone --branch already checked the ref out; required
            # for commit SHAs, which `git clone --branch` cannot take.
            checkout = _run_git(["checkout", "--quiet", ref], workdir)
            if checkout.returncode != 0:
                raise RuntimeError(
                    f"ref not found in repository: {_sanitize(ref)[:200]}"
                )

        patterns = list(settings.scanning.ignore_patterns) + list(extra_patterns)
        stats = _Stats()

        if base_ref:
            # Diff mode: only files added/changed since base_ref.
            verify = _run_git(
                ["rev-parse", "--verify", f"{base_ref}^{{commit}}"], workdir
            )
            base = base_ref
            if verify.returncode != 0:
                verify = _run_git(
                    ["rev-parse", "--verify", f"origin/{base_ref}^{{commit}}"], workdir
                )
                if verify.returncode == 0:
                    base = f"origin/{base_ref}"
            if verify.returncode != 0:
                raise RuntimeError(f"Base ref not found in repository: {base_ref}")
            diff = _run_git(
                ["diff", "--name-only", "--diff-filter=ACMR", "-z", base, "HEAD"],
                workdir,
            )
            if diff.returncode != 0:
                raise RuntimeError(
                    f"git diff failed: {_sanitize(diff.stderr.strip())[:300]}"
                )
            names = [n for n in diff.stdout.split("\0") if n]
            note = f"diff mode (base {base})"
        else:
            ls = _run_git(["ls-files", "-z"], workdir)
            if ls.returncode != 0:
                raise RuntimeError("git ls-files failed")
            names = [n for n in ls.stdout.split("\0") if n]
            note = "full repository scan"

        items: List[FileItem] = []
        for name in names:
            file_path = workdir / name
            try:
                if not file_path.is_file() or file_path.is_symlink():
                    stats.skipped += 1
                    continue
                if file_path.stat().st_size > settings.limits.max_file_size:
                    stats.skipped += 1
                    continue
                raw = file_path.read_bytes()
            except OSError:
                stats.skipped += 1
                continue
            item = _consider(stats, name, raw, settings.limits.max_file_size, patterns)
            if item is not None:
                items.append(item)

        return TargetResult(
            items=items, ignored=stats.ignored, skipped=stats.skipped, note=note
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


async def resolve_repository(
    url: str,
    ref: Optional[str],
    base_ref: Optional[str],
    git_token: Optional[str],
    settings: AppSettings,
    extra_patterns: List[str],
) -> TargetResult:
    return await asyncio.to_thread(
        _clone_and_collect, url, ref, base_ref, git_token, settings, extra_patterns
    )
