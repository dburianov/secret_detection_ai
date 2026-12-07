"""Tests for scan target resolution: uploads, folders, archives, repos."""

import asyncio
import io
import subprocess
import tarfile
import zipfile

import pytest

from secretscan import targets
from secretscan.settings import Limits

from conftest import make_settings


def _settings(tmp_path, **overrides):
    settings = make_settings(tmp_path)
    settings.limits = Limits(max_file_size=1000, max_chunk_chars=30000, max_batch_chars=45000)
    for key, value in overrides.items():
        setattr(settings.scanning, key, value)
    return settings


def test_resolve_uploads_basic_and_dedupe(tmp_path):
    settings = _settings(tmp_path)
    result = targets.resolve_uploads(
        [("a.py", b"TOKEN=abc\n"), ("a.py", b"TOKEN=def\n"), ("../evil.py", b"x=1\n")],
        settings,
        [],
    )
    names = [item.file for item in result.items]
    assert names == ["a.py", "a-1.py", "evil.py"]


def test_resolve_uploads_skips_binary_and_oversize(tmp_path):
    settings = _settings(tmp_path)
    result = targets.resolve_uploads(
        [("bin.py", b"\x00\x01\x02"), ("big.py", b"A" * 2000), ("ok.py", b"fine\n")],
        settings,
        [],
    )
    assert [item.file for item in result.items] == ["ok.py"]
    assert result.skipped == 2


def test_resolve_folder_within_scan_root(tmp_path):
    settings = _settings(tmp_path)
    root = tmp_path
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("API_KEY='abc'\n")
    (root / "src" / "node_modules").mkdir()
    (root / "src" / "node_modules" / "x.js").write_text("ignored\n")

    result = targets.resolve_folder(str(root / "src"), settings, [])
    assert [item.file for item in result.items] == ["app.py"]


def test_resolve_folder_outside_scan_root_rejected(tmp_path):
    settings = _settings(tmp_path)
    other = tmp_path.parent / "outside-folder"
    other.mkdir(exist_ok=True)
    with pytest.raises(PermissionError):
        targets.resolve_folder(str(other), settings, [])


def test_resolve_folder_requires_scan_root(tmp_path):
    settings = _settings(tmp_path)
    settings.scanning.scan_root = None
    with pytest.raises(ValueError, match="scan_root"):
        targets.resolve_folder("/tmp", settings, [])


def _zip_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _tar_gz_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_resolve_archive_zip(tmp_path):
    settings = _settings(tmp_path)
    settings.scanning.ignore_patterns = ["docs/"]
    data = _zip_bytes({
        "proj/app.py": b"TOKEN=abc\n",
        "proj/docs/readme.md": b"docs are ignored\n",
    })
    result = targets.resolve_archive("p.zip", data, settings, [])
    assert [item.file for item in result.items] == ["proj/app.py"]


def test_resolve_archive_targz_with_traversal_guard(tmp_path):
    settings = _settings(tmp_path)
    data = _tar_gz_bytes({
        "proj/app.py": b"TOKEN=abc\n",
        "../escape.py": b"bad\n",
        "/abs/evil.py": b"bad\n",
    })
    result = targets.resolve_archive("p.tar.gz", data, settings, [])
    names = [item.file for item in result.items]
    assert "proj/app.py" in names
    assert not any("escape" in n or n.startswith("/") for n in names)


def test_resolve_archive_unsupported(tmp_path):
    settings = _settings(tmp_path)
    with pytest.raises(ValueError, match="Unsupported archive"):
        targets.resolve_archive("p.rar", b"RIAR\x00", settings, [])


def test_inject_token_masks_and_builds_url():
    url = targets._inject_token("https://git.example.com/group/repo.git", "glpat-xyz")
    assert url == "https://oauth2:glpat-xyz@git.example.com/group/repo.git"
    assert targets._inject_token("https://git.example.com/r.git", None) == "https://git.example.com/r.git"
    assert targets._inject_token("ssh://git@example.com/r.git", "t") == "ssh://git@example.com/r.git"


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo)] + list(args),
        check=True, capture_output=True, text=True,
    )


def test_resolve_repository_full_scan(tmp_path):
    settings = _settings(tmp_path)
    repo = tmp_path / "repo-src"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "t")
    (repo / "app.py").write_text("API_KEY='abc'\n")
    (repo / "README.md").write_text("# test\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")

    result = asyncio.run(
        targets.resolve_repository(str(repo), None, None, None, settings, [])
    )
    assert sorted(item.file for item in result.items) == ["README.md", "app.py"]
    assert "full repository scan" in result.note


def test_resolve_repository_diff_mode(tmp_path):
    settings = _settings(tmp_path)
    repo = tmp_path / "repo-src"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "t")
    (repo / "old.py").write_text("old\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "new.py").write_text("TOKEN='abc'\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "change")

    result = asyncio.run(
        targets.resolve_repository(str(repo), None, base_sha, None, settings, [])
    )
    assert [item.file for item in result.items] == ["new.py"]
    assert "diff mode" in result.note


def test_resolve_repository_sha_ref(tmp_path):
    settings = _settings(tmp_path)
    repo = tmp_path / "repo-src"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "t")
    (repo / "old.py").write_text("old\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    (repo / "new.py").write_text("TOKEN='abc'\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "head")
    head_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    # Full scan pinned to an older commit SHA — `git clone --branch` rejects
    # SHAs, so the ref must be checked out after a plain clone.
    result = asyncio.run(
        targets.resolve_repository(str(repo), base_sha, None, None, settings, [])
    )
    assert [item.file for item in result.items] == ["old.py"]

    # Diff mode between two SHAs — the webhook push payload shape.
    result = asyncio.run(
        targets.resolve_repository(str(repo), head_sha, base_sha, None, settings, [])
    )
    assert [item.file for item in result.items] == ["new.py"]
    assert "diff mode" in result.note


def test_resolve_repository_bad_url_fails_without_token_leak(tmp_path):
    settings = _settings(tmp_path)
    with pytest.raises(RuntimeError) as excinfo:
        asyncio.run(
            targets.resolve_repository(
                "https://git.example.invalid/nope.git", None, None, "supersecret",
                settings, [],
            )
        )
    assert "supersecret" not in str(excinfo.value)