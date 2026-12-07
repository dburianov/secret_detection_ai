"""Tests for ignore patterns, chunking and batching."""

from secretscan.scanning import (
    FileItem,
    decode_text,
    is_ignored,
    make_batches,
    split_file_into_chunks,
)


def test_is_ignored_directory_pattern():
    patterns = ["docs/"]
    assert is_ignored("docs/guide.md", patterns)
    assert is_ignored("src/nested/docs/file.md", patterns)
    assert not is_ignored("docsy/file.md", patterns)


def test_is_ignored_bare_name_and_glob():
    patterns = ["package-lock.json", "*.min.js"]
    assert is_ignored("web/package-lock.json", patterns)
    assert is_ignored("app.min.js", patterns)
    assert is_ignored("dist/js/app.min.js", patterns)
    assert not is_ignored("src/app.js", patterns)


def test_is_ignored_path_glob():
    patterns = ["tests/fixtures/*.env"]
    assert is_ignored("tests/fixtures/prod.env", patterns)
    assert not is_ignored("tests/unit/prod.env", patterns)


def test_decode_text_rejects_binary():
    assert decode_text(b"hello") == "hello"
    assert decode_text(b"ab\0cd") is None
    assert decode_text(b"") is None
    assert decode_text(b"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbdok") is None


def test_chunking_preserves_line_numbers():
    content = "\n".join(f"line {i} TOKEN=abc{i}" for i in range(1, 21))
    item = FileItem(file="f.py", content=content, line_count=20)
    chunks = split_file_into_chunks(item, max_chunk_chars=200)
    assert len(chunks) > 1
    # All original lines appear exactly once across chunks.
    seen = []
    for chunk in chunks:
        assert chunk["file"] == "f.py"
        for line in chunk["source_code"].splitlines():
            marker = line.split("] ", 1)[1] if "] " in line else line
            seen.append(marker)
    assert len(seen) == 20
    assert seen[0] == "line 1 TOKEN=abc1"
    assert seen[-1] == "line 20 TOKEN=abc20"


def test_long_line_split_keeps_line_number():
    content = "X" * 5000
    item = FileItem(file="big.py", content=content, line_count=1)
    chunks = split_file_into_chunks(item, max_chunk_chars=1000)
    assert len(chunks) >= 5
    assert all(c["start_line"] == 1 and c["end_line"] == 1 for c in chunks)
    # No characters lost.
    total = sum(len(c["source_code"]) - len(f"[line 1, part {i+1}/{len(chunks)}] ")
                for i, c in enumerate(chunks))
    assert total == 5000


def test_make_batches_respects_max_chars():
    files = [FileItem(file=f"f{i}.py", content="A" * 500, line_count=1) for i in range(10)]
    batches = make_batches(files, max_chunk_chars=600, max_batch_chars=1200)
    assert len(batches) > 1
    for batch in batches:
        # A single oversized chunk may exceed the limit alone; combined
        # batches must not.
        total = sum(len(c["source_code"]) for c in batch)
        assert total <= 1200 or len(batch) == 1