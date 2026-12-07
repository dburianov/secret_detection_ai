"""File collection, chunking and batching (ported from the CI scanner)."""

import fnmatch
from dataclasses import dataclass
from typing import Dict, List

from .settings import DEFAULT_EXCLUDED_DIRS

EXCLUDED_DIRS = set(DEFAULT_EXCLUDED_DIRS)


@dataclass
class FileItem:
    file: str
    content: str
    line_count: int


def is_ignored(filename: str, patterns: List[str]) -> bool:
    """Match a relative path against ignore/exclude glob patterns.

    Pattern semantics (same as the CI scanner and .ai_security_ignore_files):
      - "docs/"            -> whole directory at any depth
      - "package-lock.json"-> file name at any depth
      - "tests/*.env"      -> glob against the full relative path
      - "*.min.js"         -> glob ('*' also matches '/')
    """
    name = filename.replace("\\", "/")
    base = name.rsplit("/", 1)[-1]

    for raw in patterns:
        pat = raw.strip().lstrip("/")
        if not pat:
            continue

        if pat.endswith("/"):
            if name.startswith(pat) or f"/{pat}" in f"/{name}":
                return True
            continue

        if fnmatch.fnmatchcase(name, pat):
            return True
        if "/" not in pat:
            if fnmatch.fnmatchcase(base, pat):
                return True
            if any(fnmatch.fnmatchcase(part, pat) for part in name.split("/")[:-1]):
                return True
        elif name.startswith(pat + "/"):
            return True

    return False


def decode_text(raw: bytes) -> str | None:
    """Decode bytes to text, returning None for clearly binary content."""
    if not raw or b"\0" in raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    # Replacement characters occur in legitimate text; skip only when the
    # file is mostly undecodable.
    if text.count("\ufffd") / max(len(text), 1) > 0.01:
        return None
    return text


def split_file_into_chunks(file_item: FileItem, max_chunk_chars: int) -> List[Dict]:
    """Split content without dropping long lines or losing line numbers."""
    filename = file_item.file
    chunks: List[Dict] = []
    lines = file_item.content.splitlines()

    current_parts: List[str] = []
    current_size = 0
    chunk_start = 1
    chunk_end = 1
    max_line_part = max(1000, max_chunk_chars - 100)

    def flush() -> None:
        nonlocal current_parts, current_size
        if not current_parts:
            return
        chunks.append(
            {
                "file": filename,
                "start_line": chunk_start,
                "end_line": chunk_end,
                "source_code": "\n".join(current_parts),
            }
        )
        current_parts = []
        current_size = 0

    for line_number, line in enumerate(lines, start=1):
        pieces = [
            line[pos : pos + max_line_part]
            for pos in range(0, max(len(line), 1), max_line_part)
        ]

        for piece_index, piece in enumerate(pieces):
            rendered = (
                f"[line {line_number}, part {piece_index + 1}/{len(pieces)}] "
                f"{piece}"
            )

            if current_parts and current_size + len(rendered) + 1 > max_chunk_chars:
                flush()

            if not current_parts:
                chunk_start = line_number

            current_parts.append(rendered)
            current_size += len(rendered) + 1
            chunk_end = line_number

    flush()
    return chunks


def make_batches(
    files: List[FileItem],
    max_chunk_chars: int,
    max_batch_chars: int,
) -> List[List[Dict]]:
    chunks: List[Dict] = []
    for file_item in files:
        chunks.extend(split_file_into_chunks(file_item, max_chunk_chars))

    batches: List[List[Dict]] = []
    batch: List[Dict] = []
    batch_size = 0

    for chunk in chunks:
        size = len(chunk["source_code"])
        if batch and batch_size + size > max_batch_chars:
            batches.append(batch)
            batch = []
            batch_size = 0

        batch.append(chunk)
        batch_size += size

    if batch:
        batches.append(batch)

    return batches
