"""Request/response models for the REST API."""

from typing import List, Optional

from pydantic import BaseModel, Field


class ScanOptions(BaseModel):
    """Per-request false-positive control and prompt customization."""

    # Glob patterns (fnmatch semantics, '*' also matches '/') skipped before
    # scanning, e.g. "docs/", "*.min.js", "tests/fixtures/*.env".
    exclude_paths: List[str] = Field(default_factory=list)
    # Finding types to drop after scanning, matched case-insensitively,
    # e.g. ["placeholder", "example credentials"].
    exclude_finding_types: List[str] = Field(default_factory=list)
    # Exact "relative/file/path:line" locations treated as known false
    # positives; dropped from results and injected into the system prompt.
    allowlist: List[str] = Field(default_factory=list)
    # Extra instructions appended to the generated system prompt.
    extra_prompt: str = ""


class FolderScanRequest(BaseModel):
    path: str
    callback_url: Optional[str] = None
    callback_secret: Optional[str] = None
    options: ScanOptions = Field(default_factory=ScanOptions)


class RepositoryScanRequest(BaseModel):
    url: str = Field(min_length=1)
    ref: Optional[str] = None
    base_ref: Optional[str] = None
    git_token: Optional[str] = None
    callback_url: Optional[str] = None
    callback_secret: Optional[str] = None
    options: ScanOptions = Field(default_factory=ScanOptions)


class JobAccepted(BaseModel):
    job_id: str
    status: str
    status_url: str


class JobStatus(BaseModel):
    job_id: str
    client_id: str
    kind: str
    status: str
    created_at: float
    updated_at: float
    callback_url: Optional[str] = None
    callback_status: Optional[str] = None
    error: Optional[str] = None
    report: Optional[dict] = None
