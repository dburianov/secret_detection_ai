"""Async scan jobs: registry, worker pipeline and webhook delivery."""

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import callbacks, targets
from .findings import (
    apply_exclusions,
    dedupe_findings,
    sort_findings,
    split_blocking,
    validate_findings,
)
from .models import ScanOptions
from .prompts import build_system_prompt
from .scanning import make_batches
from .settings import AppSettings

USER_MESSAGE_PREFIX = (
    "Inspect the actual source code below for secrets. "
    "Return every supported finding in the required JSON format. Use the "
    "supplied relative file path and original line numbers. Do not include "
    "complete credential values in any response field.\n\n"
)


@dataclass
class Job:
    id: str
    client_id: str
    kind: str
    status: str = "queued"  # queued | running | completed | failed
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    callback_url: Optional[str] = None
    callback_status: Optional[str] = None  # delivered | failed | None
    report: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def touch(self) -> None:
        self.updated_at = time.time()

    def as_dict(self, include_report: bool = True) -> Dict[str, Any]:
        data = {
            "job_id": self.id,
            "client_id": self.client_id,
            "kind": self.kind,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "callback_url": self.callback_url,
            "callback_status": self.callback_status,
            "error": self.error,
        }
        if include_report:
            data["report"] = self.report
        return data


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: Dict[str, Job] = {}

    def create(
        self, client_id: str, kind: str, callback_url: Optional[str] = None
    ) -> Job:
        job = Job(
            id=uuid.uuid4().hex,
            client_id=client_id,
            kind=kind,
            callback_url=callback_url,
        )
        self._jobs[job.id] = job
        return job

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)


@dataclass
class ScanRequest:
    kind: str  # file | folder | archive | repository
    options: ScanOptions
    max_files: int = 0  # per-client limit; 0 = unlimited
    callback_url: Optional[str] = None
    callback_secret: Optional[str] = None
    uploads: Optional[List[Tuple[str, bytes]]] = None
    folder_path: Optional[str] = None
    archive_filename: Optional[str] = None
    archive_data: Optional[bytes] = None
    repo_url: Optional[str] = None
    repo_ref: Optional[str] = None
    repo_base_ref: Optional[str] = None
    repo_git_token: Optional[str] = None


def _user_message(batch: List[Dict], number: int, total: int) -> str:
    return USER_MESSAGE_PREFIX + json.dumps(
        {"batch": number, "total_batches": total, "files": batch},
        ensure_ascii=False,
    )


async def _resolve_target(
    request: ScanRequest, settings: AppSettings
) -> targets.TargetResult:
    extra = request.options.exclude_paths
    if request.kind == "file":
        return targets.resolve_uploads(request.uploads or [], settings, extra)
    if request.kind == "folder":
        return targets.resolve_folder(request.folder_path or "", settings, extra)
    if request.kind == "archive":
        return targets.resolve_archive(
            request.archive_filename or "archive",
            request.archive_data or b"",
            settings,
            extra,
        )
    if request.kind == "repository":
        return await targets.resolve_repository(
            request.repo_url or "",
            request.repo_ref,
            request.repo_base_ref,
            request.repo_git_token,
            settings,
            extra,
        )
    raise ValueError(f"Unknown scan kind: {request.kind}")


def _empty_token_usage() -> Dict[str, Any]:
    return {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "api_reported_usage": True,
        "per_batch": [],
    }


def _empty_report(
    settings: AppSettings, job: Job, target: targets.TargetResult
) -> Dict[str, Any]:
    return {
        "status": "ok",
        "model": settings.llm.model,
        "client_id": job.client_id,
        "scan": {
            "kind": job.kind,
            "note": target.note,
            "files_ignored_by_patterns": target.ignored,
            "files_skipped": target.skipped,
        },
        "files_scanned": 0,
        "batches_scanned": 0,
        "total_findings": 0,
        "blocking_findings": 0,
        "minimum_blocking_confidence": settings.scanning.min_confidence,
        "detailed_results": [],
        "token_usage": _empty_token_usage(),
    }


async def execute_scan(
    settings: AppSettings, job: Job, request: ScanRequest, llm: Any
) -> None:
    """Run the full scan pipeline for one job and deliver the callback."""
    job.status = "running"
    job.touch()
    report: Dict[str, Any]

    try:
        target = await _resolve_target(request, settings)

        if request.max_files and len(target.items) > request.max_files:
            raise ValueError(
                f"Scan target contains {len(target.items)} files, exceeding the "
                f"client limit of {request.max_files}"
            )

        if not target.items:
            report = _empty_report(settings, job, target)
        else:
            batches = make_batches(
                target.items,
                settings.limits.max_chunk_chars,
                settings.limits.max_batch_chars,
            )
            system_prompt = build_system_prompt(
                settings.prompt,
                extra_prompt=request.options.extra_prompt,
                allowlist=request.options.allowlist,
            )

            line_counts = {item.file: item.line_count for item in target.items}
            all_findings: List[Dict] = []
            batch_usage: List[Dict] = []

            for index, batch in enumerate(batches, start=1):
                findings, usage = await llm.complete(
                    system_prompt, _user_message(batch, index, len(batches))
                )
                usage["batch"] = index
                batch_usage.append(usage)
                all_findings.extend(validate_findings(findings, batch, line_counts))

            findings = sort_findings(
                apply_exclusions(dedupe_findings(all_findings), request.options)
            )
            blocking, _ = split_blocking(findings, settings.scanning.min_confidence)

            status = "fail" if blocking else ("warn" if findings else "ok")
            report = {
                "status": status,
                "model": settings.llm.model,
                "client_id": job.client_id,
                "scan": {
                    "kind": job.kind,
                    "note": target.note,
                    "files_ignored_by_patterns": target.ignored,
                    "files_skipped": target.skipped,
                    "exclude_paths": request.options.exclude_paths,
                    "exclude_finding_types": request.options.exclude_finding_types,
                    "allowlist": request.options.allowlist,
                },
                "files_scanned": len(target.items),
                "batches_scanned": len(batches),
                "total_findings": len(findings),
                "blocking_findings": len(blocking),
                "minimum_blocking_confidence": settings.scanning.min_confidence,
                "detailed_results": findings,
                "token_usage": {
                    "prompt_tokens": sum(u["prompt_tokens"] for u in batch_usage),
                    "completion_tokens": sum(
                        u["completion_tokens"] for u in batch_usage
                    ),
                    "total_tokens": sum(u["total_tokens"] for u in batch_usage),
                    "api_reported_usage": all(
                        u["reported_by_api"] for u in batch_usage
                    ),
                    "per_batch": batch_usage,
                },
            }

        job.report = report
        job.status = "completed"
    except Exception as exc:  # noqa: BLE001 - job boundary; report failure
        job.status = "failed"
        job.error = f"{type(exc).__name__}: {exc}"
        report = {
            "status": "failed",
            "model": settings.llm.model,
            "client_id": job.client_id,
            "error": job.error,
            "detailed_results": [],
        }
        job.report = report
    job.touch()

    if request.callback_url:
        try:
            delivered = await callbacks.deliver_callback(
                request.callback_url,
                report,
                request.callback_secret or "",
                job_id=job.id,
                timeout=settings.server.callback_timeout,
                retries=settings.server.callback_retries,
                allow_insecure_http=settings.server.allow_insecure_http_callbacks,
            )
            job.callback_status = "delivered" if delivered else "failed"
        except ValueError:
            job.callback_status = "failed"
        job.touch()
