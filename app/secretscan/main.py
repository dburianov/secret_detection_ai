"""FastAPI application: REST endpoints for AI-assisted secret detection."""

import asyncio
import os
from contextlib import asynccontextmanager
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from . import __version__
from .auth import get_client
from .callbacks import is_callback_url_allowed
from .jobs import JobRegistry, ScanRequest, execute_scan
from .llm_client import LLMClient
from .models import FolderScanRequest, RepositoryScanRequest, ScanOptions
from .settings import AppSettings, ClientConfig, load_settings

DESCRIPTION = """
AI-assisted secret detection service.

Submit files, folders, archives or git repositories for scanning against an
OpenAI-compatible LLM endpoint. Every scan runs as an async job; results are
pushed to the client's `callback_url` (HMAC-signed) and can also be fetched
from `GET /v1/jobs/{job_id}`.

Authenticate with `Authorization: Bearer <client token>` (tokens are defined
in config.yaml under `clients`).
"""


def _parse_options(raw: Optional[str]) -> ScanOptions:
    if not raw:
        return ScanOptions()
    try:
        return ScanOptions.model_validate_json(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid options JSON: {exc}")


def create_app(settings: Optional[AppSettings] = None) -> FastAPI:
    """Build the app. When settings is None they load from config.yaml
    (path via SECRETSCAN_CONFIG env var, default ./config.yaml) at startup."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if app.state.settings is None:
            config_path = os.environ.get("SECRETSCAN_CONFIG", "config.yaml")
            app.state.settings = load_settings(config_path)
        app.state.llm = LLMClient(app.state.settings.llm)
        try:
            yield
        finally:
            await app.state.llm.aclose()

    app = FastAPI(
        title="AI Secret Detection",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.registry = JobRegistry()

    _DOCS_PATHS = {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}

    @app.middleware("http")
    async def _docs_gate(request: Request, call_next):
        """404 the interactive docs when server.enable_docs is disabled.

        Implemented as middleware (not constructor flags) because settings
        load lazily at startup and may be injected after app creation.
        """
        current: Optional[AppSettings] = app.state.settings
        if (
            request.url.path in _DOCS_PATHS
            and current is not None
            and not current.server.enable_docs
        ):
            return JSONResponse(status_code=404, content={"detail": "Not Found"})
        return await call_next(request)

    def _check_callback(callback_url: Optional[str]) -> None:
        if not callback_url:
            return
        server = app.state.settings.server
        if not is_callback_url_allowed(
            callback_url, server.allow_insecure_http_callbacks
        ):
            raise HTTPException(
                status_code=400,
                detail="callback_url must be https (http only for loopback hosts "
                "or when server.allow_insecure_http_callbacks is enabled)",
            )

    def _start_job(
        client: ClientConfig, kind: str, scan_request: ScanRequest
    ) -> JSONResponse:
        if not scan_request.max_files:
            scan_request.max_files = client.max_files_per_scan
        if not scan_request.callback_secret:
            scan_request.callback_secret = client.webhook_secret or None
        job = app.state.registry.create(client.id, kind, scan_request.callback_url)
        asyncio.create_task(
            execute_scan(app.state.settings, job, scan_request, app.state.llm)
        )
        return JSONResponse(
            status_code=202,
            content={
                "job_id": job.id,
                "status": job.status,
                "status_url": f"/v1/jobs/{job.id}",
            },
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "version": __version__}

    @app.post("/v1/scan/file", status_code=202)
    async def scan_file(
        request: Request,
        client: ClientConfig = Depends(get_client),
        files: List[UploadFile] = File(..., description="One or more files to scan"),
        callback_url: Optional[str] = Form(None),
        callback_secret: Optional[str] = Form(None),
        options: Optional[str] = Form(None, description="ScanOptions as a JSON string"),
    ):
        _check_callback(callback_url)
        scan_options = _parse_options(options)
        uploads = []
        for upload in files:
            data = await upload.read()
            uploads.append((upload.filename or "upload.bin", data))
        if not uploads:
            raise HTTPException(status_code=400, detail="No files uploaded")
        scan_request = ScanRequest(
            kind="file",
            options=scan_options,
            callback_url=callback_url,
            callback_secret=callback_secret,
            uploads=uploads,
        )
        return _start_job(client, "file", scan_request)

    @app.post("/v1/scan/archive", status_code=202)
    async def scan_archive(
        request: Request,
        client: ClientConfig = Depends(get_client),
        archive: UploadFile = File(..., description="A .zip / .tar / .tar.gz archive"),
        filename: Optional[str] = Form(None),
        callback_url: Optional[str] = Form(None),
        callback_secret: Optional[str] = Form(None),
        options: Optional[str] = Form(None),
    ):
        _check_callback(callback_url)
        scan_options = _parse_options(options)
        data = await archive.read()
        scan_request = ScanRequest(
            kind="archive",
            options=scan_options,
            callback_url=callback_url,
            callback_secret=callback_secret,
            archive_filename=filename or archive.filename or "archive",
            archive_data=data,
        )
        return _start_job(client, "archive", scan_request)

    @app.post("/v1/scan/folder", status_code=202)
    async def scan_folder(
        request: Request,
        body: FolderScanRequest,
        client: ClientConfig = Depends(get_client),
    ):
        _check_callback(body.callback_url)
        if not app.state.settings.scanning.scan_root:
            raise HTTPException(
                status_code=400,
                detail="Folder scanning is disabled: set scanning.scan_root in config",
            )
        scan_request = ScanRequest(
            kind="folder",
            options=body.options,
            callback_url=body.callback_url,
            callback_secret=body.callback_secret,
            folder_path=body.path,
        )
        return _start_job(client, "folder", scan_request)

    @app.post("/v1/scan/repository", status_code=202)
    async def scan_repository(
        request: Request,
        body: RepositoryScanRequest,
        client: ClientConfig = Depends(get_client),
    ):
        _check_callback(body.callback_url)
        scan_request = ScanRequest(
            kind="repository",
            options=body.options,
            callback_url=body.callback_url,
            callback_secret=body.callback_secret,
            repo_url=body.url,
            repo_ref=body.ref,
            repo_base_ref=body.base_ref,
            repo_git_token=body.git_token,
        )
        return _start_job(client, "repository", scan_request)

    @app.get("/v1/jobs/{job_id}")
    async def job_status(job_id: str, client: ClientConfig = Depends(get_client)):
        job = app.state.registry.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job.as_dict()

    return app


app = create_app()
