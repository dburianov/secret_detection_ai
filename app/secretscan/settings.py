"""Configuration loading and validation for config.yaml.

Secrets are never hard-coded: any string value may reference an environment
variable with ``${VAR_NAME}`` syntax, which is substituted at load time.
"""

import os
import re
from pathlib import Path
from typing import List, Optional

import yaml
from pydantic import BaseModel, Field, field_validator

CONFIDENCE_LEVELS = {"low": 1, "medium": 2, "high": 3}

DEFAULT_EXCLUDED_DIRS = [
    ".git",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".terraform",
    "dist",
    "build",
    "coverage",
]

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(RuntimeError):
    """Raised when the configuration file is missing or invalid."""


def interpolate_env(value):
    """Recursively replace ``${VAR}`` placeholders with environment values."""
    if isinstance(value, str):

        def _replace(match: re.Match) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ConfigError(
                    f"Environment variable '{name}' referenced in the "
                    "configuration is not set"
                )
            return os.environ[name]

        return _ENV_VAR_RE.sub(_replace, value)
    if isinstance(value, dict):
        return {interpolate_env(k): interpolate_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [interpolate_env(v) for v in value]
    return value


class ServerSettings(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8000
    callback_timeout: int = 30
    callback_retries: int = 3
    # Only enable for local development; production callbacks must use HTTPS.
    allow_insecure_http_callbacks: bool = False
    # Serve Swagger UI (/docs), ReDoc (/redoc) and the OpenAPI schema.
    # Disable in production if the API surface should not be public.
    enable_docs: bool = True


class LLMSettings(BaseModel):
    endpoint: str
    api_key: str
    model: str
    timeout: int = 120
    temperature: float = 0
    max_retries: int = 3

    @field_validator("endpoint")
    @classmethod
    def _check_endpoint(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("llm.endpoint must be an http(s) URL")
        return value

    @field_validator("api_key", "model")
    @classmethod
    def _not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("llm.api_key and llm.model must not be empty")
        return value


class Limits(BaseModel):
    max_file_size: int = 200000
    max_chunk_chars: int = 30000
    max_batch_chars: int = 45000


class ScanningSettings(BaseModel):
    min_confidence: str = "medium"
    excluded_dirs: List[str] = Field(
        default_factory=lambda: list(DEFAULT_EXCLUDED_DIRS)
    )
    ignore_patterns: List[str] = Field(default_factory=list)
    # Directory that folder-scan targets must live under (path-traversal guard).
    scan_root: Optional[str] = None

    @field_validator("min_confidence")
    @classmethod
    def _check_confidence(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in CONFIDENCE_LEVELS:
            raise ValueError("scanning.min_confidence must be low, medium, or high")
        return value


class PromptSettings(BaseModel):
    """Custom prompt text describing what the operator wants detected."""

    system: str = ""
    user: str = ""


class ClientConfig(BaseModel):
    id: str
    name: str = ""
    token: str
    enabled: bool = True
    webhook_secret: str = ""
    # 0 means unlimited.
    max_files_per_scan: int = 0

    @field_validator("id", "token")
    @classmethod
    def _not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("client id and token must not be empty")
        return value


class AppSettings(BaseModel):
    server: ServerSettings = Field(default_factory=ServerSettings)
    llm: LLMSettings
    limits: Limits = Field(default_factory=Limits)
    scanning: ScanningSettings = Field(default_factory=ScanningSettings)
    prompt: PromptSettings = Field(default_factory=PromptSettings)
    clients: List[ClientConfig] = Field(default_factory=list)


def load_settings(path: str | os.PathLike) -> AppSettings:
    """Load and validate config.yaml, substituting ${ENV_VAR} references."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ConfigError(f"Configuration file not found: {file_path}")
    try:
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {file_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Configuration root must be a mapping: {file_path}")
    try:
        data = interpolate_env(raw)
        return AppSettings.model_validate(data)
    except ValueError as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc
