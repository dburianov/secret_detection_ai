"""Client authentication: per-client bearer tokens from config.yaml."""

import hmac
from typing import Optional

from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from .settings import AppSettings, ClientConfig

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Invalid or missing client credentials",
    headers={"WWW-Authenticate": "Bearer"},
)

# Declared as FastAPI security schemes so the OpenAPI schema documents the
# auth methods and Swagger UI (/docs) shows an "Authorize" button.
_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Client token from config.yaml (`clients[].token`).",
)
_api_key_scheme = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Alternative to the Authorization header.",
)


async def get_client(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    api_key: Optional[str] = Security(_api_key_scheme),
) -> ClientConfig:
    """FastAPI dependency resolving the calling client from its token.

    Accepts ``Authorization: Bearer <token>`` or ``X-API-Key: <token>``.
    Tokens are compared in constant time.
    """
    settings: AppSettings = request.app.state.settings

    token = (credentials.credentials if credentials else "").strip()
    if not token and api_key:
        token = api_key.strip()
    if not token:
        raise _UNAUTHORIZED

    for client in settings.clients:
        if client.enabled and hmac.compare_digest(token, client.token):
            return client
    raise _UNAUTHORIZED
