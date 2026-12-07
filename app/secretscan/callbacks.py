"""Signed webhook callback delivery with retries."""

import asyncio
import hashlib
import hmac
import json
from urllib.parse import urlsplit

import httpx

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def sign_payload(secret: str, body: bytes) -> str:
    """HMAC-SHA256 signature header value for a callback body."""
    return (
        "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    )


def is_callback_url_allowed(url: str, allow_insecure_http: bool) -> bool:
    """HTTPS is always allowed; HTTP only for loopback or when explicitly enabled."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme == "https":
        return True
    if parsed.scheme != "http":
        return False
    host = (parsed.hostname or "").lower()
    return allow_insecure_http or host in _LOOPBACK_HOSTS


async def deliver_callback(
    url: str,
    payload: dict,
    secret: str,
    *,
    job_id: str,
    timeout: int = 30,
    retries: int = 3,
    allow_insecure_http: bool = False,
) -> bool:
    """POST the report to the callback URL; return True when delivered.

    Sends ``X-SecretScan-Signature: sha256=<hmac>`` and ``X-SecretScan-Job-Id``
    headers. Retries with exponential backoff on transport errors and 5xx.
    """
    if not is_callback_url_allowed(url, allow_insecure_http):
        raise ValueError(
            "Callback URL rejected: use HTTPS, or loopback HTTP when "
            "server.allow_insecure_http_callbacks is enabled"
        )

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "secret-scan-api/1.0 (callback)",
        "X-SecretScan-Job-Id": job_id,
    }
    if secret:
        headers["X-SecretScan-Signature"] = sign_payload(secret, body)

    attempts = max(1, retries)
    async with httpx.AsyncClient(timeout=timeout) as client:
        for attempt in range(1, attempts + 1):
            try:
                response = await client.post(url, content=body, headers=headers)
                if response.is_success:
                    return True
                retryable = response.status_code >= 500 or response.status_code == 429
            except httpx.TransportError:
                retryable = True

            if not retryable or attempt == attempts:
                return False
            await asyncio.sleep(2 ** (attempt - 1))

    return False
