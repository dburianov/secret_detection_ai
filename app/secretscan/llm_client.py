"""Async client for the OpenAI-compatible chat completions endpoint."""

import asyncio
import json
import re
from typing import Dict, List, Tuple

import httpx

from .settings import LLMSettings


class LLMError(RuntimeError):
    """Raised when the LLM endpoint cannot produce a usable response."""


def _is_retryable_status(code: int) -> bool:
    return code in (408, 429) or code >= 500


def extract_message_content(api_response: Dict) -> str:
    try:
        content = api_response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("API response has no choices[0].message.content") from exc

    if isinstance(content, list):
        # Some OpenAI-compatible providers return content blocks.
        content = "\n".join(
            block.get("text", "") for block in content if isinstance(block, dict)
        )

    if not isinstance(content, str) or not content.strip():
        raise ValueError("AI returned empty message content")

    content = content.strip()
    content = re.sub(
        r"\A```(?:json)?\s*|\s*```\Z",
        "",
        content,
        flags=re.IGNORECASE,
    ).strip()
    return content


class LLMClient:
    def __init__(self, settings: LLMSettings):
        self._settings = settings
        self._client = httpx.AsyncClient(timeout=settings.timeout)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def complete(
        self,
        system_prompt: str,
        user_content: str,
    ) -> Tuple[List[Dict], Dict]:
        """Send one batch to the LLM; return (findings, token_usage)."""
        payload = {
            "model": self._settings.model,
            "temperature": self._settings.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
            "response_format": {"type": "json_object"},
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._settings.api_key}",
            "User-Agent": "secret-scan-api/1.0",
        }

        attempts = max(1, self._settings.max_retries)
        last_error = "unknown error"

        for attempt in range(1, attempts + 1):
            try:
                response = await self._client.post(
                    self._settings.endpoint, content=body, headers=headers
                )
            except httpx.TransportError as exc:
                last_error = type(exc).__name__
                if attempt < attempts:
                    await asyncio.sleep(2 ** (attempt - 1))
                    continue
                break

            if _is_retryable_status(response.status_code):
                last_error = f"HTTP {response.status_code}"
                if attempt < attempts:
                    await asyncio.sleep(2 ** (attempt - 1))
                    continue
                break

            if not response.is_success:
                # Response bodies are never logged: providers may echo data.
                raise LLMError(
                    f"AI API rejected the request: HTTP {response.status_code}"
                )

            try:
                data = response.json()
                content = extract_message_content(data)
                result = json.loads(content)
                if not isinstance(result, dict) or not isinstance(
                    result.get("findings"), list
                ):
                    raise ValueError(
                        "AI response must be a JSON object with a findings array"
                    )
            except (json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
                last_error = f"{type(exc).__name__}"
                if attempt < attempts:
                    await asyncio.sleep(2 ** (attempt - 1))
                    continue
                break

            usage = data.get("usage") or {}
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            token_info = {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": int(
                    usage.get("total_tokens") or (prompt_tokens + completion_tokens)
                ),
                "reported_by_api": bool(usage),
            }
            return result["findings"], token_info

        raise LLMError(f"AI request failed after {attempts} attempt(s): {last_error}")
