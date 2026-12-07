"""Shared fixtures: test settings, app with a mocked LLM, helpers."""

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from secretscan.jobs import execute_scan  # noqa: E402
from secretscan.main import create_app
from secretscan.settings import (
    AppSettings,
    ClientConfig,
    LLMSettings,
    PromptSettings,
    ScanningSettings,
    ServerSettings,
)

CLIENT_TOKEN = "test-client-token"
AUTH = {"Authorization": f"Bearer {CLIENT_TOKEN}"}


class FakeLLM:
    """Stand-in for LLMClient: reports one finding per scanned chunk file."""

    def __init__(self, findings=None):
        self.calls = []
        self._findings = findings

    async def aclose(self):
        pass

    async def complete(self, system_prompt, user_content):
        self.calls.append((system_prompt, user_content))
        data = json.loads(user_content.split("\n\n", 1)[1])
        if self._findings is not None:
            return self._findings, _usage(data["batch"])
        findings = []
        for chunk in data["files"]:
            findings.append({
                "file": chunk["file"],
                "line": chunk["start_line"],
                "type": "API key",
                "confidence": "high",
                "redacted_evidence": "API_KEY=abcd********wxyz",
                "explanation": "fake finding for tests",
                "recommendation": "rotate the credential",
            })
        return findings, _usage(data["batch"])


def _usage(batch):
    return {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
        "reported_by_api": True,
        "batch": batch,
    }


def make_settings(tmp_path, **overrides) -> AppSettings:
    kwargs = dict(
        server=ServerSettings(allow_insecure_http_callbacks=False),
        llm=LLMSettings(
            endpoint="http://llm.invalid/v1/chat/completions",
            api_key="test-key",
            model="test-model",
        ),
        scanning=ScanningSettings(scan_root=str(tmp_path)),
        prompt=PromptSettings(system="Focus on CI configuration secrets."),
        clients=[ClientConfig(id="test", name="Test Client", token=CLIENT_TOKEN)],
    )
    kwargs.update(overrides)
    return AppSettings(**kwargs)


def wait_for_job(client, job_id, auth=AUTH, timeout=15.0):
    """Poll the job status endpoint until the job leaves queued/running."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/v1/jobs/{job_id}", headers=auth)
        assert response.status_code == 200
        body = response.json()
        if body["status"] in ("completed", "failed"):
            return body
        time.sleep(0.05)
    raise TimeoutError(f"job {job_id} did not finish in {timeout}s")


@pytest.fixture
def app_with_fake_llm(tmp_path):
    """App instance whose LLM client is replaced by FakeLLM after startup."""
    settings = make_settings(tmp_path)
    app = create_app(settings=settings)
    fake = FakeLLM()
    with TestClient(app) as client:
        app.state.llm = fake
        yield client, app, fake


@pytest.fixture
def plain_app(tmp_path):
    settings = make_settings(tmp_path)
    with TestClient(create_app(settings=settings)) as client:
        yield client