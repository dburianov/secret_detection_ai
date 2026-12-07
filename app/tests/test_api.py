"""End-to-end API tests with a mocked LLM and a real local callback receiver."""

import hashlib
import hmac as hmac_mod
import io
import json
import zipfile

from conftest import AUTH, FakeLLM, wait_for_job
from test_callbacks import _Receiver


def test_health(plain_app):
    response = plain_app.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_docs_and_openapi_available_by_default(plain_app):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert plain_app.get(path).status_code == 200


def test_openapi_declares_security_schemes(plain_app):
    schema = plain_app.get("/openapi.json").json()
    schemes = schema["components"]["securitySchemes"]
    kinds = {(s.get("type"), s.get("scheme") or s.get("name")) for s in schemes.values()}
    assert ("http", "bearer") in kinds
    assert ("apiKey", "X-API-Key") in kinds
    # Protected endpoints advertise the requirement; /health stays public.
    assert schema["paths"]["/v1/scan/file"]["post"].get("security")
    assert "security" not in schema["paths"]["/health"]["get"]


def test_docs_disabled_via_settings(tmp_path):
    from fastapi.testclient import TestClient

    from conftest import make_settings
    from secretscan.main import create_app

    settings = make_settings(tmp_path)
    settings.server.enable_docs = False
    app = create_app(settings=settings)
    with TestClient(app) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path).status_code == 404
        # The API itself remains available.
        assert client.get("/health").status_code == 200


def test_auth_required(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.post("/v1/scan/file", files=[("files", ("a.py", b"x=1", "text/x-python"))])
    assert response.status_code == 401
    response = client.post(
        "/v1/scan/file",
        files=[("files", ("a.py", b"x=1", "text/x-python"))],
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert response.status_code == 401


def test_api_key_header_alternative(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.get(
        "/v1/jobs/nonexistent", headers={"X-API-Key": AUTH["Authorization"].split()[1]}
    )
    assert response.status_code == 404


def test_file_scan_end_to_end(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.post(
        "/v1/scan/file",
        files=[("files", ("secrets.py", b'API_KEY = "abc123"\n', "text/x-python"))],
        headers=AUTH,
    )
    assert response.status_code == 202
    body = response.json()
    job_id = body["job_id"]
    assert body["status"] in ("queued", "running")

    job = wait_for_job(client, job_id)
    assert job["status"] == "completed"
    report = job["report"]
    assert report["status"] == "fail"  # fake LLM reports a high-confidence finding
    assert report["files_scanned"] == 1
    assert report["batches_scanned"] == 1
    assert report["total_findings"] == 1
    assert report["blocking_findings"] == 1
    assert report["detailed_results"][0]["file"] == "secrets.py"
    assert report["token_usage"]["total_tokens"] == 15
    assert fake.calls, "LLM should have been called once"
    system_prompt = fake.calls[0][0]
    assert "application security engineer" in system_prompt
    assert "Focus on CI configuration secrets." in system_prompt


def test_file_scan_allowlist_and_exclusions(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    options = json.dumps({
        "exclude_paths": ["vendor/"],
        "exclude_finding_types": ["placeholder"],
        "allowlist": ["secrets.py:1"],
        "extra_prompt": "Also check SQL strings.",
    })
    response = client.post(
        "/v1/scan/file",
        files=[
            ("files", ("secrets.py", b'API_KEY = "abc123"\n', "text/x-python")),
            ("files", ("vendor/lib.py", b"TOKEN='x'\n", "text/x-python")),
        ],
        data={"options": options},
        headers=AUTH,
    )
    job = wait_for_job(client, response.json()["job_id"])
    report = job["report"]
    # FakeLLM reports one finding per file: secrets.py:1 (allowlisted) and
    # vendor/lib.py:1 (excluded path). Nothing survives.
    assert report["total_findings"] == 0
    assert report["status"] == "ok"
    # Allowlist was injected into the system prompt.
    assert "secrets.py:1" in fake.calls[0][0]
    assert "Also check SQL strings." in fake.calls[0][0]


def test_archive_scan_end_to_end(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("proj/app.py", "TOKEN='abc'\n")
    response = client.post(
        "/v1/scan/archive",
        files=[("archive", ("proj.zip", buf.getvalue(), "application/zip"))],
        headers=AUTH,
    )
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "completed"
    assert job["report"]["files_scanned"] == 1
    assert job["report"]["detailed_results"][0]["file"] == "proj/app.py"


def test_folder_scan_end_to_end(app_with_fake_llm, tmp_path):
    client, app, fake = app_with_fake_llm
    scan_root = tmp_path
    (scan_root / "proj").mkdir()
    (scan_root / "proj" / "app.py").write_text("API_KEY='abc'\n")
    response = client.post(
        "/v1/scan/folder",
        json={"path": str(scan_root / "proj")},
        headers=AUTH,
    )
    assert response.status_code == 202
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "completed"
    assert job["report"]["files_scanned"] == 1


def test_callback_delivery_with_signature(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    with _Receiver() as receiver:
        response = client.post(
            "/v1/scan/file",
            files=[("files", ("a.py", b"TOKEN='x'\n", "text/x-python"))],
            data={
                "callback_url": f"http://127.0.0.1:{receiver.port}/hook",
                "callback_secret": "hook-secret",
            },
            headers=AUTH,
        )
        job = wait_for_job(client, response.json()["job_id"])
        assert job["status"] == "completed"
        assert job["callback_status"] == "delivered"

        assert len(receiver.received) == 1
        got = receiver.received[0]
        expected = "sha256=" + hmac_mod.new(
            b"hook-secret", got["body"], hashlib.sha256
        ).hexdigest()
        assert got["headers"]["X-SecretScan-Signature"] == expected
        assert got["headers"]["X-SecretScan-Job-Id"] == job["job_id"]
        payload = json.loads(got["body"])
        assert payload["status"] == "fail"
        assert payload["client_id"] == "test"


def test_callback_url_policy_rejected(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.post(
        "/v1/scan/file",
        files=[("files", ("a.py", b"x\n", "text/x-python"))],
        data={"callback_url": "http://example.com/hook"},
        headers=AUTH,
    )
    assert response.status_code == 400


def test_job_not_found(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.get("/v1/jobs/does-not-exist", headers=AUTH)
    assert response.status_code == 404


def test_invalid_options_json(app_with_fake_llm):
    client, app, fake = app_with_fake_llm
    response = client.post(
        "/v1/scan/file",
        files=[("files", ("a.py", b"x\n", "text/x-python"))],
        data={"options": "{not json"},
        headers=AUTH,
    )
    assert response.status_code == 422


def test_empty_scan_reports_ok(app_with_fake_llm):
    """A target where every file is filtered out yields an ok empty report."""
    client, app, fake = app_with_fake_llm
    response = client.post(
        "/v1/scan/file",
        files=[("files", ("readme.md", b"docs only\n", "text/markdown"))],
        data={"options": json.dumps({"exclude_paths": ["*.md"]})},
        headers=AUTH,
    )
    job = wait_for_job(client, response.json()["job_id"])
    assert job["status"] == "completed"
    assert job["report"]["status"] == "ok"
    assert job["report"]["files_scanned"] == 0
    assert fake.calls == []


def test_llm_failure_marks_job_failed(tmp_path):
    from fastapi.testclient import TestClient

    from conftest import make_settings
    from secretscan.main import create_app

    settings = make_settings(tmp_path)

    class BrokenLLM:
        async def aclose(self):
            pass

        async def complete(self, system_prompt, user_content):
            raise RuntimeError("AI request failed after 3 attempt(s): connect error")

    app = create_app(settings=settings)
    with TestClient(app) as client:
        app.state.llm = BrokenLLM()
        response = client.post(
            "/v1/scan/file",
            files=[("files", ("a.py", b"TOKEN='x'\n", "text/x-python"))],
            headers=AUTH,
        )
        job = wait_for_job(client, response.json()["job_id"])
        assert job["status"] == "failed"
        assert "AI request failed" in job["error"]
        assert job["report"]["status"] == "failed"