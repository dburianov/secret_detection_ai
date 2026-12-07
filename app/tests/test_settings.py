"""Tests for config.yaml loading and ${ENV_VAR} interpolation."""

import pytest

from secretscan.settings import ConfigError, interpolate_env, load_settings


def test_interpolate_env_substitutes_and_recurses(monkeypatch):
    monkeypatch.setenv("TEST_VAR", "s3cret")
    data = {
        "a": "${TEST_VAR}",
        "b": ["x${TEST_VAR}y", {"c": "${TEST_VAR}"}],
        "d": 5,
    }
    assert interpolate_env(data) == {
        "a": "s3cret",
        "b": ["xs3crety", {"c": "s3cret"}],
        "d": 5,
    }


def test_interpolate_env_missing_var_raises(monkeypatch):
    monkeypatch.delenv("NOPE_VAR", raising=False)
    with pytest.raises(ConfigError, match="NOPE_VAR"):
        interpolate_env("${NOPE_VAR}")


VALID_CONFIG = """
server:
  port: 9000
llm:
  endpoint: "https://example.invalid/v1/chat/completions"
  api_key: "${TEST_LLM_KEY}"
  model: "test-model"
scanning:
  min_confidence: high
  scan_root: /tmp/roots
clients:
  - id: c1
    token: "${TEST_CLIENT_TOKEN}"
"""


def test_load_settings_valid(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    monkeypatch.setenv("TEST_CLIENT_TOKEN", "t")
    path = tmp_path / "config.yaml"
    path.write_text(VALID_CONFIG)
    settings = load_settings(path)
    assert settings.server.port == 9000
    assert settings.llm.api_key == "k"
    assert settings.scanning.min_confidence == "high"
    assert settings.clients[0].token == "t"


def test_load_settings_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_settings(tmp_path / "missing.yaml")


def test_load_settings_missing_env_var(tmp_path, monkeypatch):
    monkeypatch.delenv("TEST_LLM_KEY", raising=False)
    path = tmp_path / "config.yaml"
    path.write_text(VALID_CONFIG)
    with pytest.raises(ConfigError, match="TEST_LLM_KEY"):
        load_settings(path)


def test_load_settings_invalid_confidence(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    monkeypatch.setenv("TEST_CLIENT_TOKEN", "t")
    path = tmp_path / "config.yaml"
    path.write_text(VALID_CONFIG.replace("min_confidence: high", "min_confidence: nope"))
    with pytest.raises(ConfigError, match="min_confidence"):
        load_settings(path)


def test_load_settings_enable_docs_defaults_true(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    monkeypatch.setenv("TEST_CLIENT_TOKEN", "t")
    path = tmp_path / "config.yaml"
    path.write_text(VALID_CONFIG)
    settings = load_settings(path)
    assert settings.server.enable_docs is True


def test_load_settings_enable_docs_false(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_LLM_KEY", "k")
    monkeypatch.setenv("TEST_CLIENT_TOKEN", "t")
    path = tmp_path / "config.yaml"
    path.write_text(
        VALID_CONFIG.replace(
            "server:\n  port: 9000",
            "server:\n  enable_docs: false\n  port: 9000",
        )
    )
    settings = load_settings(path)
    assert settings.server.enable_docs is False