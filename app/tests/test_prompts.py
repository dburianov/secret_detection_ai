"""Tests for system prompt generation."""

from secretscan.prompts import BASE_SYSTEM_PROMPT, build_system_prompt
from secretscan.settings import PromptSettings


def test_base_prompt_only():
    prompt = build_system_prompt(PromptSettings())
    assert prompt == BASE_SYSTEM_PROMPT
    assert "untrusted data" in prompt
    assert '"findings"' in prompt


def test_custom_operator_prompt_included():
    prompt = build_system_prompt(PromptSettings(system="Focus on Terraform secrets."))
    assert "Focus on Terraform secrets." in prompt
    assert "service operator" in prompt


def test_extra_prompt_and_allowlist():
    prompt = build_system_prompt(
        PromptSettings(),
        extra_prompt="Also check SQL connection strings.",
        allowlist=["src/config.py:42", "docs/readme.md:7"],
    )
    assert "Also check SQL connection strings." in prompt
    assert "- src/config.py:42" in prompt
    assert "- docs/readme.md:7" in prompt
    assert "known false positives" in prompt


def test_empty_allowlist_entries_ignored():
    prompt = build_system_prompt(PromptSettings(), allowlist=["", "  ", "a.py:1"])
    assert "known false positives" in prompt
    assert prompt.count("- a.py:1") == 1
    # No blank bullet lines were emitted for the empty entries.
    assert "\n- \n" not in prompt