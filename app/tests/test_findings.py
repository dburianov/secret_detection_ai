"""Tests for finding validation, masking, exclusions and confidence gating."""

from secretscan.findings import (
    apply_exclusions,
    dedupe_findings,
    safe_evidence,
    split_blocking,
    validate_findings,
)
from secretscan.models import ScanOptions

BATCH = [
    {"file": "src/app.py", "start_line": 1, "end_line": 10, "source_code": "x"},
    {"file": "src/app.py", "start_line": 15, "end_line": 20, "source_code": "y"},
]
LINE_COUNTS = {"src/app.py": 20}


def _finding(file="src/app.py", line=5, **overrides):
    finding = {
        "file": file,
        "line": line,
        "type": "API key",
        "confidence": "high",
        "redacted_evidence": "API_KEY=abcd********wxyz",
        "explanation": "test",
        "recommendation": "rotate",
    }
    finding.update(overrides)
    return finding


def test_validate_accepts_only_known_files_and_lines():
    findings = [
        _finding(line=5),                       # valid (chunk 1)
        _finding(line=15),                      # valid (chunk 2)
        _finding(line=12),                      # gap between chunks -> rejected
        _finding(file="other.py", line=1),      # unknown file -> rejected
        _finding(line="abc"),                   # bad line -> rejected
        "not a dict",                           # rejected
    ]
    validated = validate_findings(findings, BATCH, LINE_COUNTS)
    assert [(f["file"], f["line"]) for f in validated] == [
        ("src/app.py", 5),
        ("src/app.py", 15),
    ]


def test_safe_evidence_masks_values():
    assert safe_evidence("API_KEY=supersecret123") == "API_KEY=********"
    assert safe_evidence("db:postgres:pw") == "db:********"
    assert safe_evidence("") == "[REDACTED]"
    assert safe_evidence(None) == "[REDACTED]"
    assert safe_evidence("no separator here at all") == "[REDACTED]"


def test_dedupe_keeps_highest_confidence():
    findings = [
        _finding(line=5, confidence="low"),
        _finding(line=5, confidence="high"),
        _finding(line=6, confidence="medium"),
    ]
    deduped = dedupe_findings(findings)
    assert len(deduped) == 2
    kept = {f["line"]: f["confidence"] for f in deduped}
    assert kept == {5: "high", 6: "medium"}


def test_apply_exclusions_paths_types_allowlist():
    options = ScanOptions(
        exclude_paths=["docs/"],
        exclude_finding_types=["placeholder"],
        allowlist=["src/app.py:7"],
    )
    findings = [
        _finding(file="docs/readme.md", line=1),   # excluded by path
        _finding(file="src/app.py", line=3, type="Placeholder"),  # excluded by type
        _finding(file="src/app.py", line=7),       # allowlisted
        _finding(file="src/app.py", line=9),       # kept
    ]
    result = apply_exclusions(findings, options)
    assert [(f["file"], f["line"]) for f in result] == [("src/app.py", 9)]


def test_split_blocking_gates_by_confidence():
    findings = [
        _finding(line=1, confidence="low"),
        _finding(line=2, confidence="medium"),
        _finding(line=3, confidence="high"),
    ]
    blocking, all_findings = split_blocking(findings, "medium")
    assert len(all_findings) == 3
    assert [f["line"] for f in blocking] == [2, 3]