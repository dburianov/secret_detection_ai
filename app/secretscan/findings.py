"""Finding validation, masking, deduplication and false-positive filtering."""

from typing import Dict, List, Tuple

from .models import ScanOptions
from .scanning import is_ignored
from .settings import CONFIDENCE_LEVELS as CONFIDENCE


def safe_evidence(value) -> str:
    """Avoid storing an accidentally unmasked credential in the report."""
    if not isinstance(value, str) or not value:
        return "[REDACTED]"
    value = value[:300]

    if "=" in value:
        left, _right = value.split("=", 1)
        return left[:100] + "=********"
    if ":" in value:
        left, _right = value.split(":", 1)
        return left[:100] + ":********"

    # Do not trust model-generated evidence to be redacted.
    return "[REDACTED]"


def validate_findings(
    findings: List, batch: List[Dict], line_counts: Dict[str, int]
) -> List[Dict]:
    """Accept only findings that refer to files and lines present in this batch."""
    allowed_ranges: Dict[str, List[Tuple[int, int]]] = {}
    for chunk in batch:
        allowed_ranges.setdefault(chunk["file"], []).append(
            (chunk["start_line"], chunk["end_line"])
        )

    validated = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue

        filename = finding.get("file")
        if not isinstance(filename, str) or filename not in allowed_ranges:
            continue

        try:
            line = int(finding.get("line"))
        except (TypeError, ValueError):
            continue

        if line < 1 or line > line_counts.get(filename, 0):
            continue

        if not any(start <= line <= end for start, end in allowed_ranges[filename]):
            continue

        confidence = str(finding.get("confidence", "low")).lower()
        if confidence not in CONFIDENCE:
            confidence = "low"

        validated.append(
            {
                "file": filename,
                "line": line,
                "type": str(finding.get("type", "Unknown"))[:120],
                "confidence": confidence,
                "redacted_evidence": safe_evidence(
                    finding.get("redacted_evidence", "")
                ),
                "explanation": str(finding.get("explanation", ""))[:1000],
                "recommendation": str(finding.get("recommendation", ""))[:1000],
            }
        )

    return validated


def dedupe_findings(findings: List[Dict]) -> List[Dict]:
    """Drop duplicates across chunk boundaries, keeping the highest confidence."""
    unique: Dict[Tuple[str, int, str], Dict] = {}
    for finding in findings:
        key = (finding["file"], finding["line"], finding["type"].lower())
        previous = unique.get(key)
        if (
            previous is None
            or CONFIDENCE[finding["confidence"]] > CONFIDENCE[previous["confidence"]]
        ):
            unique[key] = finding
    return list(unique.values())


def apply_exclusions(findings: List[Dict], options: ScanOptions) -> List[Dict]:
    """Drop findings matching per-request false-positive options."""
    excluded_types = {
        t.strip().lower() for t in options.exclude_finding_types if t.strip()
    }
    allowlist = {entry.strip() for entry in options.allowlist if entry.strip()}

    result = []
    for finding in findings:
        if options.exclude_paths and is_ignored(finding["file"], options.exclude_paths):
            continue
        if excluded_types and finding["type"].lower() in excluded_types:
            continue
        if allowlist and f"{finding['file']}:{finding['line']}" in allowlist:
            continue
        result.append(finding)
    return result


def sort_findings(findings: List[Dict]) -> List[Dict]:
    return sorted(findings, key=lambda item: (item["file"], item["line"], item["type"]))


def split_blocking(
    findings: List[Dict], min_confidence: str
) -> Tuple[List[Dict], List[Dict]]:
    """Return (blocking_findings, all_findings) gated by min_confidence."""
    threshold = CONFIDENCE[min_confidence]
    blocking = [f for f in findings if CONFIDENCE[f["confidence"]] >= threshold]
    return blocking, findings
