"""Finding deduplication logic."""

from __future__ import annotations

from jsintel.core.models import Finding


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Mark duplicate findings, preserving the first occurrence.

    Deduplication is based on (category, value) — the same endpoint or secret
    found across multiple files is only reported once with the earliest source.
    """
    seen: dict[str, str] = {}  # dedup_key -> first finding id
    for finding in findings:
        key = finding.dedup_key()
        if key in seen:
            finding.is_duplicate = True
        else:
            seen[key] = finding.id
    return findings
