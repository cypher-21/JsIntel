"""Custom signature detector — loads user-defined patterns from signatures.yaml."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Category mapping from YAML string to enum
# ---------------------------------------------------------------------------

_CATEGORY_MAP = {
    "secret": FindingCategory.SECRET,
    "endpoint": FindingCategory.ENDPOINT,
    "dangerous_sink": FindingCategory.SINK,
    "sensitive_keyword": FindingCategory.KEYWORD,
    "auth": FindingCategory.AUTH,
    "debug_info": FindingCategory.DEBUG,
    "feature_flag": FindingCategory.FEATURE_FLAG,
    "graphql": FindingCategory.GRAPHQL,
    "cors": FindingCategory.CORS,
    "cloud_resource": FindingCategory.CLOUD,
    "prototype_pollution": FindingCategory.PROTOTYPE_POLLUTION,
    "subdomain": FindingCategory.SUBDOMAIN,
    "token_security": FindingCategory.TOKEN_SECURITY,
    "dependency": FindingCategory.DEPENDENCY,
}

_SIGNATURES_FILE = Path(__file__).parent / "signatures.yaml"


def _load_signatures() -> list[dict[str, Any]]:
    """Load signatures from YAML file."""
    if not _SIGNATURES_FILE.exists():
        return []

    try:
        # Use PyYAML if available, otherwise fall back to basic parsing
        try:
            import yaml

            with open(_SIGNATURES_FILE, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            return data.get("signatures", []) if data else []
        except ImportError:
            # Fallback: basic YAML-ish parsing for simple cases
            return _parse_signatures_basic()
    except Exception:
        return []


def _parse_signatures_basic() -> list[dict[str, Any]]:
    """Basic YAML parser for simple signature format (no PyYAML dependency)."""
    sigs: list[dict[str, Any]] = []
    current: dict[str, Any] = {}

    with open(_SIGNATURES_FILE, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- name:"):
                if current:
                    sigs.append(current)
                current = {"name": stripped.split(":", 1)[1].strip()}
            elif ":" in stripped and current:
                key, val = stripped.split(":", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key == "risk_score":
                    current[key] = int(val)
                else:
                    current[key] = val

    if current:
        sigs.append(current)

    return sigs


class CustomDetector(BaseDetector):
    """Detector that runs user-defined regex patterns from signatures.yaml."""

    name = "custom"

    def __init__(self) -> None:
        raw_sigs = _load_signatures()
        self._compiled: list[tuple[re.Pattern, dict[str, Any]]] = []

        for sig in raw_sigs:
            pattern = sig.get("pattern", "")
            if not pattern:
                continue
            try:
                compiled = re.compile(pattern)
                self._compiled.append((compiled, sig))
            except re.error:
                continue  # Skip invalid patterns

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        """Run all custom signatures against content."""
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, sig in self._compiled:
            for match in pattern.finditer(content):
                value = match.group(0)
                if value in seen:
                    continue
                seen.add(value)

                cat_str = sig.get("category", "sensitive_keyword")
                category = _CATEGORY_MAP.get(cat_str, FindingCategory.KEYWORD)
                risk = min(10, max(1, sig.get("risk_score", 5)))
                line_num = self._find_line_number(content, match.start())

                findings.append(
                    Finding(
                        category=category,
                        detector=f"custom:{sig.get('name', 'unknown')}",
                        value=value[:120],
                        context=self._extract_context(content, line_num),
                        line_number=line_num,
                        source_url=source_url,
                        risk_score=risk,
                        risk_label=RiskLevel.from_score(risk),
                        suggestion=sig.get(
                            "suggestion",
                            f"Custom pattern match: {sig.get('name', '')}",
                        ),
                    )
                )

        return findings
