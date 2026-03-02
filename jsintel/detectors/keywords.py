"""Sensitive keyword and pattern detection."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Keyword categories
# ---------------------------------------------------------------------------

_KEYWORD_GROUPS: list[tuple[list[str], FindingCategory, int, str]] = [
    # Admin / privilege references
    (
        [
            r"\bisAdmin\b", r"\bis_admin\b", r"\bsuperuser\b", r"\bsuper_user\b",
            r"\bis_staff\b", r"\bisStaff\b", r"\badminRole\b", r"\badmin_role\b",
            r"\brole\s*[:=]\s*[\"'`]admin", r"\bpermission\b.*\badmin\b",
            r"\bROLE_ADMIN\b", r"\bUSER_ROLE\b",
        ],
        FindingCategory.ADMIN,
        7,
        "Admin/privilege check — test for privilege escalation, role manipulation",
    ),

    # Sensitive business logic
    (
        [
            r"\bprice\b.*\bdiscount\b", r"\bdiscount\b.*\bprice\b",
            r"\bcoupon\b", r"\bpromo_?code\b", r"\bvoucher\b",
            r"\bbypass\b", r"\bskip_?auth\b", r"\bskipAuth\b",
            r"\bforce_?login\b", r"\bdisable_?security\b",
            r"\boverride\b.*\bprice\b", r"\bfree_?trial\b",
        ],
        FindingCategory.KEYWORD,
        6,
        "Business logic keyword — test for logic bypass, price manipulation",
    ),

    # Feature flags / experiments
    (
        [
            r"\bfeature[_-]?flag\b", r"\bfeatureFlag\b",
            r"\btoggle\b.*\bfeature\b", r"\bexperiment\b",
            r"\bcanary\b", r"\bbeta\b.*\bfeature\b",
            r"\bA/?B\s*test\b", r"\bab_?test\b",
            r"\bisEnabled\b", r"\bis_enabled\b",
        ],
        FindingCategory.FEATURE_FLAG,
        4,
        "Feature flag — may reveal unreleased features or A/B test logic",
    ),

    # CORS / Security headers
    (
        [
            r"\bAccess-Control-Allow-Origin\b",
            r"\bcors\b.*\btrue\b", r"\bcors\b.*\b\*\b",
            r"\bwithCredentials\s*[:=]\s*true\b",
            r"\bX-Frame-Options\b", r"\bContent-Security-Policy\b",
        ],
        FindingCategory.KEYWORD,
        6,
        "CORS/security header reference — test for insecure CORS configuration",
    ),
]


class KeywordDetector(BaseDetector):
    """Detects sensitive keywords, admin references, and business logic hints."""

    name = "keywords"
    category = "sensitive_keyword"
    base_risk = 4

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for patterns, category, risk, suggestion in _KEYWORD_GROUPS:
            for pattern_str in patterns:
                pattern = re.compile(pattern_str, re.IGNORECASE)
                for match in pattern.finditer(content):
                    line_num = self._find_line_number(content, match.start())
                    dedup_key = f"{category.value}:{match.group(0).lower()}:{line_num}"
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)

                    context = self._extract_context(content, line_num)
                    matched_text = match.group(0).strip()[:60]

                    findings.append(Finding(
                        category=category,
                        detector=self.name,
                        value=matched_text,
                        context=context,
                        line_number=line_num,
                        source_url=source_url,
                        risk_score=risk,
                        risk_label=RiskLevel.from_score(risk),
                        suggestion=suggestion,
                    ))

        return findings
