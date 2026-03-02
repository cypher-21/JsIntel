"""Risk scoring engine — scores findings based on multiple factors."""

from __future__ import annotations

from jsintel.core.models import Finding, FindingCategory, RiskLevel

# ---------------------------------------------------------------------------
# Category base risk weights
# ---------------------------------------------------------------------------

_CATEGORY_BASE_RISK: dict[FindingCategory, int] = {
    FindingCategory.SECRET: 8,
    FindingCategory.SINK: 7,
    FindingCategory.ADMIN: 7,
    FindingCategory.AUTH: 6,
    FindingCategory.GRAPHQL: 6,
    FindingCategory.INTERNAL_URL: 6,
    FindingCategory.FRAMEWORK: 5,
    FindingCategory.ENDPOINT: 4,
    FindingCategory.WEBSOCKET: 5,
    FindingCategory.DEBUG: 5,
    FindingCategory.KEYWORD: 4,
    FindingCategory.FEATURE_FLAG: 3,
}

# Minimum score floors — dampeners cannot push below these
_CATEGORY_MIN_SCORE: dict[FindingCategory, int] = {
    FindingCategory.SECRET: 7,
    FindingCategory.SINK: 5,
    FindingCategory.ADMIN: 5,
    FindingCategory.AUTH: 5,
    FindingCategory.INTERNAL_URL: 4,
}

# Keywords that boost risk if present in value or context
_RISK_BOOSTERS = {
    "admin": 2, "root": 2, "superuser": 2,
    "password": 2, "secret": 1, "private": 1,
    "production": 1, "live": 1,
    "eval": 1, "exec": 1,
    "delete": 1, "drop": 1, "truncate": 1,
}

_RISK_DAMPENERS = {
    "test": -1, "mock": -1, "example": -2, "demo": -2,
    "sample": -2, "placeholder": -2, "fake": -2,
    "localhost": -1, "todo": -1,
}


def score_finding(finding: Finding) -> Finding:
    """Score a finding on a 1-10 scale and set the risk label.

    The score already set by the detector is used as a starting point,
    then adjusted based on category, context keywords, and value analysis.
    Minimum floors prevent dampeners from dropping critical findings.
    """
    # Start with detector-assigned score
    score = finding.risk_score

    # Adjust for category base risk (blend with detector score)
    cat_base = _CATEGORY_BASE_RISK.get(finding.category, 3)
    score = max(score, cat_base)

    # Context & value analysis
    combined = f"{finding.value} {finding.context}".lower()

    for keyword, boost in _RISK_BOOSTERS.items():
        if keyword in combined:
            score += boost

    for keyword, dampener in _RISK_DAMPENERS.items():
        if keyword in combined:
            score += dampener

    # Apply minimum floor for critical categories
    min_floor = _CATEGORY_MIN_SCORE.get(finding.category, 1)
    score = max(score, min_floor)

    # Clamp to 1-10
    score = max(1, min(10, score))

    finding.risk_score = score
    finding.risk_label = RiskLevel.from_score(score)
    return finding


def score_findings(findings: list[Finding]) -> list[Finding]:
    """Score all findings and sort by risk (highest first)."""
    scored = [score_finding(f) for f in findings]
    scored.sort(key=lambda f: (-f.risk_score, f.category.value))
    return scored
