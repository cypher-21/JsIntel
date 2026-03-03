"""Risk scoring engine — scores findings based on multiple factors.

Enhanced with cross-reference boosting, library dampening, and entropy analysis.
"""

from __future__ import annotations

from collections import defaultdict

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.entropy import shannon_entropy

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
    FindingCategory.CORS: 7,
    FindingCategory.PROTOTYPE_POLLUTION: 7,
    FindingCategory.TOKEN_SECURITY: 6,
    FindingCategory.CLOUD: 5,
    FindingCategory.FRAMEWORK: 5,
    FindingCategory.ENDPOINT: 4,
    FindingCategory.WEBSOCKET: 5,
    FindingCategory.DEBUG: 5,
    FindingCategory.KEYWORD: 4,
    FindingCategory.DEPENDENCY: 4,
    FindingCategory.SUBDOMAIN: 3,
    FindingCategory.FEATURE_FLAG: 3,
}

# Minimum score floors — dampeners cannot push below these
_CATEGORY_MIN_SCORE: dict[FindingCategory, int] = {
    FindingCategory.SECRET: 7,
    FindingCategory.SINK: 5,
    FindingCategory.ADMIN: 5,
    FindingCategory.AUTH: 5,
    FindingCategory.CORS: 5,
    FindingCategory.PROTOTYPE_POLLUTION: 5,
    FindingCategory.TOKEN_SECURITY: 4,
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
    "fixture": -1, "stub": -1, "spec": -1, "dummy": -1,
    "__test__": -2, "__mock__": -2, "__fixtures__": -2,
    "sandbox": -1, "development": -1,
}

# Known library markers — if source URL contains these, dampen scores
_LIBRARY_MARKERS = (
    "jquery", "react-dom", "angular", "vue.js", "lodash", "underscore",
    "moment.js", "d3.js", "bootstrap", "polyfill", "vendor",
    "node_modules", "cdn.jsdelivr", "cdnjs.cloudflare", "unpkg.com",
    "googleapis.com/ajax", "fbcdn.net", "twimg.com",
)


def _is_library_source(source_url: str) -> bool:
    """Check if source URL likely points to a library/vendor file."""
    url_lower = source_url.lower()
    return any(marker in url_lower for marker in _LIBRARY_MARKERS)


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

    # Source URL-based dampening — findings from test/spec files are less critical
    src = finding.source_url.lower()
    if any(marker in src for marker in (
        "test", "spec", "mock", "__test__", "fixture", "example",
        "demo", "sample", "e2e", "cypress",
    )):
        score -= 2

    # Library source dampening — vendor/library code findings are less actionable
    if _is_library_source(finding.source_url):
        score -= 3

    # Value-length penalty — very short matched values are likely noise
    clean_value = finding.value.split("]", 1)[-1].strip() if "]" in finding.value else finding.value
    if len(clean_value) < 6:
        score -= 1

    # Entropy-based quality — low entropy secret values are probably not real
    if finding.category == FindingCategory.SECRET and len(clean_value) >= 10:
        ent = shannon_entropy(clean_value)
        if ent < 3.0:
            score -= 2
        elif ent < 3.5:
            score -= 1

    # Apply minimum floor for critical categories
    min_floor = _CATEGORY_MIN_SCORE.get(finding.category, 1)
    score = max(score, min_floor)

    # Clamp to 1-10
    score = max(1, min(10, score))

    finding.risk_score = score
    finding.risk_label = RiskLevel.from_score(score)
    return finding


def _cross_reference_boost(findings: list[Finding]) -> list[Finding]:
    """Boost findings that appear near related findings from other detectors.

    E.g., if a secret is found near an admin endpoint, both are boosted.
    """
    # Group findings by source file and approximate location
    by_source: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_source[f.source_url].append(f)

    # Cross-reference categories that boost each other
    _BOOST_PAIRS = {
        (FindingCategory.SECRET, FindingCategory.ADMIN): 1,
        (FindingCategory.SECRET, FindingCategory.AUTH): 1,
        (FindingCategory.AUTH, FindingCategory.ADMIN): 1,
        (FindingCategory.SINK, FindingCategory.AUTH): 1,
        (FindingCategory.SECRET, FindingCategory.ENDPOINT): 1,
        (FindingCategory.DEBUG, FindingCategory.SECRET): 1,
    }

    for source_url, file_findings in by_source.items():
        categories_present = {f.category for f in file_findings}

        for f in file_findings:
            for (cat_a, cat_b), boost in _BOOST_PAIRS.items():
                if f.category == cat_a and cat_b in categories_present:
                    f.risk_score = min(10, f.risk_score + boost)
                    f.risk_label = RiskLevel.from_score(f.risk_score)
                elif f.category == cat_b and cat_a in categories_present:
                    f.risk_score = min(10, f.risk_score + boost)
                    f.risk_label = RiskLevel.from_score(f.risk_score)

    return findings


def score_findings(findings: list[Finding]) -> list[Finding]:
    """Score all findings, apply cross-reference boosting, and sort by risk."""
    # Phase 1: Individual scoring
    scored = [score_finding(f) for f in findings]

    # Phase 2: Cross-reference boosting
    scored = _cross_reference_boost(scored)

    # Sort by risk (highest first)
    scored.sort(key=lambda f: (-f.risk_score, f.category.value))
    return scored
