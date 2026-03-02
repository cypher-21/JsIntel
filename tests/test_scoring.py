"""Tests for the risk scoring engine."""

from __future__ import annotations

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.scoring import score_finding, score_findings


def _make_finding(**kwargs) -> Finding:
    defaults = {
        "category": FindingCategory.ENDPOINT,
        "detector": "test",
        "value": "test_value",
        "risk_score": 3,
    }
    defaults.update(kwargs)
    return Finding(**defaults)


class TestScoring:
    def test_secret_gets_high_base_risk(self):
        f = _make_finding(category=FindingCategory.SECRET, risk_score=2)
        scored = score_finding(f)
        assert scored.risk_score >= 7, "Secrets should get high risk"

    def test_admin_keyword_boosts_score(self):
        f = _make_finding(
            value="/api/admin/users",
            context="isAdmin check",
            risk_score=4,
        )
        scored = score_finding(f)
        assert scored.risk_score > 4, "Admin keyword should boost risk"

    def test_test_keyword_dampens_score(self):
        f = _make_finding(
            value="example test endpoint",
            context="this is a demo mock",
            risk_score=7,
            category=FindingCategory.ENDPOINT,
        )
        scored = score_finding(f)
        assert scored.risk_score < 7, "Test/demo keywords should dampen risk"

    def test_score_clamped_to_range(self):
        f = _make_finding(
            value="admin root superuser password delete drop",
            context="production live exec",
            risk_score=8,
            category=FindingCategory.SECRET,
        )
        scored = score_finding(f)
        assert 1 <= scored.risk_score <= 10

    def test_risk_label_calculated(self):
        f = _make_finding(
            category=FindingCategory.SECRET,
            risk_score=9,
        )
        scored = score_finding(f)
        assert scored.risk_label in (RiskLevel.CRITICAL, RiskLevel.HIGH)

    def test_score_findings_sorts(self):
        findings = [
            _make_finding(risk_score=2, category=FindingCategory.ENDPOINT),
            _make_finding(risk_score=9, category=FindingCategory.SECRET),
            _make_finding(risk_score=5, category=FindingCategory.KEYWORD),
        ]
        scored = score_findings(findings)
        assert scored[0].risk_score >= scored[-1].risk_score
