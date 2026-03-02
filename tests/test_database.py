"""Tests for the database layer."""

from __future__ import annotations

from jsintel.core.models import (
    Finding,
    FindingCategory,
    JsFile,
    RiskLevel,
    Scan,
    ScanStatus,
)
from jsintel.db.queries import (
    clear_all,
    get_all_scans,
    get_finding_by_id,
    get_findings,
    get_scan,
    get_stats,
    insert_finding,
    insert_js_file,
    insert_scan,
    update_scan_status,
)


class TestDatabase:
    def test_insert_and_get_scan(self, tmp_db):
        scan = Scan(urls=["https://example.com/app.js"], total_urls=1)
        insert_scan(scan, tmp_db)

        result = get_scan(scan.id, tmp_db)
        assert result is not None
        assert result.id == scan.id
        assert result.total_urls == 1

    def test_update_scan_status(self, tmp_db):
        scan = Scan(total_urls=1)
        insert_scan(scan, tmp_db)

        update_scan_status(scan.id, ScanStatus.COMPLETED, finding_count=5, db_path=tmp_db)
        result = get_scan(scan.id, tmp_db)
        assert result.status == ScanStatus.COMPLETED
        assert result.finding_count == 5

    def test_insert_and_get_finding(self, tmp_db):
        scan = Scan()
        insert_scan(scan, tmp_db)

        finding = Finding(
            category=FindingCategory.SECRET,
            detector="secrets",
            value="AKIA1234567890ABCDEF",
            risk_score=10,
            risk_label=RiskLevel.CRITICAL,
            scan_id=scan.id,
        )
        insert_finding(finding, tmp_db)

        result = get_finding_by_id(finding.id, tmp_db)
        assert result is not None
        assert result.value == "AKIA1234567890ABCDEF"
        assert result.risk_score == 10

    def test_get_findings_with_filters(self, tmp_db):
        scan = Scan()
        insert_scan(scan, tmp_db)

        for i, cat in enumerate([FindingCategory.SECRET, FindingCategory.ENDPOINT]):
            insert_finding(
                Finding(
                    category=cat, detector="test", value=f"val_{i}",
                    risk_score=8 if cat == FindingCategory.SECRET else 3,
                    risk_label=RiskLevel.HIGH if cat == FindingCategory.SECRET else RiskLevel.LOW,
                    scan_id=scan.id,
                ),
                tmp_db,
            )

        secrets = get_findings(category="secret", db_path=tmp_db)
        assert len(secrets) == 1
        assert secrets[0].category == FindingCategory.SECRET

        high_risk = get_findings(min_risk=7, db_path=tmp_db)
        assert all(f.risk_score >= 7 for f in high_risk)

    def test_insert_js_file(self, tmp_db):
        scan = Scan()
        insert_scan(scan, tmp_db)

        js_file = JsFile(
            url="https://example.com/app.js",
            raw_content="var x = 1;",
            size=10,
            scan_id=scan.id,
        )
        js_file.compute_hash()
        insert_js_file(js_file, tmp_db)

    def test_get_stats(self, tmp_db):
        stats = get_stats(tmp_db)
        assert "total_scans" in stats
        assert "total_findings" in stats
        assert "by_category" in stats

    def test_clear_all(self, tmp_db):
        scan = Scan()
        insert_scan(scan, tmp_db)
        insert_finding(
            Finding(
                category=FindingCategory.ENDPOINT, detector="test",
                value="test", scan_id=scan.id,
            ),
            tmp_db,
        )

        clear_all(tmp_db)
        assert len(get_all_scans(tmp_db)) == 0
        assert len(get_findings(db_path=tmp_db)) == 0
