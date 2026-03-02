"""CRUD operations for scans, JS files, and findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from jsintel.core.models import (
    Finding,
    FindingCategory,
    JsFile,
    RiskLevel,
    Scan,
    ScanStatus,
)
from jsintel.db.database import get_connection, init_db


# ---------------------------------------------------------------------------
# Initialization helper
# ---------------------------------------------------------------------------

def ensure_db(db_path: Path | None = None) -> None:
    """Ensure the database and schema exist."""
    init_db(db_path)


# ---------------------------------------------------------------------------
# Scan CRUD
# ---------------------------------------------------------------------------

def insert_scan(scan: Scan, db_path: Path | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """INSERT INTO scans
               (id, status, urls, total_urls, processed_urls,
                finding_count, error_message, created_at, completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan.id, scan.status.value, json.dumps(scan.urls),
                scan.total_urls, scan.processed_urls, scan.finding_count,
                scan.error_message, scan.created_at, scan.completed_at,
            ),
        )


def update_scan_status(
    scan_id: str,
    status: ScanStatus,
    processed_urls: int | None = None,
    finding_count: int | None = None,
    error_message: str | None = None,
    completed_at: str | None = None,
    db_path: Path | None = None,
) -> None:
    with get_connection(db_path) as conn:
        updates = ["status = ?"]
        params: list = [status.value]
        if processed_urls is not None:
            updates.append("processed_urls = ?")
            params.append(processed_urls)
        if finding_count is not None:
            updates.append("finding_count = ?")
            params.append(finding_count)
        if error_message is not None:
            updates.append("error_message = ?")
            params.append(error_message)
        if completed_at is not None:
            updates.append("completed_at = ?")
            params.append(completed_at)
        params.append(scan_id)
        conn.execute(
            f"UPDATE scans SET {', '.join(updates)} WHERE id = ?", params
        )


def get_scan(scan_id: str, db_path: Path | None = None) -> Optional[Scan]:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        return Scan(
            id=row["id"],
            status=ScanStatus(row["status"]),
            urls=json.loads(row["urls"]),
            total_urls=row["total_urls"],
            processed_urls=row["processed_urls"],
            finding_count=row["finding_count"],
            error_message=row["error_message"],
            created_at=row["created_at"],
            completed_at=row["completed_at"],
        )


def get_all_scans(db_path: Path | None = None) -> list[Scan]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC"
        ).fetchall()
        scans = []
        for row in rows:
            scans.append(Scan(
                id=row["id"],
                status=ScanStatus(row["status"]),
                urls=json.loads(row["urls"]),
                total_urls=row["total_urls"],
                processed_urls=row["processed_urls"],
                finding_count=row["finding_count"],
                error_message=row["error_message"],
                created_at=row["created_at"],
                completed_at=row["completed_at"],
            ))
        return scans


# ---------------------------------------------------------------------------
# JS File CRUD
# ---------------------------------------------------------------------------

def insert_js_file(js_file: JsFile, db_path: Path | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """INSERT INTO js_files
               (id, url, raw_content, normalized_content, size,
                content_hash, scan_id, downloaded_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                js_file.id, js_file.url, js_file.raw_content,
                js_file.normalized_content, js_file.size,
                js_file.content_hash, js_file.scan_id, js_file.downloaded_at,
            ),
        )


def get_js_files_for_scan(
    scan_id: str, db_path: Path | None = None
) -> list[JsFile]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM js_files WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        return [
            JsFile(
                id=row["id"],
                url=row["url"],
                raw_content=row["raw_content"],
                normalized_content=row["normalized_content"],
                size=row["size"],
                content_hash=row["content_hash"],
                scan_id=row["scan_id"],
                downloaded_at=row["downloaded_at"],
            )
            for row in rows
        ]


def get_known_hashes(db_path: Path | None = None) -> dict[str, str]:
    """Return {url: content_hash} for all stored JS files."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT url, content_hash FROM js_files"
        ).fetchall()
        return {row["url"]: row["content_hash"] for row in rows}


# ---------------------------------------------------------------------------
# Finding CRUD
# ---------------------------------------------------------------------------

def insert_finding(finding: Finding, db_path: Path | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """INSERT INTO findings
               (id, category, detector, value, context, line_number,
                source_url, risk_score, risk_label, suggestion,
                is_duplicate, scan_id, js_file_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.id, finding.category.value, finding.detector,
                finding.value, finding.context, finding.line_number,
                finding.source_url, finding.risk_score,
                finding.risk_label.value, finding.suggestion,
                1 if finding.is_duplicate else 0,
                finding.scan_id, finding.js_file_id, finding.created_at,
            ),
        )


def insert_findings_batch(
    findings: list[Finding], db_path: Path | None = None
) -> None:
    with get_connection(db_path) as conn:
        conn.executemany(
            """INSERT INTO findings
               (id, category, detector, value, context, line_number,
                source_url, risk_score, risk_label, suggestion,
                is_duplicate, scan_id, js_file_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    f.id, f.category.value, f.detector, f.value, f.context,
                    f.line_number, f.source_url, f.risk_score,
                    f.risk_label.value, f.suggestion,
                    1 if f.is_duplicate else 0,
                    f.scan_id, f.js_file_id, f.created_at,
                )
                for f in findings
            ],
        )


def get_findings(
    scan_id: str | None = None,
    category: str | None = None,
    min_risk: int = 1,
    include_duplicates: bool = False,
    limit: int = 500,
    offset: int = 0,
    db_path: Path | None = None,
) -> list[Finding]:
    conditions = []
    params: list = []
    if scan_id:
        conditions.append("scan_id = ?")
        params.append(scan_id)
    if category:
        conditions.append("category = ?")
        params.append(category)
    if min_risk > 1:
        conditions.append("risk_score >= ?")
        params.append(min_risk)
    if not include_duplicates:
        conditions.append("is_duplicate = 0")

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    params.extend([limit, offset])

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""SELECT * FROM findings {where}
                ORDER BY risk_score DESC, created_at DESC
                LIMIT ? OFFSET ?""",
            params,
        ).fetchall()
        return [_row_to_finding(row) for row in rows]


def get_finding_by_id(
    finding_id: str, db_path: Path | None = None
) -> Optional[Finding]:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        if not row:
            return None
        return _row_to_finding(row)


def get_stats(db_path: Path | None = None) -> dict:
    """Get aggregate statistics for the dashboard."""
    with get_connection(db_path) as conn:
        total_scans = conn.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]
        total_findings = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE is_duplicate = 0"
        ).fetchone()[0]
        total_js_files = conn.execute(
            "SELECT COUNT(*) FROM js_files"
        ).fetchone()[0]

        # Findings by category
        cat_rows = conn.execute(
            """SELECT category, COUNT(*) as cnt
               FROM findings WHERE is_duplicate = 0
               GROUP BY category ORDER BY cnt DESC"""
        ).fetchall()

        # Findings by risk
        risk_rows = conn.execute(
            """SELECT risk_label, COUNT(*) as cnt
               FROM findings WHERE is_duplicate = 0
               GROUP BY risk_label ORDER BY cnt DESC"""
        ).fetchall()

        # Recent scans
        recent = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT 5"
        ).fetchall()

        return {
            "total_scans": total_scans,
            "total_findings": total_findings,
            "total_js_files": total_js_files,
            "by_category": {row["category"]: row["cnt"] for row in cat_rows},
            "by_risk": {row["risk_label"]: row["cnt"] for row in risk_rows},
            "recent_scans": [
                {
                    "id": r["id"],
                    "status": r["status"],
                    "total_urls": r["total_urls"],
                    "finding_count": r["finding_count"],
                    "created_at": r["created_at"],
                }
                for r in recent
            ],
        }


def delete_scan(scan_id: str, db_path: Path | None = None) -> None:
    """Delete a scan and all its associated JS files and findings."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM js_files WHERE scan_id = ?", (scan_id,))
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


def clear_all(db_path: Path | None = None) -> None:
    """Delete all data (scans, files, findings)."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM findings")
        conn.execute("DELETE FROM js_files")
        conn.execute("DELETE FROM scans")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _row_to_finding(row) -> Finding:
    return Finding(
        id=row["id"],
        category=FindingCategory(row["category"]),
        detector=row["detector"],
        value=row["value"],
        context=row["context"],
        line_number=row["line_number"],
        source_url=row["source_url"],
        risk_score=row["risk_score"],
        risk_label=RiskLevel(row["risk_label"]),
        suggestion=row["suggestion"],
        is_duplicate=bool(row["is_duplicate"]),
        scan_id=row["scan_id"],
        js_file_id=row["js_file_id"],
        created_at=row["created_at"],
    )
