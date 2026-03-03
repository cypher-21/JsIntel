"""Dashboard API routes — JSON endpoints for AJAX, file upload, export."""

from __future__ import annotations

import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Query, UploadFile, File
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel

from jsintel.core.scanner import Scanner
from jsintel.db.queries import (
    clear_all,
    delete_scan,
    get_all_scans,
    get_findings,
    get_scan,
    get_stats,
)
from jsintel.utils.validation import validate_scan_urls
from jsintel.utils.sarif import findings_to_sarif
from jsintel.utils.report import generate_markdown_report, finding_to_markdown

router = APIRouter(prefix="/api", tags=["api"])


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

@router.get("/stats")
async def api_stats():
    """Return aggregate statistics."""
    return get_stats()


# ---------------------------------------------------------------------------
# Findings with search + filters
# ---------------------------------------------------------------------------

@router.get("/findings")
async def api_findings(
    scan_id: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    min_risk: int = Query(1),
    search: Optional[str] = Query(None),
    limit: int = Query(200),
    offset: int = Query(0),
):
    """Return findings with optional filters and search."""
    results = get_findings(
        scan_id=scan_id,
        category=category,
        min_risk=min_risk,
        limit=limit,
        offset=offset,
    )

    # Client-side search filtering (search in value, context, suggestion, source_url)
    if search:
        search_lower = search.lower()
        results = [
            f for f in results
            if search_lower in f.value.lower()
            or search_lower in f.context.lower()
            or search_lower in f.suggestion.lower()
            or search_lower in f.source_url.lower()
        ]

    return [f.model_dump(mode="json") for f in results]


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

@router.get("/scans")
async def api_scans():
    """Return all scans."""
    scans = get_all_scans()
    return [s.model_dump(mode="json") for s in scans]


@router.get("/scans/{scan_id}")
async def api_scan_detail(scan_id: str):
    """Return scan detail with status."""
    scan = get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)
    return scan.model_dump(mode="json")


# ---------------------------------------------------------------------------
# Trigger scan — URL list or TXT file upload
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    urls: list[str]


async def _run_scan_task(urls: list[str]):
    """Background scan task — handles large URL lists in chunks."""
    scanner = Scanner()
    # Process in chunks of 100 for memory efficiency on large lists
    CHUNK_SIZE = 100
    if len(urls) <= CHUNK_SIZE:
        await scanner.run_scan(urls)
    else:
        for i in range(0, len(urls), CHUNK_SIZE):
            chunk = urls[i:i + CHUNK_SIZE]
            await scanner.run_scan(chunk)


@router.post("/scans")
async def api_trigger_scan(
    req: ScanRequest,
    background_tasks: BackgroundTasks,
):
    """Trigger a new scan from URL list."""
    if not req.urls:
        return {"error": "No URLs provided"}

    # Deduplicate
    urls = list(dict.fromkeys(req.urls))

    # Validate URLs (SSRF protection)
    valid_urls, errors = validate_scan_urls(urls)
    if not valid_urls:
        return JSONResponse(
            {"error": "No valid URLs after validation", "validation_errors": errors},
            status_code=400,
        )

    background_tasks.add_task(_run_scan_task, valid_urls)
    return {
        "status": "started",
        "url_count": len(valid_urls),
        "skipped": len(errors),
        "validation_errors": errors[:10] if errors else [],
    }


@router.post("/scans/upload")
async def api_upload_scan(
    file: UploadFile = File(...),
    background_tasks: BackgroundTasks = None,
):
    """Upload a TXT file containing URLs (one per line).

    Handles large files (3000+ URLs) by chunking.
    """
    # Read file content
    content = await file.read()
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        text = content.decode("latin-1")

    # Parse URLs — one per line, skip comments and empty lines
    urls = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            # Basic URL validation
            if line.startswith("http://") or line.startswith("https://"):
                urls.append(line)
            elif line.startswith("//"):
                urls.append("https:" + line)

    # Deduplicate
    urls = list(dict.fromkeys(urls))

    if not urls:
        return JSONResponse(
            {"error": "No valid URLs found in file. Each line should be an http:// or https:// URL."},
            status_code=400,
        )

    # Validate URLs (SSRF protection)
    valid_urls, errors = validate_scan_urls(urls)
    if not valid_urls:
        return JSONResponse(
            {"error": "No valid URLs after validation", "validation_errors": errors},
            status_code=400,
        )

    background_tasks.add_task(_run_scan_task, valid_urls)
    return {
        "status": "started",
        "url_count": len(valid_urls),
        "skipped": len(errors),
        "filename": file.filename,
    }


# ---------------------------------------------------------------------------
# Export — download findings as JSON, CSV, SARIF, or Markdown
# ---------------------------------------------------------------------------

@router.get("/export/{format}")
async def api_export(
    format: str,
    scan_id: Optional[str] = Query(None),
    min_risk: int = Query(1),
):
    """Download findings as JSON, CSV, SARIF, or Markdown file."""
    results = get_findings(scan_id=scan_id, min_risk=min_risk, limit=10000)
    active = [f for f in results if not f.is_duplicate]

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "risk_score", "risk_label", "category", "value",
            "source_url", "line_number", "suggestion", "detector", "context",
        ])
        for f in active:
            writer.writerow([
                f.risk_score, f.risk_label.value, f.category.value, f.value,
                f.source_url, f.line_number, f.suggestion, f.detector,
                f.context[:200],
            ])
        csv_bytes = output.getvalue().encode("utf-8")
        return StreamingResponse(
            io.BytesIO(csv_bytes),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=jsintel_findings.csv"},
        )

    elif format == "sarif":
        sarif_data = findings_to_sarif(active)
        sarif_bytes = json.dumps(sarif_data, indent=2).encode("utf-8")
        return StreamingResponse(
            io.BytesIO(sarif_bytes),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=jsintel_findings.sarif"},
        )

    elif format == "markdown" or format == "md":
        scan = get_scan(scan_id) if scan_id else None
        if not scan:
            # Create a minimal scan object for report generation
            from jsintel.core.models import Scan
            scan = Scan(urls=[], total_urls=0)
            scan.id = scan_id or "unknown"

        md_content = generate_markdown_report(scan, active)
        md_bytes = md_content.encode("utf-8")
        return StreamingResponse(
            io.BytesIO(md_bytes),
            media_type="text/markdown",
            headers={"Content-Disposition": "attachment; filename=jsintel_report.md"},
        )

    else:
        data = [f.model_dump(mode="json") for f in active]
        json_bytes = json.dumps(data, indent=2).encode("utf-8")
        return StreamingResponse(
            io.BytesIO(json_bytes),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=jsintel_findings.json"},
        )


# ---------------------------------------------------------------------------
# Finding Markdown export (single finding)
# ---------------------------------------------------------------------------

@router.get("/findings/{finding_id}/markdown")
async def api_finding_markdown(finding_id: str):
    """Get a single finding as Markdown for clipboard copy."""
    from jsintel.db.queries import get_finding_by_id
    finding = get_finding_by_id(finding_id)
    if not finding:
        return JSONResponse({"error": "Finding not found"}, status_code=404)
    md = finding_to_markdown(finding)
    return {"markdown": md}


# ---------------------------------------------------------------------------
# Scan Comparison
# ---------------------------------------------------------------------------

@router.get("/compare/{scan_a}/{scan_b}")
async def api_compare_scans(scan_a: str, scan_b: str):
    """Compare two scans and return new, fixed, and persistent findings."""
    findings_a = get_findings(scan_id=scan_a, limit=5000)
    findings_b = get_findings(scan_id=scan_b, limit=5000)

    if not findings_a and not findings_b:
        return JSONResponse({"error": "No findings found for either scan"}, status_code=404)

    # Create signature for matching (category + value + source filename)
    def _sig(f):
        src = f.source_url.split("/")[-1] if f.source_url else ""
        return f"{f.category.value}:{f.value}:{src}"

    sigs_a = {_sig(f) for f in findings_a if not f.is_duplicate}
    sigs_b = {_sig(f) for f in findings_b if not f.is_duplicate}

    new_sigs = sigs_b - sigs_a
    fixed_sigs = sigs_a - sigs_b
    persistent_sigs = sigs_a & sigs_b

    new_findings = [f.model_dump(mode="json") for f in findings_b
                    if not f.is_duplicate and _sig(f) in new_sigs]
    fixed_findings = [f.model_dump(mode="json") for f in findings_a
                      if not f.is_duplicate and _sig(f) in fixed_sigs]

    return {
        "scan_a": scan_a,
        "scan_b": scan_b,
        "summary": {
            "new": len(new_sigs),
            "fixed": len(fixed_sigs),
            "persistent": len(persistent_sigs),
        },
        "new_findings": new_findings[:100],
        "fixed_findings": fixed_findings[:100],
    }


# ---------------------------------------------------------------------------
# Delete scan / Clear all data
# ---------------------------------------------------------------------------

@router.delete("/scans/{scan_id}")
async def api_delete_scan(scan_id: str):
    """Delete a scan and all its associated data."""
    scan = get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)
    delete_scan(scan_id)
    return {"status": "deleted", "scan_id": scan_id}


@router.post("/clear")
async def api_clear_all():
    """Delete all stored data."""
    clear_all()
    return {"status": "cleared"}
