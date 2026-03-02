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
    background_tasks.add_task(_run_scan_task, urls)
    return {"status": "started", "url_count": len(urls)}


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

    background_tasks.add_task(_run_scan_task, urls)
    return {
        "status": "started",
        "url_count": len(urls),
        "filename": file.filename,
    }


# ---------------------------------------------------------------------------
# Export — download findings as JSON or CSV
# ---------------------------------------------------------------------------

@router.get("/export/{format}")
async def api_export(
    format: str,
    scan_id: Optional[str] = Query(None),
    min_risk: int = Query(1),
):
    """Download findings as JSON or CSV file."""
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
    else:
        data = [f.model_dump(mode="json") for f in active]
        json_bytes = json.dumps(data, indent=2).encode("utf-8")
        return StreamingResponse(
            io.BytesIO(json_bytes),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=jsintel_findings.json"},
        )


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
