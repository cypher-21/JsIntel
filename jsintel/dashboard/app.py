"""FastAPI local dashboard — bound to 127.0.0.1 only."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from jsintel.dashboard.routes import router
from jsintel.db.database import init_db

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

_DASHBOARD_DIR = Path(__file__).parent


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ensure database exists on startup."""
    init_db()
    yield


app = FastAPI(
    title="JSIntel Dashboard",
    description="Local JavaScript Intelligence Dashboard",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)

# Static files and templates
app.mount(
    "/static",
    StaticFiles(directory=str(_DASHBOARD_DIR / "static")),
    name="static",
)

templates = Jinja2Templates(directory=str(_DASHBOARD_DIR / "templates"))

# Include API routes
app.include_router(router)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Main dashboard page."""
    from jsintel.db.queries import get_all_scans, get_stats

    stats = get_stats()
    scans = get_all_scans()
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "stats": stats, "scans": scans},
    )


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: str):
    """Scan detail page."""
    from jsintel.db.queries import get_findings, get_scan, get_js_files_for_scan

    scan = get_scan(scan_id)
    if not scan:
        return HTMLResponse("<h1>Scan not found</h1>", status_code=404)

    scan_findings = get_findings(scan_id=scan_id, limit=1000)
    js_files = get_js_files_for_scan(scan_id)

    # Build stats for this scan
    risk_counts = {}
    cat_counts = {}
    source_groups: dict[str, dict] = {}

    for f in scan_findings:
        if not f.is_duplicate:
            risk_counts[f.risk_label.value] = risk_counts.get(f.risk_label.value, 0) + 1
            cat_counts[f.category.value] = cat_counts.get(f.category.value, 0) + 1

            # Group by source file for attack surface view
            src = f.source_url or "Unknown"
            if src not in source_groups:
                source_groups[src] = {
                    "url": src,
                    "count": 0,
                    "critical": 0,
                    "high": 0,
                    "categories": set(),
                }
            source_groups[src]["count"] += 1
            if f.risk_label.value == "critical":
                source_groups[src]["critical"] += 1
            elif f.risk_label.value == "high":
                source_groups[src]["high"] += 1
            source_groups[src]["categories"].add(f.category.value)

    # Convert sets to sorted lists for template
    for group in source_groups.values():
        group["categories"] = sorted(group["categories"])

    # Sort by risk (critical+high count desc)
    sorted_sources = sorted(
        source_groups.values(),
        key=lambda g: (g["critical"] + g["high"], g["count"]),
        reverse=True,
    )

    return templates.TemplateResponse(
        "scan.html",
        {
            "request": request,
            "scan": scan,
            "findings": scan_findings,
            "js_files": js_files,
            "risk_counts": risk_counts,
            "cat_counts": cat_counts,
            "source_groups": sorted_sources,
        },
    )


@app.get("/finding/{finding_id}", response_class=HTMLResponse)
async def finding_detail(request: Request, finding_id: str):
    """Finding detail page with code context."""
    from jsintel.db.queries import get_finding_by_id

    finding = get_finding_by_id(finding_id)
    if not finding:
        return HTMLResponse("<h1>Finding not found</h1>", status_code=404)

    return templates.TemplateResponse(
        "finding.html",
        {"request": request, "finding": finding},
    )
