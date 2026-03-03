"""FastAPI local dashboard — bound to 127.0.0.1 only."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from jsintel.dashboard.routes import router
from jsintel.db.database import init_db

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

_DASHBOARD_DIR = Path(__file__).parent

# Optional API key auth (set JSINTEL_API_KEY env var to enable)
_API_KEY = os.environ.get("JSINTEL_API_KEY", "").strip()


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


# ---------------------------------------------------------------------------
# API Key Authentication Middleware (optional)
# ---------------------------------------------------------------------------

if _API_KEY:
    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        """Simple API key authentication.

        Enabled only when JSINTEL_API_KEY env var is set.
        Check: query param ?key=..., header X-API-Key, or cookie jsintel_key.
        """
        # Skip auth for static files and login page
        path = request.url.path
        if path.startswith("/static") or path == "/login":
            return await call_next(request)

        # Check for API key in multiple locations
        key = (
            request.query_params.get("key")
            or request.headers.get("X-API-Key")
            or request.cookies.get("jsintel_key")
        )

        if key != _API_KEY:
            if path.startswith("/api"):
                return JSONResponse(
                    {"error": "Unauthorized — provide API key via X-API-Key header or ?key= param"},
                    status_code=401,
                )
            # For HTML pages, redirect to a simple login
            return HTMLResponse(
                _login_page(),
                status_code=401,
            )

        return await call_next(request)

    @app.post("/login")
    async def do_login(request: Request):
        """Handle login form submission."""
        form = await request.form()
        key = form.get("key", "")
        if key == _API_KEY:
            response = HTMLResponse('<script>window.location="/";</script>')
            response.set_cookie("jsintel_key", key, httponly=True, samesite="strict")
            return response
        return HTMLResponse(_login_page(error="Invalid API key"), status_code=401)


def _login_page(error: str = "") -> str:
    """Generate a simple login page."""
    error_html = f'<p style="color:#ef4444;margin-top:8px">{error}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html><head><title>JSIntel — Login</title>
<style>
body {{ background:#080c14; color:#e8edf5; font-family:system-ui; display:flex;
       justify-content:center; align-items:center; min-height:100vh; margin:0; }}
.card {{ background:#141c2b; padding:32px; border-radius:12px; border:1px solid rgba(255,255,255,0.06);
         max-width:400px; width:100%; }}
h2 {{ margin:0 0 8px; color:#00d4ff; }}
p.sub {{ color:#8b9ab5; font-size:14px; margin:0 0 20px; }}
input {{ width:100%; padding:10px 14px; background:#0c1219; border:1px solid rgba(255,255,255,0.1);
         border-radius:8px; color:#e8edf5; font-size:14px; margin-bottom:12px; box-sizing:border-box; }}
button {{ width:100%; padding:10px; background:#00d4ff; color:#080c14; border:none; border-radius:8px;
          font-weight:700; cursor:pointer; font-size:14px; }}
button:hover {{ opacity:0.9; }}
</style></head><body>
<div class="card">
<h2>🔐 JSIntel</h2>
<p class="sub">Dashboard is protected. Enter API key to continue.</p>
<form method="post" action="/login">
<input type="password" name="key" placeholder="API Key" autofocus required>
<button type="submit">Unlock Dashboard</button>
</form>{error_html}
</div></body></html>"""


# ---------------------------------------------------------------------------
# Rate Limiting (basic in-memory)
# ---------------------------------------------------------------------------

class _RateLimiter:
    """Simple in-memory rate limiter for API endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self._requests: dict[str, list[float]] = {}

    def is_allowed(self, client_ip: str) -> bool:
        import time
        now = time.time()
        if client_ip not in self._requests:
            self._requests[client_ip] = []

        # Clean old entries
        self._requests[client_ip] = [
            t for t in self._requests[client_ip]
            if now - t < self.window
        ]

        if len(self._requests[client_ip]) >= self.max_requests:
            return False

        self._requests[client_ip].append(now)
        return True


_rate_limiter = _RateLimiter(max_requests=30, window_seconds=60)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    """Rate limit API endpoints to prevent abuse."""
    if request.url.path.startswith("/api"):
        client_ip = request.client.host if request.client else "unknown"
        if not _rate_limiter.is_allowed(client_ip):
            return JSONResponse(
                {"error": "Rate limit exceeded. Try again later."},
                status_code=429,
            )
    return await call_next(request)


# ---------------------------------------------------------------------------
# Static files and templates
# ---------------------------------------------------------------------------

app.mount(
    "/static",
    StaticFiles(directory=str(_DASHBOARD_DIR / "static")),
    name="static",
)

templates = Jinja2Templates(
    directory=str(_DASHBOARD_DIR / "templates"),
    autoescape=True,  # Explicitly enable autoescaping for XSS protection
)

# Include API routes
app.include_router(router)


# ---------------------------------------------------------------------------
# HTML page routes
# ---------------------------------------------------------------------------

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


@app.get("/compare/{scan_a}/{scan_b}", response_class=HTMLResponse)
async def compare_page(request: Request, scan_a: str, scan_b: str):
    """Scan comparison page."""
    from jsintel.db.queries import get_scan

    scan_obj_a = get_scan(scan_a)
    scan_obj_b = get_scan(scan_b)

    if not scan_obj_a or not scan_obj_b:
        return HTMLResponse("<h1>One or both scans not found</h1>", status_code=404)

    return templates.TemplateResponse(
        "compare.html",
        {
            "request": request,
            "scan_a": scan_obj_a,
            "scan_b": scan_obj_b,
        },
    )
