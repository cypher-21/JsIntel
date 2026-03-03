"""API endpoint and URL extraction detector."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# Full URLs (http/https)
_URL_PATTERN = re.compile(
    r"""(?:["'`])"""
    r"""(https?://[^\s"'`<>{}|\\\^~\[\]]+)"""
    r"""(?:["'`])""",
    re.IGNORECASE,
)

# Relative API paths
_API_PATH_PATTERN = re.compile(
    r"""(?:["'`])"""
    r"""(/(?:api|v[0-9]|rest|graphql|internal|admin|auth|oauth|users?|accounts?|"""
    r"""dashboard|config|settings|webhook|upload|download|export|import|batch|"""
    r"""search|query|data|proxy|redirect|callback|token|session|login|logout|"""
    r"""register|signup|verify|reset|password|profile|payment|billing|order|"""
    r"""checkout|cart|inventory|notification|message|chat)"""
    r"""[^\s"'`<>{}|\\\^~\[\]]*)"""
    r"""(?:["'`])""",
    re.IGNORECASE,
)

# Route definitions (React Router, Express, etc.)
_ROUTE_PATTERN = re.compile(
    r"""(?:path|route|url|href|to|navigate|redirect|endpoint)\s*[:=]\s*"""
    r"""["'`](/[^\s"'`]+)["'`]""",
    re.IGNORECASE,
)

# fetch / axios / XMLHttpRequest calls
_FETCH_PATTERN = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\.open)\s*\(\s*"""
    r"""["'`]([^\s"'`]+)["'`]""",
    re.IGNORECASE,
)

# Swagger / OpenAPI / API documentation
_SWAGGER_PATTERN = re.compile(
    r"""["'`]([^"'`]*(?:swagger|openapi|api-docs|api/docs|graphiql|playground"""
    r"""|explorer|redoc|postman)[^"'`]*)["'`]""",
    re.IGNORECASE,
)

# S3 bucket URLs
_S3_PATTERN = re.compile(
    r"""["'`]((?:https?://)?(?:[a-z0-9.-]+\.s3[.-](?:us|eu|ap|sa|ca|me|af)-"""
    r"""[a-z]+-[0-9]\.amazonaws\.com|s3\.amazonaws\.com/[a-z0-9.-]+|[a-z0-9.-]+"""
    r"""\.s3\.amazonaws\.com)[^"'`\s]*)["'`]""",
    re.IGNORECASE,
)

# Firebase URLs
_FIREBASE_PATTERN = re.compile(
    r"""["'`](https?://[a-z0-9-]+\.(?:firebaseio\.com|firebaseapp\.com|web\.app)"""
    r"""[^"'`\s]*)["'`]""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Classifier helpers
# ---------------------------------------------------------------------------

_ADMIN_KEYWORDS = {"admin", "management", "superuser", "backoffice", "cms", "staff"}
_STAGING_KEYWORDS = {"staging", "stage", "stg", "dev", "test", "sandbox", "canary", "preprod", "uat"}
_AUTH_KEYWORDS = {"auth", "oauth", "login", "token", "session", "password", "sso", "saml", "jwt"}
_INTERNAL_KEYWORDS = {"internal", "private", "localhost", "127.0.0.1", "0.0.0.0", "10.", "192.168."}


def _classify_url(url: str) -> tuple[int, str]:
    """Return (risk_score, suggestion) based on URL content."""
    lower = url.lower()

    for kw in _ADMIN_KEYWORDS:
        if kw in lower:
            return 8, "Test for unauthorized admin access"

    for kw in _INTERNAL_KEYWORDS:
        if kw in lower:
            return 7, "Internal/private URL exposed — check if reachable"

    for kw in _STAGING_KEYWORDS:
        if kw in lower:
            return 7, "Staging/dev URL found — test for weaker auth"

    for kw in _AUTH_KEYWORDS:
        if kw in lower:
            return 6, "Auth endpoint — test for auth bypass, IDOR"

    if "/api/" in lower or lower.startswith("/v"):
        return 5, "API endpoint — test for IDOR, missing auth, rate limiting"

    return 3, "Endpoint found — check manually for interesting functionality"


def _classify_cloud(url: str) -> tuple[int, str]:
    """Classify cloud service URLs."""
    lower = url.lower()
    if "s3" in lower and "amazonaws" in lower:
        return 7, "S3 bucket — test for public listing, unauthorized write"
    if "firebase" in lower:
        return 7, "Firebase URL — test for insecure rules, public read/write"
    if any(kw in lower for kw in ("swagger", "openapi", "api-docs", "api/docs", "redoc", "postman")):
        return 8, "API documentation exposed — full API surface revealed"
    return 4, "Cloud service URL — investigate access"


class EndpointDetector(BaseDetector):
    """Extracts API endpoints, URLs, and route definitions from JS."""

    name = "endpoints"
    category = "endpoint"
    base_risk = 4

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen_values: set[str] = set()

        for pattern, label in [
            (_URL_PATTERN, "full_url"),
            (_API_PATH_PATTERN, "api_path"),
            (_ROUTE_PATTERN, "route_def"),
            (_FETCH_PATTERN, "http_call"),
            (_SWAGGER_PATTERN, "api_docs"),
            (_S3_PATTERN, "s3_bucket"),
            (_FIREBASE_PATTERN, "firebase"),
        ]:
            for match in pattern.finditer(content):
                value = match.group(1).strip()

                # Skip noise
                if len(value) < 3 or value in seen_values:
                    continue
                if self._is_noise(value):
                    continue

                seen_values.add(value)
                line_num = self._find_line_number(content, match.start())

                # Use cloud classifier for cloud URLs, else standard
                if label in ("s3_bucket", "firebase", "api_docs"):
                    risk, suggestion = _classify_cloud(value)
                else:
                    risk, suggestion = _classify_url(value)

                context = self._extract_context(content, line_num)

                findings.append(Finding(
                    category=FindingCategory.ENDPOINT,
                    detector=self.name,
                    value=value,
                    context=context,
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        return findings

    @staticmethod
    def _is_noise(value: str) -> bool:
        """Filter out common noise (CDN, static assets, data URIs, etc.)."""
        lower = value.lower()
        noise_extensions = {
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
            ".woff2", ".ttf", ".eot", ".css", ".map", ".js", ".mjs",
            ".cjs", ".ts", ".tsx", ".jsx", ".less", ".scss", ".sass",
            ".mp3", ".mp4", ".webp", ".avif", ".webm", ".pdf",
        }
        noise_domains = {
            "fonts.googleapis.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com",
            "unpkg.com", "fonts.gstatic.com", "www.w3.org",
            "schema.org", "xmlns", "mozilla.org",
            # Social/analytics SDKs
            "www.google-analytics.com", "www.googletagmanager.com",
            "connect.facebook.net", "platform.twitter.com",
            "www.google.com/recaptcha", "js.stripe.com",
            "apis.google.com", "www.gstatic.com",
            "cdn.segment.com", "cdn.optimizely.com",
            "cdn.amplitude.com", "cdn.mxpnl.com",
            # Apple/Microsoft
            "appleid.cdn-apple.com", "ajax.aspnetcdn.com",
            "ajax.googleapis.com", "code.jquery.com",
            # Build markers
            "webpack:", "//# source",
        }
        if any(lower.endswith(ext) for ext in noise_extensions):
            return True
        if any(domain in lower for domain in noise_domains):
            return True
        if lower.startswith("data:"):
            return True
        # Skip very short relative paths that are likely noise
        if value.startswith("/") and len(value) < 4:
            return True
        # Skip single-segment API paths without specificity (e.g., "/api")
        if value.startswith("/") and "/" not in value[1:]:
            return True
        # Skip webpack build artifact URLs
        if any(marker in lower for marker in (
            "webpack", "__webpack", "hot-update", "chunk.",
            "vendors~", "runtime~", "node_modules",
        )):
            return True
        # Skip common SPA framework routes that are UI paths, not APIs
        spa_routes = {"/home", "/about", "/contact", "/help", "/faq", "/terms", "/privacy"}
        path_lower = value.lower().rstrip("/")
        if path_lower in spa_routes:
            return True
        return False
