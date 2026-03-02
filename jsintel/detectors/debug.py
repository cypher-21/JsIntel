"""Debug flags, staging URLs, source maps, and environment leak detection."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_DEBUG_PATTERNS: list[tuple[re.Pattern, str, int, str]] = [
    # Debug mode flags
    (re.compile(r"""\bdebug\s*[:=]\s*(?:true|1|["'`]true["'`])""", re.I),
     "Debug Mode Enabled", 7, "Debug mode active — may expose verbose errors or dev tools"),

    (re.compile(r"""\bDEBUG\s*[:=]\s*(?:true|1)""", re.ASCII),
     "DEBUG flag", 7, "DEBUG constant set — check for dev-only code paths"),

    (re.compile(r"""\bverbose\s*[:=]\s*true""", re.I),
     "Verbose Mode", 5, "Verbose flag — may leak detailed error info"),

    (re.compile(r"""\btest_?mode\s*[:=]\s*true""", re.I),
     "Test Mode", 6, "Test mode — may bypass validations or payment"),

    (re.compile(r"""\bdevelopment\s*[:=]\s*true""", re.I),
     "Development Mode", 6, "Dev mode flag — check for relaxed security"),

    # Source maps
    (re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", re.ASCII),
     "Source Map Reference", 6, "Source map available — download to recover original source"),

    (re.compile(r"""["'`]([^"'`\s]+\.map)["'`]""", re.ASCII),
     "Source Map File", 5, "Source map file reference — try to access it"),

    # Environment / .env references
    (re.compile(r"""\bprocess\.env\.(\w+)""", re.ASCII),
     "Environment Variable", 5, "process.env reference — check what env vars are expected"),

    (re.compile(r"""["'`]\.env(?:\.local|\.dev|\.staging|\.prod)?["'`]""", re.I),
     ".env File Reference", 7, ".env file ref — try to access .env on the server"),

    # Staging / internal URLs
    (re.compile(
        r"""["'`](https?://(?:[a-z0-9-]+\.)*(?:staging|stage|stg|dev|test|"""
        r"""sandbox|internal|preprod|uat|qa|beta|canary|preview)\.[a-z0-9.-]+[^\s"'`]*)["'`]""",
        re.IGNORECASE,
    ),
     "Staging/Dev URL", 7, "Staging/dev URL — likely has weaker auth, test access"),

    # Localhost / local IP
    (re.compile(
        r"""["'`](https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|"""
        r"""192\.168\.\d+\.\d+)(?::\d+)?[^\s"'`]*)["'`]""",
        re.IGNORECASE,
    ),
     "Local/Internal URL", 6, "Localhost/internal IP — SSRF vector or dev environment leak"),

    # Console.log with sensitive data
    (re.compile(
        r"""\bconsole\.(?:log|debug|info|warn)\s*\(\s*(?:.*(?:token|key|secret|password|auth))""",
        re.IGNORECASE,
    ),
     "Console Logging Sensitive Data", 5,
     "Console log may leak sensitive data — check browser console"),

    # TODO / FIXME / HACK comments
    (re.compile(r"//\s*(?:TODO|FIXME|HACK|XXX|BUG|SECURITY|VULN)[:\s].*", re.I),
     "Developer Comment", 4, "Dev comment — may reveal known issues or incomplete security"),
]


class DebugDetector(BaseDetector):
    """Detects debug flags, staging URLs, source maps, and dev environment leaks."""

    name = "debug"
    category = "debug_info"
    base_risk = 5

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, label, risk, suggestion in _DEBUG_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(1) if match.lastindex else match.group(0)
                value = value.strip()[:80]
                line_num = self._find_line_number(content, match.start())
                key = f"{label}:{line_num}"
                if key in seen:
                    continue
                seen.add(key)

                # Determine category
                category = FindingCategory.DEBUG
                if "URL" in label or "Local" in label:
                    category = FindingCategory.INTERNAL_URL

                findings.append(Finding(
                    category=category,
                    detector=self.name,
                    value=f"[{label}] {value}",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        return findings
