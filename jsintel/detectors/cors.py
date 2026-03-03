"""CORS misconfiguration detector — finds insecure cross-origin policies."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_CORS_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    # Access-Control-Allow-Origin: * (wildcard)
    (re.compile(
        r"""(?:Access-Control-Allow-Origin|allowOrigin|corsOrigin|allow_origin)"""
        r"""[\s:='"]+\*""",
        re.IGNORECASE,
    ), 8, "Wildcard CORS (Access-Control-Allow-Origin: *) — allows any domain to read responses"),

    # Reflected origin — origin taken from request and echoed back
    (re.compile(
        r"""(?:req|request)\.(?:headers?|get)\s*[\[(]\s*['"]origin['"]"""
        r"""[\s\S]{0,80}?(?:res|response)\.(?:set|header|setHeader)\s*\(\s*['"]Access-Control""",
        re.IGNORECASE,
    ), 9, "Origin reflection detected — response mirrors request Origin header (critical CORS bypass)"),

    # Allow-Credentials with permissive origin
    (re.compile(
        r"""Access-Control-Allow-Credentials[\s:='"]+true"""
        r"""[\s\S]{0,200}?Access-Control-Allow-Origin[\s:='"]+(?!\*)\S+""",
        re.IGNORECASE,
    ), 7, "CORS with credentials enabled — verify allowed origins are strictly controlled"),

    # cors() middleware with no config or permissive config
    (re.compile(
        r"""(?:app|router)\.use\s*\(\s*cors\s*\(\s*\)\s*\)""",
        re.IGNORECASE,
    ), 7, "CORS middleware with default (permissive) config — restrict to specific origins"),

    # cors({ origin: true }) — allows all origins
    (re.compile(
        r"""cors\s*\(\s*\{[^}]*origin\s*:\s*true""",
        re.IGNORECASE,
    ), 8, "CORS configured with origin:true — allows all origins with credentials"),

    # Dynamic origin without validation
    (re.compile(
        r"""origin\s*:\s*(?:function|(?:\([^)]*\)\s*=>))\s*[\s\S]{0,100}?callback\s*\(\s*null\s*,\s*true\s*\)""",
        re.IGNORECASE,
    ), 9, "Dynamic CORS origin callback always returns true — no origin validation"),

    # X-Frame-Options missing / permissive
    (re.compile(
        r"""X-Frame-Options[\s:='"]+(?:ALLOWALL|ALLOW-FROM\s+\*)""",
        re.IGNORECASE,
    ), 6, "Permissive X-Frame-Options — vulnerable to clickjacking"),

    # postMessage without origin check
    (re.compile(
        r"""addEventListener\s*\(\s*['"]message['"][\s\S]{0,300}?(?!origin)\.data""",
        re.IGNORECASE,
    ), 7, "postMessage handler without origin validation — potential XSS via cross-origin message"),
]


class CorsDetector(BaseDetector):
    """Detect CORS misconfigurations and insecure cross-origin policies."""

    name = "cors"
    category = "cors"
    base_risk = 7

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, risk, suggestion in _CORS_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0).strip()[:120]
                if value in seen:
                    continue
                seen.add(value)

                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.CORS,
                    detector=self.name,
                    value=value,
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        return findings
