"""Token security detector — finds insecure token storage and handling."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_TOKEN_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    # Token stored in localStorage
    (re.compile(
        r"""localStorage\.setItem\s*\(\s*['"](?:token|access_token|auth_token|jwt|id_token|refresh_token|session|api_key)['"]""",
        re.IGNORECASE,
    ), 7, "Token stored in localStorage — vulnerable to XSS theft. Use httpOnly cookies instead"),

    # Token stored in sessionStorage
    (re.compile(
        r"""sessionStorage\.setItem\s*\(\s*['"](?:token|access_token|auth_token|jwt|id_token|refresh_token|session)['"]""",
        re.IGNORECASE,
    ), 6, "Token stored in sessionStorage — accessible via XSS. Consider httpOnly cookies"),

    # Token in URL query parameter
    (re.compile(
        r"""[?&](?:token|access_token|auth_token|jwt|api_key|apikey|key|secret)=[\w.-]+""",
        re.IGNORECASE,
    ), 8, "Token in URL query parameter — visible in logs, history, and Referer header"),

    # Token in URL hash
    (re.compile(
        r"""#(?:access_token|token|id_token)=[\w.-]+""",
        re.IGNORECASE,
    ), 6, "Token in URL fragment — may be accessible via document.location"),

    # No token expiry check
    (re.compile(
        r"""(?:getItem|get)\s*\(\s*['"](?:token|access_token|jwt)['"][\s\S]{0,100}?"""
        r"""(?:fetch|axios|ajax|request|http)"""
        r"""[\s\S]{0,200}?(?!exp|expire|valid|isExpired|checkToken)""",
        re.IGNORECASE,
    ), 5, "Token used without expiry validation — expired tokens may still grant access"),

    # Hardcoded bearer token
    (re.compile(
        r"""['"]Bearer\s+(?:eyJ[\w-]+\.[\w-]+\.[\w-]+|[A-Za-z0-9+/=_-]{20,})['"]""",
    ), 9, "Hardcoded Bearer token in source code — revoke and use environment variables"),

    # Token concatenated in URL
    (re.compile(
        r"""(?:url|endpoint|api)\s*[\+=]\s*.*?(?:token|api_?key|access_token)\b""",
        re.IGNORECASE,
    ), 6, "Token appended to URL string — tokens in URLs are logged and leaked via Referer"),

    # No refresh token rotation
    (re.compile(
        r"""refresh_token[\s\S]{0,300}?(?:localStorage|sessionStorage)\.(?:setItem|getItem)""",
        re.IGNORECASE,
    ), 7, "Refresh token in browser storage without rotation — implement refresh token rotation"),

    # Cookie without secure/httpOnly flags
    (re.compile(
        r"""document\.cookie\s*=\s*['"][\w]+=[\s\S]{0,100}?(?!secure|httponly|samesite)""",
        re.IGNORECASE,
    ), 6, "Cookie set without security flags — add Secure, HttpOnly, and SameSite attributes"),

    # Token in console.log
    (re.compile(
        r"""console\.(?:log|debug|info)\s*\([\s\S]{0,60}?(?:token|jwt|api_?key|secret|password|credential)""",
        re.IGNORECASE,
    ), 7, "Sensitive data logged to console — remove before production deployment"),
]


class TokenSecurityDetector(BaseDetector):
    """Detect insecure token storage, handling, and transmission patterns."""

    name = "token_security"
    category = "token_security"
    base_risk = 6

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, risk, suggestion in _TOKEN_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0).strip()[:120]
                if value in seen:
                    continue
                seen.add(value)

                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.TOKEN_SECURITY,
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
