"""Dependency analyzer — extracts imports, library versions, and flags known-vulnerable patterns."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Known vulnerable library patterns
# ---------------------------------------------------------------------------

_VULNERABLE_LIBS: list[tuple[re.Pattern, int, str]] = [
    # jQuery < 3.5.0 (XSS via htmlPrefilter)
    (re.compile(
        r"""jquery[/.-]([123])\.\s*(\d+)\.\s*(\d+)""",
        re.IGNORECASE,
    ), 7, "jQuery {version} detected — versions < 3.5.0 vulnerable to XSS (CVE-2020-11022/11023)"),

    # Angular.js 1.x (multiple XSS via template injection)
    (re.compile(
        r"""angular[/.-]1\.(\d+)\.(\d+)""",
        re.IGNORECASE,
    ), 6, "AngularJS 1.x detected — end-of-life, multiple template injection vulnerabilities"),

    # Lodash < 4.17.21 (prototype pollution)
    (re.compile(
        r"""lodash[/.-]([34])\.(\d+)\.(\d+)""",
        re.IGNORECASE,
    ), 6, "Lodash {version} detected — versions < 4.17.21 vulnerable to prototype pollution (CVE-2021-23337)"),

    # Moment.js (ReDoS + path traversal)
    (re.compile(
        r"""moment[/.-](\d+)\.(\d+)\.(\d+)""",
        re.IGNORECASE,
    ), 4, "Moment.js detected — consider migrating to date-fns or dayjs (Moment is in maintenance mode)"),

    # Handlebars < 4.7.7 (prototype pollution)
    (re.compile(
        r"""handlebars[/.-]([234])\.(\d+)\.(\d+)""",
        re.IGNORECASE,
    ), 5, "Handlebars {version} detected — versions < 4.7.7 vulnerable to prototype pollution"),

    # DOMPurify version tracking
    (re.compile(
        r"""dompurify[/.-](\d+)\.(\d+)\.(\d+)""",
        re.IGNORECASE,
    ), 3, "DOMPurify {version} — ensure latest version for best XSS protection"),
]

# ---------------------------------------------------------------------------
# Import/require extraction patterns
# ---------------------------------------------------------------------------

_IMPORT_PATTERNS = [
    # ES6 imports
    re.compile(
        r"""import\s+(?:[\w{},\s*]+\s+from\s+)?['"]([^'"]+)['"]""",
    ),
    # require() calls
    re.compile(
        r"""require\s*\(\s*['"]([^'"]+)['"]\s*\)""",
    ),
    # Dynamic imports
    re.compile(
        r"""import\s*\(\s*['"]([^'"]+)['"]\s*\)""",
    ),
]

# Libraries with known security implications
_SECURITY_RELEVANT_LIBS = {
    "jsonwebtoken": (5, "JWT library — verify token validation includes algorithm restriction"),
    "bcrypt": (3, "Password hashing library — good practice, verify proper salt usage"),
    "crypto-js": (4, "Client-side crypto — ensure no sensitive operations in browser"),
    "helmet": (2, "Security headers middleware found — good practice"),
    "cors": (4, "CORS middleware — verify configuration restricts origins"),
    "express-rate-limit": (2, "Rate limiting found — good practice"),
    "passport": (4, "Authentication framework — verify strategy configuration"),
    "oauth": (5, "OAuth library — verify redirect URI validation"),
    "xml2js": (5, "XML parser — may be vulnerable to XXE if not configured properly"),
    "serialize-javascript": (4, "Serialization library — verify input sanitization"),
    "node-fetch": (3, "HTTP client — verify URL validation to prevent SSRF"),
    "axios": (3, "HTTP client — verify baseURL and interceptor configuration"),
    "eval": (8, "eval() or similar — extremely dangerous, avoid user input"),
    "child_process": (7, "Command execution module — verify input sanitization"),
    "fs": (5, "File system module — verify path traversal protection"),
}


class DependencyDetector(BaseDetector):
    """Analyze imports, detect library versions, and flag known-vulnerable patterns."""

    name = "dependency"
    category = "dependency"
    base_risk = 4

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # Check for known vulnerable library versions
        for pattern, risk, suggestion_template in _VULNERABLE_LIBS:
            for match in pattern.finditer(content):
                version = match.group(0)
                if version in seen:
                    continue
                seen.add(version)

                suggestion = suggestion_template.replace("{version}", version)
                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.DEPENDENCY,
                    detector=self.name,
                    value=f"[Library] {version}",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        # Extract imports and flag security-relevant ones
        imported_libs: set[str] = set()
        for pattern in _IMPORT_PATTERNS:
            for match in pattern.finditer(content):
                lib = match.group(1).strip()
                # Normalize — take package name only
                lib_name = lib.split("/")[0].lstrip("@")
                if lib.startswith("@"):
                    # Scoped package
                    parts = lib.split("/")
                    lib_name = f"{parts[0]}/{parts[1]}" if len(parts) > 1 else parts[0]

                if lib_name in imported_libs:
                    continue
                imported_libs.add(lib_name)

                if lib_name in _SECURITY_RELEVANT_LIBS:
                    risk, suggestion = _SECURITY_RELEVANT_LIBS[lib_name]
                    if lib_name in seen:
                        continue
                    seen.add(lib_name)

                    line_num = self._find_line_number(content, match.start())
                    findings.append(Finding(
                        category=FindingCategory.DEPENDENCY,
                        detector=self.name,
                        value=f"[Import] {lib_name}",
                        context=self._extract_context(content, line_num),
                        line_number=line_num,
                        source_url=source_url,
                        risk_score=risk,
                        risk_label=RiskLevel.from_score(risk),
                        suggestion=suggestion,
                    ))

        return findings
