"""Secret / token / credential detection (regex + entropy)."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector
from jsintel.utils.entropy import is_high_entropy

# ---------------------------------------------------------------------------
# Patterns targeting known secret formats
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: list[tuple[re.Pattern, str, int, str]] = [
    # (compiled regex, label, risk_score, suggestion)

    # AWS
    (re.compile(r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}", re.ASCII),
     "AWS Access Key", 10, "AWS key exposed — verify if active, rotate immediately"),

    (re.compile(r"""(?:aws.{0,20}secret.{0,20}["'`])\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]""", re.I),
     "AWS Secret Key", 10, "AWS secret key — check for active IAM permissions"),

    # Google
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"),
     "Google API Key", 9, "Google API key — test for unrestricted API access"),

    # GitHub
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,255}"),
     "GitHub Token", 10, "GitHub token — check repo access scope"),

    # Stripe
    (re.compile(r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}"),
     "Stripe Key", 9, "Stripe key — check if live key is exposed"),

    # JSON Web Token
    (re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
     "JWT Token", 8, "JWT found — decode and check claims, expiry, signature"),

    # Bearer token in code
    (re.compile(r"""[Bb]earer\s+([A-Za-z0-9_\-.~+/]+=*)"""),
     "Bearer Token", 8, "Hardcoded bearer token — test if still valid"),

    # Private key
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"),
     "Private Key", 10, "Private key embedded in JS — critical exposure"),

    # Generic API key assignment
    (re.compile(
        r"""(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|"""
        r"""secret[_-]?key|client[_-]?secret|app[_-]?secret|token)"""
        r"""\s*[:=]\s*["'`]([A-Za-z0-9_\-./+=]{16,})["'`]""",
        re.IGNORECASE,
    ),
     "API Key/Token", 7, "Hardcoded API key — verify scope and rotate"),

    # Database connection string
    (re.compile(
        r"""(?:mongodb|postgres|mysql|redis|amqp|mssql)://[^\s"'`<>]+""",
        re.IGNORECASE,
    ),
     "Database Connection String", 9, "DB connection string — check external accessibility"),

    # Slack webhook / token
    (re.compile(r"xox[baprs]-[0-9a-zA-Z-]+"),
     "Slack Token", 8, "Slack token — test workspace access"),

    (re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+"),
     "Slack Webhook", 7, "Slack webhook — can be used to post messages"),

    # Twilio
    (re.compile(r"SK[0-9a-fA-F]{32}"),
     "Twilio API Key", 8, "Twilio key — check account access"),

    # Mailgun
    (re.compile(r"key-[0-9a-zA-Z]{32}"),
     "Mailgun API Key", 8, "Mailgun key — test for email sending"),

    # SendGrid
    (re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
     "SendGrid API Key", 8, "SendGrid key — check email permissions"),

    # Square
    (re.compile(r"sq0[a-z]{3}-[0-9A-Za-z_-]{22,}"),
     "Square Token", 8, "Square payment token — check transaction access"),

    # UUID only when assigned to sensitive variable names
    (re.compile(
        r"""(?:key|token|secret|session|api|auth|credential)\s*[:=]\s*["'`]"""
        r"""([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"""
        r"""["'`]""",
        re.IGNORECASE,
    ),
     "Sensitive UUID", 5, "UUID in sensitive assignment — check if it's a session/API key"),

    # Password in assignment
    (re.compile(
        r"""(?:password|passwd|pwd|pass)\s*[:=]\s*["'`]([^"'`]{4,})["'`]""",
        re.IGNORECASE,
    ),
     "Hardcoded Password", 9, "Hardcoded password — test credentials"),
]

# High-entropy string detection (catch-all for unknown token formats)
_ASSIGNMENT_PATTERN = re.compile(
    r"""(?:key|token|secret|credential|password|auth|api)\s*[:=]\s*["'`]([^"'`]{16,})["'`]""",
    re.IGNORECASE,
)


class SecretDetector(BaseDetector):
    """Detects hardcoded secrets, tokens, keys, and credentials."""

    name = "secrets"
    category = "secret"
    base_risk = 8

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # Known pattern matching
        for pattern, label, risk, suggestion in _SECRET_PATTERNS:
            for match in pattern.finditer(content):
                # Use captured group if available, else full match
                value = match.group(1) if match.lastindex else match.group(0)
                value = value.strip()

                if not value or value in seen or len(value) < 8:
                    continue

                # Skip common false positives
                if self._is_false_positive(value):
                    continue

                seen.add(value)
                line_num = self._find_line_number(content, match.start())

                findings.append(Finding(
                    category=FindingCategory.SECRET,
                    detector=self.name,
                    value=f"[{label}] {value[:80]}{'...' if len(value) > 80 else ''}",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        # Entropy-based detection for unknown formats
        for match in _ASSIGNMENT_PATTERN.finditer(content):
            value = match.group(1).strip()
            if value in seen or len(value) < 16:
                continue
            if is_high_entropy(value):
                seen.add(value)
                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.SECRET,
                    detector=self.name,
                    value=f"[High-Entropy] {value[:80]}{'...' if len(value) > 80 else ''}",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=6,
                    risk_label=RiskLevel.MEDIUM,
                    suggestion="High-entropy string in key/token assignment — verify if secret",
                ))

        return findings

    @staticmethod
    def _is_false_positive(value: str) -> bool:
        """Filter obvious non-secrets."""
        lower = value.lower()
        # Common placeholder values
        placeholders = {
            "undefined", "null", "true", "false", "none", "empty",
            "your_api_key", "your_token", "replace_me", "xxx",
            "placeholder", "example", "test", "demo", "sample",
            "changeme", "password", "secret", "default", "fixme",
        }
        if lower in placeholders:
            return True
        # Placeholder prefixes — YOUR_API_KEY_HERE, INSERT_TOKEN_HERE, etc.
        placeholder_prefixes = (
            "your_", "replace_", "insert_", "enter_", "change_",
            "add_", "put_", "set_", "todo_", "fixme_", "xxx",
        )
        if any(lower.startswith(p) for p in placeholder_prefixes):
            return True
        # Placeholder suffixes
        placeholder_suffixes = (
            "_here", "_placeholder", "_example", "_test",
            "_sample", "_demo", "_fake", "_mock",
        )
        if any(lower.endswith(s) for s in placeholder_suffixes):
            return True
        # All same character
        if len(set(value)) <= 2:
            return True
        # Very short hex that's likely a color
        if re.match(r"^[0-9a-fA-F]{6}$", value):
            return True
        # All lowercase alphabetic — likely a variable name, not a secret
        if re.match(r"^[a-z_]+$", value) and len(value) < 32:
            return True
        # Common version strings, package names
        if re.match(r"^\d+\.\d+\.\d+", value):
            return True
        # Repeated placeholder patterns
        if re.match(r"^(x{4,}|X{4,}|0{8,}|1{8,}|test|demo|sample)", lower):
            return True
        # CSS property values (e.g. "10px", "1.5em", "100%", "#fff")
        if re.match(r"^(\d+\.?\d*(px|em|rem|vh|vw|%|pt|cm|mm|in))$", value):
            return True
        # Data URIs
        if lower.startswith("data:"):
            return True
        # Low entropy — likely not a real secret (using entropy module)
        from jsintel.detectors.entropy import shannon_entropy
        clean = value.strip().strip("'\"`,; ")
        if len(clean) >= 8 and shannon_entropy(clean) < 2.5:
            return True
        return False

