"""Enhanced string extraction — finds hidden strings in template literals, concatenation, and config objects."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns for complex string extraction
# ---------------------------------------------------------------------------

# Template literals with interpolation: `${base}/api/users/${id}`
_TEMPLATE_LITERAL = re.compile(
    r"""`([^`]*\$\{[^}]+\}[^`]*)`""",
    re.ASCII,
)

# Config objects assigning URLs/keys:
#   apiUrl: "/api/v2", baseUrl: "https://..."
#   endpoint = "/admin/users"
_CONFIG_VALUE = re.compile(
    r"""(?:api[_-]?(?:url|endpoint|base|host|path|key)|"""
    r"""base[_-]?url|server[_-]?url|backend[_-]?url|"""
    r"""auth[_-]?(?:url|endpoint)|redirect[_-]?(?:url|uri)|"""
    r"""callback[_-]?url|webhook[_-]?url|"""
    r"""secret[_-]?(?:key|token)|access[_-]?(?:key|token)|"""
    r"""private[_-]?key|api[_-]?secret)"""
    r"""\s*[:=]\s*["'`]([^"'`\s]{4,})[\"'`]""",
    re.IGNORECASE,
)

# window.__CONFIG__ / __INITIAL_STATE__ / __APP_DATA__ blocks
_WINDOW_CONFIG = re.compile(
    r"""window\.__([A-Z_]+)__\s*=\s*(\{[^;]{10,}?\})""",
    re.ASCII,
)

# String concatenation: baseUrl + "/api/admin"
_CONCAT_STRING = re.compile(
    r"""\+\s*["'`](/(?:api|v[0-9]|admin|auth|internal|graphql|rest)[^\s"'`]*?)["'`]""",
    re.IGNORECASE,
)

# Destructured sensitive names: const { apiKey, secretToken, authUrl } = ...
_DESTRUCTURE = re.compile(
    r"""(?:const|let|var)\s*\{([^}]*(?:key|token|secret|password|auth|api|url|endpoint)[^}]*)\}\s*=""",
    re.IGNORECASE,
)


class StringExtractorDetector(BaseDetector):
    """Extracts hidden strings from template literals, config objects, and concatenation."""

    name = "string_extractor"
    category = "endpoint"
    base_risk = 4

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # --- Template literals with API-like paths ---
        for match in _TEMPLATE_LITERAL.finditer(content):
            value = match.group(1).strip()
            # Only flag if it looks like a URL/path (contains /)
            if "/" not in value or len(value) < 8:
                continue
            key = f"tpl:{value[:60]}"
            if key in seen:
                continue
            seen.add(key)
            line_num = self._find_line_number(content, match.start())
            findings.append(Finding(
                category=FindingCategory.ENDPOINT,
                detector=self.name,
                value=f"[Template Literal] {value[:80]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Dynamic URL in template literal — reconstruct full path and test",
            ))

        # --- Config values (API URLs, secrets in config objects) ---
        for match in _CONFIG_VALUE.finditer(content):
            config_key = match.group(0).split(":")[0].split("=")[0].strip()
            value = match.group(1).strip()
            dedup = f"cfg:{config_key.lower()}:{value[:40]}"
            if dedup in seen:
                continue
            seen.add(dedup)
            line_num = self._find_line_number(content, match.start())

            # Determine category based on config key
            key_lower = config_key.lower()
            if any(k in key_lower for k in ("secret", "key", "token", "private")):
                cat = FindingCategory.SECRET
                risk = 8
                suggestion = f"Sensitive config value ({config_key}) — test for exposed credentials"
            else:
                cat = FindingCategory.ENDPOINT
                risk = 6
                suggestion = f"Config endpoint ({config_key}) — test for unauthorized access"

            findings.append(Finding(
                category=cat,
                detector=self.name,
                value=f"[Config] {config_key} = {value[:60]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=risk,
                risk_label=RiskLevel.from_score(risk),
                suggestion=suggestion,
            ))

        # --- window.__CONFIG__ objects ---
        for match in _WINDOW_CONFIG.finditer(content):
            config_name = match.group(1)
            block = match.group(2)
            line_num = self._find_line_number(content, match.start())
            key = f"wincfg:{config_name}"
            if key in seen:
                continue
            seen.add(key)

            findings.append(Finding(
                category=FindingCategory.DEBUG,
                detector=self.name,
                value=f"[Window Config] __{ config_name }__ ({len(block)} chars)",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=7,
                risk_label=RiskLevel.HIGH,
                suggestion=f"window.__{config_name}__ — may contain API keys, tokens, or internal URLs",
            ))

        # --- String concatenation revealing API paths ---
        for match in _CONCAT_STRING.finditer(content):
            value = match.group(1).strip()
            if len(value) < 4:
                continue
            key = f"concat:{value}"
            if key in seen:
                continue
            seen.add(key)
            line_num = self._find_line_number(content, match.start())
            findings.append(Finding(
                category=FindingCategory.ENDPOINT,
                detector=self.name,
                value=f"[Concatenated] ...+ \"{value}\"",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Concatenated path segment — reconstruct full URL from surrounding code",
            ))

        # --- Destructured sensitive variable names ---
        for match in _DESTRUCTURE.finditer(content):
            vars_block = match.group(1)
            # Extract individual variable names
            var_names = [v.strip() for v in vars_block.split(",")]
            sensitive = [v for v in var_names if re.search(
                r"key|token|secret|password|auth", v, re.IGNORECASE
            )]
            if not sensitive:
                continue
            line_num = self._find_line_number(content, match.start())
            key = f"destr:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.SECRET,
                detector=self.name,
                value=f"[Destructured] {{ {', '.join(sensitive)} }}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=6,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Destructured sensitive vars — trace source to find actual values",
            ))

        return findings
