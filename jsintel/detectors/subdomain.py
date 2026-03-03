"""Subdomain extractor — finds domains and subdomains in JavaScript for attack surface mapping."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# Match URLs with subdomains
_URL_RE = re.compile(
    r"""(?:https?://)((?:[\w-]+\.)+[\w-]+(?:\.\w{2,}))""",
    re.IGNORECASE,
)

# Match domain-like strings in assignments
_DOMAIN_ASSIGN_RE = re.compile(
    r"""(?:domain|host|hostname|baseUrl|apiUrl|server|endpoint|origin)"""
    r"""[\s:='"]+(?:https?://)?"""
    r"""((?:[\w-]+\.)+[\w-]+(?:\.\w{2,}))""",
    re.IGNORECASE,
)

# Common CDN/library domains to exclude
_EXCLUDED_DOMAINS = {
    "googleapis.com", "gstatic.com", "google.com", "googletagmanager.com",
    "google-analytics.com", "googleadservices.com", "googlesyndication.com",
    "facebook.com", "fbcdn.net", "facebook.net",
    "twitter.com", "twimg.com",
    "cloudflare.com", "cdnjs.cloudflare.com",
    "jsdelivr.net", "unpkg.com", "npmjs.com",
    "bootstrapcdn.com", "fontawesome.com",
    "jquery.com", "reactjs.org",
    "w3.org", "w3schools.com",
    "github.com", "githubusercontent.com",
    "stackoverflow.com",
    "example.com", "example.org", "example.net",
    "localhost", "127.0.0.1",
    "schema.org", "ogp.me",
}


def _is_excluded(domain: str) -> bool:
    """Check if domain should be excluded (CDN/library/common)."""
    lower = domain.lower()
    for excl in _EXCLUDED_DOMAINS:
        if lower == excl or lower.endswith(f".{excl}"):
            return True
    # Exclude IP addresses
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", lower):
        return True
    # Exclude very short TLDs (likely not real)
    parts = lower.split(".")
    if len(parts) < 2 or len(parts[-1]) < 2:
        return True
    return False


class SubdomainDetector(BaseDetector):
    """Extract domains and subdomains from JavaScript for attack surface mapping."""

    name = "subdomain"
    category = "subdomain"
    base_risk = 3

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen_domains: set[str] = set()

        # Extract from URLs
        for match in _URL_RE.finditer(content):
            domain = match.group(1).lower().rstrip(".")
            if domain in seen_domains or _is_excluded(domain):
                continue
            seen_domains.add(domain)

        # Extract from assignments
        for match in _DOMAIN_ASSIGN_RE.finditer(content):
            domain = match.group(1).lower().rstrip(".")
            if domain in seen_domains or _is_excluded(domain):
                continue
            seen_domains.add(domain)

        # Create findings for each unique domain
        for domain in sorted(seen_domains):
            # Determine risk based on indicators
            risk = 3
            suggestion = "Domain found in JavaScript — add to attack surface map"

            parts = domain.split(".")
            if len(parts) >= 3:
                subdomain = parts[0]
                risk = 4
                suggestion = f"Subdomain '{subdomain}' found — probe for services and vulnerabilities"

                # Higher risk for interesting subdomains
                interesting = {
                    "api", "admin", "staging", "dev", "test", "internal",
                    "backend", "dashboard", "auth", "login", "portal",
                    "vpn", "mail", "git", "jenkins", "ci", "cd",
                    "grafana", "kibana", "elastic", "mongo", "redis",
                    "db", "database", "backup", "old", "legacy",
                }
                if subdomain in interesting:
                    risk = 6
                    suggestion = f"Interesting subdomain '{subdomain}' — high value target for reconnaissance"

            # Find first occurrence for line number
            pattern = re.compile(re.escape(domain), re.IGNORECASE)
            match = pattern.search(content)
            line_num = self._find_line_number(content, match.start()) if match else 0

            findings.append(Finding(
                category=FindingCategory.SUBDOMAIN,
                detector=self.name,
                value=domain,
                context=self._extract_context(content, line_num) if match else "",
                line_number=line_num,
                source_url=source_url,
                risk_score=risk,
                risk_label=RiskLevel.from_score(risk),
                suggestion=suggestion,
            ))

        return findings
