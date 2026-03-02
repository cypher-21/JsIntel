"""Auth-focused detection — JWT handling, OAuth redirect URIs, API versioning."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# JWT patterns
# ---------------------------------------------------------------------------

# Client-side JWT decoding: atob(token.split('.')[1]), jwt_decode, jsonwebtoken
_JWT_DECODE = re.compile(
    r"""\batob\s*\(\s*\w+\.split\s*\(\s*['"`]\.['"`]\s*\)""",
    re.ASCII,
)

_JWT_LIBRARY = re.compile(
    r"""\b(?:jwt_?decode|jsonwebtoken|jose|jwt\.decode|JWT\.decode|jwtDecode)\b""",
    re.IGNORECASE,
)

# JWT token pattern in strings (eyJ...)
_JWT_TOKEN = re.compile(
    r"""["'`](eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+)["'`]""",
    re.ASCII,
)

# Authorization header construction
_AUTH_HEADER = re.compile(
    r"""["'`](?:Authorization|Bearer)\s*["'`]\s*[:=,]|['"`]Bearer\s+""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# OAuth patterns
# ---------------------------------------------------------------------------

# redirect_uri / callback_url in strings or params
_OAUTH_REDIRECT = re.compile(
    r"""(?:redirect[_-]?uri|callback[_-]?url|return[_-]?(?:to|url)|"""
    r"""logout[_-]?(?:url|redirect)|success[_-]?url|error[_-]?url)"""
    r"""\s*[:=]\s*["'`]([^"'`\s]+)["'`]""",
    re.IGNORECASE,
)

# OAuth client ID / client secret
_OAUTH_CLIENT = re.compile(
    r"""(?:client[_-]?(?:id|secret)|app[_-]?(?:id|secret|key))"""
    r"""\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]""",
    re.IGNORECASE,
)

# OAuth / SSO providers
_OAUTH_PROVIDER = re.compile(
    r"""\b(?:oauth|openid[_-]?connect|oidc|saml|cas|sso)\b""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# API versioning
# ---------------------------------------------------------------------------

# /v1/, /v2/, /v3/ — older versions are higher risk
_API_VERSION = re.compile(
    r"""["'`](/v([0-9]+)/[^"'`\s]+)["'`]""",
    re.ASCII,
)


class AuthDetector(BaseDetector):
    """Detects JWT handling, OAuth patterns, and API version references."""

    name = "auth"
    category = "auth"
    base_risk = 6

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # --- JWT client-side decoding ---
        for match in _JWT_DECODE.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"jwt_decode:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.AUTH,
                detector=self.name,
                value=f"[JWT Decode] {match.group(0).strip()[:60]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=7,
                risk_label=RiskLevel.HIGH,
                suggestion="Client-side JWT decode — token may be tampered, verify server-side validation",
            ))

        # --- JWT library usage ---
        for match in _JWT_LIBRARY.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"jwt_lib:{match.group(0).lower()}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.AUTH,
                detector=self.name,
                value=f"[JWT Library] {match.group(0)}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="JWT library usage — check for alg=none, key confusion attacks",
            ))

        # --- Hardcoded JWT tokens ---
        for match in _JWT_TOKEN.finditer(content):
            token = match.group(1)
            line_num = self._find_line_number(content, match.start())
            key = f"jwt_tok:{token[:20]}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.SECRET,
                detector=self.name,
                value=f"[JWT Token] {token[:50]}...",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=9,
                risk_label=RiskLevel.CRITICAL,
                suggestion="Hardcoded JWT — decode at jwt.io, check for sensitive claims and expiry",
            ))

        # --- Auth header construction ---
        for match in _AUTH_HEADER.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"auth_hdr:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.AUTH,
                detector=self.name,
                value=f"[Auth Header] {match.group(0).strip()[:50]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Authorization header — trace token source, check for exposure in logs",
            ))

        # --- OAuth redirect URIs ---
        for match in _OAUTH_REDIRECT.finditer(content):
            uri = match.group(1).strip()
            line_num = self._find_line_number(content, match.start())
            key = f"oauth_redir:{uri[:30]}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.AUTH,
                detector=self.name,
                value=f"[OAuth Redirect] {uri[:70]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=7,
                risk_label=RiskLevel.HIGH,
                suggestion="OAuth redirect URI — test for open redirect, token theft via redirect manipulation",
            ))

        # --- OAuth client credentials ---
        for match in _OAUTH_CLIENT.finditer(content):
            cred = match.group(1)
            config_key = match.group(0).split(":")[0].split("=")[0].strip()
            line_num = self._find_line_number(content, match.start())
            key = f"oauth_client:{config_key.lower()}"
            if key in seen:
                continue
            seen.add(key)
            risk = 9 if "secret" in config_key.lower() else 6
            findings.append(Finding(
                category=FindingCategory.SECRET if "secret" in config_key.lower() else FindingCategory.AUTH,
                detector=self.name,
                value=f"[OAuth] {config_key} = {cred[:30]}...",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=risk,
                risk_label=RiskLevel.from_score(risk),
                suggestion="OAuth credential exposed — client_secret should never be in frontend JS"
                if "secret" in config_key.lower()
                else "OAuth client_id — check for overly permissive scopes",
            ))

        # --- API versioning ---
        versions_found: dict[str, int] = {}
        for match in _API_VERSION.finditer(content):
            path = match.group(1)
            version = int(match.group(2))
            if path in seen:
                continue
            seen.add(path)
            versions_found[path] = version

        if versions_found:
            max_version = max(versions_found.values())
            for path, ver in versions_found.items():
                # Only flag older versions or if only one version found
                is_old = ver < max_version
                risk = 7 if is_old else 4
                line_num = 0
                # Find position for context
                pos = content.find(path)
                if pos >= 0:
                    line_num = self._find_line_number(content, pos)
                findings.append(Finding(
                    category=FindingCategory.AUTH,
                    detector=self.name,
                    value=f"[API v{ver}] {path}",
                    context=self._extract_context(content, line_num) if line_num else "",
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=f"Older API version (v{ver} < v{max_version}) — likely has unpatched vulnerabilities"
                    if is_old
                    else f"API v{ver} endpoint — test for auth and rate limiting",
                ))

        return findings
