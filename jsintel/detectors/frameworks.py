"""Framework-specific pattern detection — React routes, webpack chunks, Angular routes."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# React / Next.js route patterns
# ---------------------------------------------------------------------------

# JSX Route components: <Route path="/admin" ...>
_REACT_ROUTE = re.compile(
    r"""<Route\s[^>]*path\s*=\s*["'`]([^"'`]+)["'`]""",
    re.IGNORECASE,
)

# Route config arrays: { path: "/admin", component: ... }
_ROUTE_CONFIG = re.compile(
    r"""path\s*:\s*["'`](/[^"'`]+)["'`]\s*,\s*(?:component|element|lazy|render)""",
    re.IGNORECASE,
)

# Next.js dynamic routing: /pages/api/[slug].js patterns
_NEXTJS_ROUTE = re.compile(
    r"""["'`](/(?:pages|app)/(?:api/)?[^"'`]+)["'`]""",
    re.ASCII,
)

# ---------------------------------------------------------------------------
# Webpack / Bundler patterns
# ---------------------------------------------------------------------------

# webpackJsonp / __webpack_require__
_WEBPACK_RUNTIME = re.compile(
    r"""\b(?:webpackJsonp|__webpack_require__|__webpack_modules__)""",
    re.ASCII,
)

# webpack chunk loading with IDs
_WEBPACK_CHUNK = re.compile(
    r"""(?:webpackChunk|__webpack_require__\.e)\s*\(\s*["']?(\w+)["']?\s*\)""",
    re.ASCII,
)

# Dynamic import() calls — reveals lazy-loaded modules
_DYNAMIC_IMPORT = re.compile(
    r"""import\s*\(\s*["'`]([^"'`]+)["'`]\s*\)""",
    re.ASCII,
)

# ---------------------------------------------------------------------------
# Angular route patterns
# ---------------------------------------------------------------------------

_ANGULAR_ROUTE = re.compile(
    r"""\{\s*path\s*:\s*["'`]([^"'`]+)["'`]\s*,\s*(?:component|loadChildren|redirectTo)""",
    re.IGNORECASE,
)


class FrameworkDetector(BaseDetector):
    """Detects framework-specific routes, webpack chunks, and lazy-loaded modules."""

    name = "frameworks"
    category = "framework"
    base_risk = 5

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # --- React/Next.js Routes ---
        for pattern in (_REACT_ROUTE, _ROUTE_CONFIG, _ANGULAR_ROUTE):
            for match in pattern.finditer(content):
                path = match.group(1).strip()
                if len(path) < 2 or path in seen:
                    continue
                seen.add(path)
                line_num = self._find_line_number(content, match.start())

                risk, suggestion = self._classify_route(path)

                findings.append(Finding(
                    category=FindingCategory.FRAMEWORK,
                    detector=self.name,
                    value=f"[Route] {path}",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        # --- Next.js file-based routes ---
        for match in _NEXTJS_ROUTE.finditer(content):
            path = match.group(1).strip()
            if path in seen or len(path) < 5:
                continue
            # Only flag API routes and dynamic segments
            if "/api/" not in path and "[" not in path:
                continue
            seen.add(path)
            line_num = self._find_line_number(content, match.start())
            findings.append(Finding(
                category=FindingCategory.FRAMEWORK,
                detector=self.name,
                value=f"[Next.js Route] {path}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=6,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Next.js route — test for auth bypass on API routes",
            ))

        # --- Webpack runtime detection ---
        wp_matches = list(_WEBPACK_RUNTIME.finditer(content))
        if wp_matches:
            match = wp_matches[0]
            line_num = self._find_line_number(content, match.start())
            key = "webpack_runtime"
            if key not in seen:
                seen.add(key)
                findings.append(Finding(
                    category=FindingCategory.FRAMEWORK,
                    detector=self.name,
                    value=f"[Webpack] {match.group(0)} detected",
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=4,
                    risk_label=RiskLevel.MEDIUM,
                    suggestion="Webpack bundle — chunk IDs may reveal module structure",
                ))

        # --- Dynamic imports (lazy-loaded modules) ---
        for match in _DYNAMIC_IMPORT.finditer(content):
            module = match.group(1).strip()
            if module in seen or len(module) < 3:
                continue
            seen.add(module)
            line_num = self._find_line_number(content, match.start())
            findings.append(Finding(
                category=FindingCategory.FRAMEWORK,
                detector=self.name,
                value=f"[Dynamic Import] {module}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=4,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Lazy-loaded module — may contain hidden admin/debug functionality",
            ))

        return findings

    @staticmethod
    def _classify_route(path: str) -> tuple[int, str]:
        """Classify route risk based on path content."""
        lower = path.lower()
        if any(k in lower for k in ("admin", "management", "superuser", "backoffice")):
            return 8, "Admin route — test for unauthorized access"
        if any(k in lower for k in ("auth", "login", "signup", "register", "password", "reset")):
            return 6, "Auth route — test for auth bypass, credential stuffing"
        if any(k in lower for k in ("api", "graphql", "webhook", "internal")):
            return 6, "API route — test for IDOR, missing auth"
        if any(k in lower for k in ("debug", "test", "dev", "staging")):
            return 7, "Debug/test route — may have relaxed security"
        if any(k in lower for k in ("settings", "config", "profile", "account")):
            return 5, "Settings route — test for IDOR on user data"
        return 4, "Application route — check for access control"
