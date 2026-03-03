"""Dangerous DOM sink detection for XSS and prototype pollution."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Dangerous sink patterns
# ---------------------------------------------------------------------------

_SINK_PATTERNS: list[tuple[re.Pattern, str, int, str]] = [
    # eval and friends
    (re.compile(r"\beval\s*\(", re.I),
     "eval()", 9, "eval() usage — test for code injection via user input"),

    (re.compile(r"\bFunction\s*\(", re.ASCII),
     "Function() constructor", 8, "Function constructor — equivalent to eval, test for injection"),

    (re.compile(r"\bsetTimeout\s*\(\s*[\"'`]", re.ASCII),
     "setTimeout(string)", 7, "setTimeout with string arg — acts like eval"),

    (re.compile(r"\bsetInterval\s*\(\s*[\"'`]", re.ASCII),
     "setInterval(string)", 7, "setInterval with string arg — acts like eval"),

    # DOM manipulation
    (re.compile(r"\.innerHTML\s*=", re.ASCII),
     "innerHTML assignment", 7, "innerHTML set — test for DOM XSS"),

    (re.compile(r"\.outerHTML\s*=", re.ASCII),
     "outerHTML assignment", 7, "outerHTML set — test for DOM XSS"),

    (re.compile(r"\bdocument\.write\s*\(", re.ASCII),
     "document.write()", 8, "document.write — test for DOM XSS via user-controlled data"),

    (re.compile(r"\bdocument\.writeln\s*\(", re.ASCII),
     "document.writeln()", 8, "document.writeln — same risk as document.write"),

    (re.compile(r"\.insertAdjacentHTML\s*\(", re.ASCII),
     "insertAdjacentHTML", 6, "insertAdjacentHTML — test for DOM XSS if input is user-controlled"),

    # URL/navigation manipulation
    (re.compile(r"\blocation\s*(?:\.|(?:\[))(?:href|assign|replace)", re.I),
     "location manipulation", 6, "location redirect — test for open redirect"),

    (re.compile(r"\blocation\.hash\b", re.ASCII),
     "location.hash", 5, "location.hash access — test for DOM-based XSS via hash"),

    (re.compile(r"\blocation\.search\b", re.ASCII),
     "location.search", 5, "location.search access — test for query parameter injection"),

    # postMessage
    (re.compile(r"\.postMessage\s*\(", re.ASCII),
     "postMessage", 6, "postMessage — check for missing origin validation"),

    (re.compile(r"addEventListener\s*\(\s*[\"'`]message", re.ASCII),
     "message event listener", 6, "message listener — verify origin check in handler"),

    # Prototype pollution
    (re.compile(r"__proto__", re.ASCII),
     "__proto__", 8, "Prototype pollution vector — test for property injection"),

    (re.compile(r"Object\.assign\s*\(\s*\{\}", re.ASCII),
     "Object.assign merge", 5, "Object.assign on empty — check for prototype pollution via merge"),

    (re.compile(r"constructor\[.*prototype", re.ASCII),
     "constructor.prototype access", 8, "Direct prototype access — test for prototype pollution"),

    # Dynamic script loading
    (re.compile(r"""document\.createElement\s*\(\s*["'`]script""", re.I),
     "Dynamic script creation", 6, "Dynamic script element — check if src is user-controlled"),

    # jQuery dangerous methods
    (re.compile(r"""\$\s*\(\s*["'`]?\s*<""", re.ASCII),
     "jQuery HTML injection", 7, "jQuery with raw HTML — test for XSS"),

    (re.compile(r"\.html\s*\(", re.ASCII),
     ".html() setter", 6, ".html() — jQuery equivalent of innerHTML"),
]


class SinkDetector(BaseDetector):
    """Detects dangerous DOM sinks and code execution patterns."""

    name = "sinks"
    category = "dangerous_sink"
    base_risk = 7

    # Library/framework signatures that indicate the match is within library code
    _LIBRARY_MARKERS = (
        "jQuery", "Sizzle", "* Copyright", "* Licensed", "@license",
        "react-dom", "angular", "vue.js", "lodash", "underscore",
        "backbone", "ember", "d3.js", "chart.js", "moment.js",
    )

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()  # (label, line_number)

        # Pre-check: detect if file is likely a minified library
        first_block = content[:2000]
        is_likely_library = any(marker in first_block for marker in self._LIBRARY_MARKERS)

        for pattern, label, risk, suggestion in _SINK_PATTERNS:
            for match in pattern.finditer(content):
                line_num = self._find_line_number(content, match.start())
                dedup_key = f"{label}:{line_num}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                context = self._extract_context(content, line_num)

                # Skip sinks inside library/framework code (reduces noise)
                if is_likely_library and risk < 8:
                    continue

                # Skip .html() with no arguments (getter, not setter)
                if label == ".html() setter":
                    after_match = content[match.end():match.end() + 1]
                    if after_match == ")":
                        continue  # .html() with no args = getter

                findings.append(Finding(
                    category=FindingCategory.SINK,
                    detector=self.name,
                    value=f"[{label}] {match.group(0).strip()[:60]}",
                    context=context,
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        return findings
