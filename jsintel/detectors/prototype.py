"""Prototype pollution detector — finds object manipulation vulnerabilities."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_PROTO_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    # Direct __proto__ access
    (re.compile(
        r"""(?:^|[^\w])__proto__\s*(?:\[|\.|\s*=)""",
        re.MULTILINE,
    ), 8, "Direct __proto__ access — potential prototype pollution vulnerability"),

    # constructor.prototype manipulation
    (re.compile(
        r"""\.constructor\s*\.\s*prototype\s*(?:\[|\.|\s*=)""",
    ), 8, "constructor.prototype manipulation — prototype pollution vector"),

    # Object.assign with user input
    (re.compile(
        r"""Object\.assign\s*\(\s*(?:{}|\{\}|target|dst|dest|result|obj|options|config|defaults)"""
        r"""\s*,\s*(?:req|request|params|query|body|input|data|payload|args|user)""",
        re.IGNORECASE,
    ), 7, "Object.assign with user-controlled input — potential prototype pollution"),

    # Deep merge / extend without sanitization
    (re.compile(
        r"""(?:deepMerge|deepExtend|merge|extend|assign|defaults)\s*\("""
        r"""[\s\S]{0,80}?(?:req|request|params|query|body|input|data|payload)""",
        re.IGNORECASE,
    ), 6, "Deep merge with user input — verify prototype pollution protection"),

    # Recursive property copy
    (re.compile(
        r"""for\s*\(\s*(?:let|var|const)\s+\w+\s+in\s+\w+\s*\)[\s\S]{0,200}?\[\w+\]\s*=\s*\w+\[\w+\]""",
    ), 5, "Manual property copy loop — verify __proto__ keys are filtered"),

    # Lodash/jQuery vulnerable patterns
    (re.compile(
        r"""_\.(?:merge|defaultsDeep|set|setWith)\s*\(""",
    ), 5, "Lodash deep operation — older versions vulnerable to prototype pollution (CVE-2018-16487)"),

    (re.compile(
        r"""\$\.(?:extend|merge)\s*\(\s*true\s*,""",
    ), 5, "jQuery deep extend — verify input sanitization for prototype pollution"),

    # hasOwnProperty check missing indicator
    (re.compile(
        r"""(?:Object\.keys|for\s*\(\s*(?:let|var|const)\s+\w+\s+in)\s*[\s\S]{0,50}?"""
        r"""(?!hasOwnProperty)(?:target|dst|obj)\[\w+\]\s*=""",
    ), 4, "Object property iteration without hasOwnProperty check — may allow prototype pollution"),
]


class PrototypePollutionDetector(BaseDetector):
    """Detect prototype pollution vulnerabilities in JavaScript."""

    name = "prototype_pollution"
    category = "prototype_pollution"
    base_risk = 7

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, risk, suggestion in _PROTO_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0).strip()[:120]
                if value in seen:
                    continue
                seen.add(value)

                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.PROTOTYPE_POLLUTION,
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
