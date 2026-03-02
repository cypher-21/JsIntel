"""WebSocket URL and usage detection."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_WS_URL = re.compile(
    r"""["'`](wss?://[^\s"'`<>]+)["'`]""",
    re.IGNORECASE,
)

_WS_CONSTRUCTOR = re.compile(
    r"""\bnew\s+WebSocket\s*\(""",
    re.ASCII,
)

_SOCKETIO = re.compile(
    r"""\bio\s*\(\s*["'`]|socket\.io|sockjs|SockJS""",
    re.IGNORECASE,
)

_WS_EVENT = re.compile(
    r"""\.on\s*\(\s*["'`](?:message|open|close|error|connect|disconnect)["'`]""",
    re.ASCII,
)


class WebSocketDetector(BaseDetector):
    """Detects WebSocket URLs, constructors, and Socket.io usage."""

    name = "websocket"
    category = "websocket"
    base_risk = 5

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # WebSocket URLs
        for match in _WS_URL.finditer(content):
            value = match.group(1)
            if value in seen:
                continue
            seen.add(value)
            line_num = self._find_line_number(content, match.start())
            risk = 7 if "ws://" in value.lower() else 5
            findings.append(Finding(
                category=FindingCategory.WEBSOCKET,
                detector=self.name,
                value=value,
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=risk,
                risk_label=RiskLevel.from_score(risk),
                suggestion="Unencrypted WebSocket (ws://) — MITM risk"
                if "ws://" in value.lower()
                else "WebSocket endpoint — test for auth, message injection",
            ))

        # WebSocket constructor
        for match in _WS_CONSTRUCTOR.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"ws_ctor:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.WEBSOCKET,
                detector=self.name,
                value="[WebSocket Constructor] new WebSocket()",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="WebSocket instantiation — check auth mechanism",
            ))

        # Socket.io / SockJS
        for match in _SOCKETIO.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"socketio:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.WEBSOCKET,
                detector=self.name,
                value=f"[Socket.io/SockJS] {match.group(0).strip()[:40]}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=5,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Socket.io/SockJS — test for event injection, auth bypass",
            ))

        return findings
