"""Abstract base class for all detectors (plugin interface)."""

from __future__ import annotations

from abc import ABC, abstractmethod

from jsintel.core.models import Finding


class BaseDetector(ABC):
    """Base class for all finding detectors.

    Subclasses must implement ``detect()`` and set ``name``/``category``.
    This provides the plugin interface for adding custom detectors.
    """

    name: str = "base"
    category: str = "unknown"
    base_risk: int = 3  # default risk score for this detector type

    @abstractmethod
    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        """Analyze JS content and return extracted findings.

        Args:
            content: Normalized JavaScript source code.
            source_url: The original URL of the JS file.

        Returns:
            A list of Finding objects.
        """
        ...

    def _extract_context(
        self, content: str, line_number: int, context_lines: int = 3
    ) -> str:
        """Extract surrounding lines for a finding."""
        lines = content.splitlines()
        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)
        context_slice = lines[start:end]
        return "\n".join(
            f"{'>' if i == line_number - 1 else ' '} {i + 1}: {line}"
            for i, line in enumerate(context_slice, start=start)
        )

    def _find_line_number(self, content: str, match_start: int) -> int:
        """Convert a character offset to a 1-based line number."""
        return content[:match_start].count("\n") + 1
