"""Output formatters — table, JSON, CSV for findings."""

from __future__ import annotations

import csv
import io
import json

from rich.console import Console
from rich.table import Table

from jsintel.core.models import Finding, RiskLevel


# ---------------------------------------------------------------------------
# Color mapping for risk levels
# ---------------------------------------------------------------------------

RISK_COLORS = {
    RiskLevel.CRITICAL: "bold red",
    RiskLevel.HIGH: "red",
    RiskLevel.MEDIUM: "yellow",
    RiskLevel.LOW: "cyan",
    RiskLevel.INFO: "dim",
}


def format_table(findings: list[Finding], console: Console | None = None) -> None:
    """Print findings as a Rich table to the console."""
    _console = console or Console()

    table = Table(
        title="[bold]JSIntel Findings[/bold]",
        show_lines=True,
        header_style="bold magenta",
        border_style="dim",
    )
    table.add_column("Risk", style="bold", width=10, justify="center")
    table.add_column("Category", width=18)
    table.add_column("Value", max_width=60, overflow="fold")
    table.add_column("Source", max_width=40, overflow="ellipsis")
    table.add_column("Line", width=6, justify="right")
    table.add_column("Suggestion", max_width=35, overflow="fold")

    for f in findings:
        if f.is_duplicate:
            continue
        risk_style = RISK_COLORS.get(f.risk_label, "")
        risk_display = f"[{risk_style}]{f.risk_label.value.upper()}[/{risk_style}]"
        table.add_row(
            risk_display,
            f.category.value,
            f.value,
            f.source_url.split("/")[-1] if f.source_url else "",
            str(f.line_number) if f.line_number else "",
            f.suggestion,
        )

    _console.print(table)


def format_json(findings: list[Finding], pretty: bool = True) -> str:
    """Return findings as a JSON string."""
    data = [
        f.model_dump(mode="json")
        for f in findings
        if not f.is_duplicate
    ]
    return json.dumps(data, indent=2 if pretty else None)


def format_csv(findings: list[Finding]) -> str:
    """Return findings as CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "risk_score", "risk_label", "category", "value",
        "source_url", "line_number", "suggestion", "detector",
    ])
    for f in findings:
        if f.is_duplicate:
            continue
        writer.writerow([
            f.risk_score, f.risk_label.value, f.category.value, f.value,
            f.source_url, f.line_number, f.suggestion, f.detector,
        ])
    return output.getvalue()
