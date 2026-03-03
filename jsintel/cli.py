"""JSIntel CLI — typer-based command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from jsintel import __version__
from jsintel.core.scanner import run_scan_sync
from jsintel.db.queries import (
    clear_all,
    ensure_db,
    get_findings,
    get_stats,
)
from jsintel.utils.formatters import format_csv, format_json, format_table

# ---------------------------------------------------------------------------
# CLI app
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="jsintel",
    help="JavaScript Intelligence Engine — extract attack surface from JS files.",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
)

console = Console()


def _banner() -> None:
    """Print the JSIntel banner."""
    banner_text = Text()
    banner_text.append("  ╦ ╔═╗ ╦ ╔╗╔ ╔╦╗ ╔═╗ ╦  \n", style="bold cyan")
    banner_text.append("  ║ ╚═╗ ║ ║║║  ║  ║╣  ║  \n", style="bold cyan")
    banner_text.append(" ═╝ ╚═╝ ╩ ╝╚╝  ╩  ╚═╝ ╩═╝\n", style="bold cyan")
    banner_text.append(f"  v{__version__} — JS Intelligence Engine", style="dim")
    console.print(Panel(banner_text, border_style="cyan", expand=False))


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"jsintel v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """JavaScript Intelligence Engine for Bug Hunting."""
    pass


# ---------------------------------------------------------------------------
# scan command
# ---------------------------------------------------------------------------

@app.command()
def scan(
    urls: list[str] = typer.Argument(
        None,
        help="One or more JS URLs to scan.",
    ),
    file: Optional[Path] = typer.Option(
        None, "--file", "-f",
        help="File containing URLs (one per line).",
    ),
    stdin: bool = typer.Option(
        False, "--stdin", "-s",
        help="Read URLs from stdin (pipe from gau/wayback).",
    ),
    concurrency: int = typer.Option(
        10, "--concurrency", "-c",
        help="Max concurrent downloads.",
    ),
    timeout: int = typer.Option(
        30, "--timeout", "-t",
        help="HTTP timeout per request (seconds).",
    ),
    output_format: str = typer.Option(
        "table", "--format", "-o",
        help="Output format: table, json, csv.",
    ),
    min_risk: int = typer.Option(
        1, "--risk-min", "-r",
        help="Minimum risk score to display (1-10).",
    ),
) -> None:
    """Scan JavaScript files for intelligence findings."""
    _banner()

    # Collect URLs
    all_urls: list[str] = []

    if urls:
        all_urls.extend(urls)

    if file:
        if not file.exists():
            console.print(f"[red]Error:[/red] File not found: {file}")
            raise typer.Exit(1)
        all_urls.extend(
            line.strip()
            for line in file.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        )

    if stdin or not sys.stdin.isatty():
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith("#"):
                all_urls.append(line)

    # Deduplicate URLs
    all_urls = list(dict.fromkeys(all_urls))

    if not all_urls:
        console.print("[red]Error:[/red] No URLs provided. Use positional args, --file, or --stdin.")
        raise typer.Exit(1)

    console.print(f"\n  [bold]Scanning {len(all_urls)} URL(s)...[/bold]\n")

    # Run scan
    result = run_scan_sync(all_urls, concurrency=concurrency, timeout=timeout)

    # Filter by risk
    display_findings = [
        f for f in result.findings
        if f.risk_score >= min_risk and not f.is_duplicate
    ]

    if not display_findings:
        console.print("\n  [dim]No findings above the risk threshold.[/dim]")
        raise typer.Exit(0)

    # Output
    console.print()
    if output_format == "json":
        console.print(format_json(display_findings))
    elif output_format == "csv":
        console.print(format_csv(display_findings))
    else:
        format_table(display_findings, console)

    # Summary
    console.print(
        f"\n  [bold green]Scan complete:[/bold green] "
        f"{result.total_findings} unique findings "
        f"({result.critical_count} critical, {result.high_count} high)\n"
    )

    # Exit code: 2 if findings exist (useful for CI/CD)
    if result.critical_count > 0 or result.high_count > 0:
        raise typer.Exit(2)


# ---------------------------------------------------------------------------
# findings command
# ---------------------------------------------------------------------------

@app.command()
def findings(
    scan_id: Optional[str] = typer.Option(
        None, "--scan", "-s",
        help="Filter by scan ID.",
    ),
    category: Optional[str] = typer.Option(
        None, "--category", "-c",
        help="Filter by category (endpoint, secret, dangerous_sink, etc.).",
    ),
    min_risk: int = typer.Option(
        1, "--risk-min", "-r",
        help="Minimum risk score (1-10).",
    ),
    output_format: str = typer.Option(
        "table", "--format", "-o",
        help="Output format: table, json, csv.",
    ),
    limit: int = typer.Option(
        100, "--limit", "-l",
        help="Max findings to display.",
    ),
) -> None:
    """Query and display stored findings."""
    ensure_db()
    results = get_findings(
        scan_id=scan_id,
        category=category,
        min_risk=min_risk,
        limit=limit,
    )

    if not results:
        console.print("[dim]No findings found.[/dim]")
        raise typer.Exit(0)

    if output_format == "json":
        console.print(format_json(results))
    elif output_format == "csv":
        console.print(format_csv(results))
    else:
        format_table(results, console)


# ---------------------------------------------------------------------------
# export command
# ---------------------------------------------------------------------------

@app.command()
def export(
    output: Path = typer.Option(
        ..., "--output", "-o",
        help="Output file path.",
    ),
    output_format: str = typer.Option(
        "json", "--format", "-f",
        help="Export format: json, csv.",
    ),
    scan_id: Optional[str] = typer.Option(
        None, "--scan", "-s",
        help="Filter by scan ID.",
    ),
    min_risk: int = typer.Option(
        1, "--risk-min", "-r",
        help="Minimum risk score.",
    ),
) -> None:
    """Export findings to a file (JSON or CSV)."""
    ensure_db()
    results = get_findings(scan_id=scan_id, min_risk=min_risk, limit=10000)

    if output_format == "csv":
        content = format_csv(results)
    else:
        content = format_json(results)

    output.write_text(content, encoding="utf-8")
    console.print(
        f"[green]✓[/green] Exported {len(results)} findings to {output}"
    )


# ---------------------------------------------------------------------------
# stats command
# ---------------------------------------------------------------------------

@app.command()
def stats() -> None:
    """Show overview statistics."""
    ensure_db()
    data = get_stats()

    console.print(Panel(
        f"[bold]Total Scans:[/bold] {data['total_scans']}\n"
        f"[bold]Total JS Files:[/bold] {data['total_js_files']}\n"
        f"[bold]Total Findings:[/bold] {data['total_findings']}\n\n"
        f"[bold]By Category:[/bold]\n"
        + "\n".join(f"  {k}: {v}" for k, v in data["by_category"].items())
        + "\n\n[bold]By Risk:[/bold]\n"
        + "\n".join(f"  {k}: {v}" for k, v in data["by_risk"].items()),
        title="[bold cyan]JSIntel Statistics[/bold cyan]",
        border_style="cyan",
    ))


# ---------------------------------------------------------------------------
# dashboard command
# ---------------------------------------------------------------------------

@app.command()
def dashboard(
    host: str = typer.Option(
        "127.0.0.1", "--host",
        help="Dashboard host (default: 127.0.0.1 for local-only).",
    ),
    port: int = typer.Option(
        8337, "--port", "-p",
        help="Dashboard port.",
    ),
) -> None:
    """Launch the local web dashboard."""
    import uvicorn

    ensure_db()
    _banner()
    console.print(
        f"\n  [bold green]Dashboard:[/bold green] http://{host}:{port}\n"
        f"  [dim]Press Ctrl+C to stop.[/dim]\n"
    )
    uvicorn.run(
        "jsintel.dashboard.app:app",
        host=host,
        port=port,
        log_level="warning",
    )


# ---------------------------------------------------------------------------
# clear command
# ---------------------------------------------------------------------------

@app.command()
def clear(
    confirm: bool = typer.Option(
        False, "--yes", "-y",
        help="Skip confirmation prompt.",
    ),
) -> None:
    """Clear all stored data (scans, files, findings)."""
    if not confirm:
        typer.confirm("Delete ALL stored data?", abort=True)

    ensure_db()
    clear_all()
    console.print("[green]✓[/green] All data cleared.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app()
