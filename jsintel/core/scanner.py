"""Scanner orchestrator — download → normalize → detect → score → store."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Callable, Optional

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
)

from jsintel.core.config import settings
from jsintel.core.downloader import download_batch
from jsintel.core.models import (
    Finding,
    JsFile,
    Scan,
    ScanResult,
    ScanStatus,
)
from jsintel.core.normalizer import normalize
from jsintel.core.sourcemap import download_sourcemap, find_sourcemap_url
from jsintel.db.database import init_db
from jsintel.db.queries import (
    get_known_hashes,
    insert_findings_batch,
    insert_js_file,
    insert_scan,
    update_scan_status,
)
from jsintel.detectors.auth import AuthDetector
from jsintel.detectors.base import BaseDetector
from jsintel.detectors.cloud import CloudDetector
from jsintel.detectors.cors import CorsDetector
from jsintel.detectors.custom import CustomDetector
from jsintel.detectors.debug import DebugDetector
from jsintel.detectors.dependency import DependencyDetector
from jsintel.detectors.endpoints import EndpointDetector
from jsintel.detectors.frameworks import FrameworkDetector
from jsintel.detectors.graphql import GraphqlDetector
from jsintel.detectors.keywords import KeywordDetector
from jsintel.detectors.prototype import PrototypePollutionDetector
from jsintel.detectors.scoring import score_findings
from jsintel.detectors.secrets import SecretDetector
from jsintel.detectors.sinks import SinkDetector
from jsintel.detectors.stringextractor import StringExtractorDetector
from jsintel.detectors.subdomain import SubdomainDetector
from jsintel.detectors.token import TokenSecurityDetector
from jsintel.detectors.websocket import WebSocketDetector
from jsintel.utils.dedup import deduplicate


# ---------------------------------------------------------------------------
# Default detector registry
# ---------------------------------------------------------------------------

def get_default_detectors() -> list[BaseDetector]:
    """Return all built-in detectors."""
    return [
        StringExtractorDetector(),  # runs first — enriches with hidden strings
        EndpointDetector(),
        SecretDetector(),
        SinkDetector(),
        KeywordDetector(),
        GraphqlDetector(),
        WebSocketDetector(),
        DebugDetector(),
        FrameworkDetector(),
        AuthDetector(),
        CorsDetector(),
        PrototypePollutionDetector(),
        CloudDetector(),
        SubdomainDetector(),
        TokenSecurityDetector(),
        DependencyDetector(),
        CustomDetector(),  # runs last — user-defined patterns
    ]


class Scanner:
    """Main scan orchestrator.

    Pipeline: download → normalize → source-map → detect → score → deduplicate → store
    """

    def __init__(
        self,
        detectors: list[BaseDetector] | None = None,
        console: Console | None = None,
    ) -> None:
        self.detectors = detectors or get_default_detectors()
        self.console = console or Console()

    async def run_scan(
        self,
        urls: list[str],
        concurrency: int | None = None,
        timeout: int | None = None,
        progress_callback: Optional[Callable[[str, int, int], None]] = None,
    ) -> ScanResult:
        """Run a full scan pipeline on the given URLs.

        Args:
            urls: List of JS file URLs to analyze.
            concurrency: Max concurrent downloads.
            timeout: HTTP timeout per request.
            progress_callback: Optional callback(stage, current, total).

        Returns:
            ScanResult with all findings.
        """
        # Initialize
        settings.ensure_dirs()
        init_db()

        scan = Scan(
            urls=urls,
            total_urls=len(urls),
            status=ScanStatus.RUNNING,
        )
        insert_scan(scan)

        all_findings: list[Finding] = []
        js_files: list[JsFile] = []

        try:
            # --- Hash-based skip: load known hashes ---
            known_hashes = get_known_hashes()

            # --- Stage 1: Download ---
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold cyan]Downloading...[/bold cyan]"),
                BarColumn(bar_width=40),
                MofNCompleteColumn(),
                TimeRemainingColumn(),
                console=self.console,
                transient=True,
            ) as progress:
                task_id = progress.add_task("download", total=len(urls))
                downloaded = await download_batch(
                    urls,
                    concurrency=concurrency,
                    timeout=timeout,
                    progress=progress,
                    task_id=task_id,
                )

            self.console.print(
                f"  [green]✓[/green] Downloaded {len(downloaded)}/{len(urls)} files"
            )

            if not downloaded:
                scan.status = ScanStatus.COMPLETED
                scan.completed_at = datetime.now(timezone.utc).isoformat()
                update_scan_status(
                    scan.id, ScanStatus.COMPLETED,
                    completed_at=scan.completed_at,
                )
                return ScanResult(scan=scan)

            # --- Stage 2: Normalize & Analyze ---
            skipped_count = 0
            sourcemap_count = 0

            with Progress(
                SpinnerColumn(),
                TextColumn("[bold cyan]Analyzing...[/bold cyan]"),
                BarColumn(bar_width=40),
                MofNCompleteColumn(),
                console=self.console,
                transient=True,
            ) as progress:
                task_id = progress.add_task("analyze", total=len(downloaded))

                for js_file in downloaded:
                    js_file.scan_id = scan.id

                    # --- Hash-based skip ---
                    if js_file.url in known_hashes:
                        if js_file.content_hash == known_hashes[js_file.url]:
                            skipped_count += 1
                            progress.advance(task_id)
                            continue

                    # Normalize
                    js_file.normalized_content = normalize(js_file.raw_content)

                    # Store JS file
                    insert_js_file(js_file)
                    js_files.append(js_file)

                    # Run all detectors on main content
                    content = js_file.normalized_content or js_file.raw_content
                    file_findings = self._run_detectors(
                        content, js_file.url, scan.id, js_file.id
                    )
                    all_findings.extend(file_findings)

                    # --- Source map exploitation ---
                    map_url = find_sourcemap_url(content, js_file.url)
                    if map_url:
                        map_result = await download_sourcemap(map_url, timeout)
                        if map_result and map_result.sources_content:
                            sourcemap_count += 1
                            for i, src_content in enumerate(map_result.sources_content):
                                src_name = map_result.sources[i] if i < len(map_result.sources) else f"source_{i}"
                                src_url = f"{js_file.url} [SourceMap: {src_name}]"
                                sm_findings = self._run_detectors(
                                    src_content, src_url, scan.id, js_file.id
                                )
                                all_findings.extend(sm_findings)

                    progress.advance(task_id)

            if skipped_count > 0:
                self.console.print(
                    f"  [dim]↳ {skipped_count} file(s) skipped (unchanged)[/dim]"
                )
            if sourcemap_count > 0:
                self.console.print(
                    f"  [green]✓[/green] Analyzed {sourcemap_count} source map(s)"
                )

            # --- Stage 3: Score & Deduplicate ---
            all_findings = score_findings(all_findings)
            all_findings = deduplicate(all_findings)

            # --- Stage 4: Store findings ---
            insert_findings_batch(all_findings)

            # Update scan status
            unique_count = len([f for f in all_findings if not f.is_duplicate])
            scan.status = ScanStatus.COMPLETED
            scan.finding_count = unique_count
            scan.processed_urls = len(downloaded)
            scan.completed_at = datetime.now(timezone.utc).isoformat()
            update_scan_status(
                scan.id, ScanStatus.COMPLETED,
                processed_urls=scan.processed_urls,
                finding_count=unique_count,
                completed_at=scan.completed_at,
            )

            self.console.print(
                f"  [green]✓[/green] Analysis complete — "
                f"[bold]{unique_count}[/bold] unique findings"
            )

        except Exception as e:
            scan.status = ScanStatus.FAILED
            scan.error_message = str(e)
            update_scan_status(
                scan.id, ScanStatus.FAILED,
                error_message=str(e),
            )
            self.console.print(f"  [red]✗[/red] Scan failed: {e}")

        return ScanResult(
            scan=scan,
            js_files=js_files,
            findings=all_findings,
        )

    def _run_detectors(
        self,
        content: str,
        source_url: str,
        scan_id: str,
        js_file_id: str,
    ) -> list[Finding]:
        """Run all detectors on a piece of content."""
        findings: list[Finding] = []
        for detector in self.detectors:
            try:
                detector_findings = detector.detect(content, source_url)
                for f in detector_findings:
                    f.scan_id = scan_id
                    f.js_file_id = js_file_id
                findings.extend(detector_findings)
            except Exception:
                # Individual detector failure shouldn't crash the scan
                pass
        return findings


def run_scan_sync(
    urls: list[str],
    concurrency: int | None = None,
    timeout: int | None = None,
) -> ScanResult:
    """Synchronous wrapper for Scanner.run_scan()."""
    scanner = Scanner()
    return asyncio.run(scanner.run_scan(urls, concurrency, timeout))
