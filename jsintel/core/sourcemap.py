"""Source map downloader and parser — extracts original source from .map files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin

import httpx

from jsintel.core.config import settings

# ---------------------------------------------------------------------------
# Source map reference detection
# ---------------------------------------------------------------------------

_SOURCEMAP_URL = re.compile(
    r"""//[#@]\s*sourceMappingURL\s*=\s*(\S+)""",
    re.ASCII,
)


@dataclass
class SourceMapResult:
    """Parsed source map content."""
    map_url: str
    sources: list[str] = field(default_factory=list)
    sources_content: list[str] = field(default_factory=list)
    original_file_count: int = 0


def find_sourcemap_url(js_content: str, js_url: str) -> Optional[str]:
    """Extract the source map URL from JS content.

    Returns the absolute URL of the source map, or None if not found.
    """
    match = _SOURCEMAP_URL.search(js_content)
    if not match:
        return None

    map_ref = match.group(1).strip()

    # Skip data URIs (inline source maps)
    if map_ref.startswith("data:"):
        return None

    # Resolve relative URLs
    if map_ref.startswith("http://") or map_ref.startswith("https://"):
        return map_ref

    return urljoin(js_url, map_ref)


async def download_sourcemap(
    map_url: str,
    timeout: int | None = None,
) -> Optional[SourceMapResult]:
    """Download and parse a source map file.

    Args:
        map_url: Absolute URL to the .map file.
        timeout: HTTP timeout in seconds.

    Returns:
        SourceMapResult with original sources, or None on failure.
    """
    _timeout = timeout or settings.timeout
    try:
        async with httpx.AsyncClient(
            headers={"User-Agent": settings.user_agent},
        ) as client:
            response = await client.get(
                map_url,
                timeout=_timeout,
                follow_redirects=True,
            )
            response.raise_for_status()

            # Validate size (source maps can be very large)
            content = response.text
            if len(content.encode()) > settings.max_file_size * 3:
                return None

            return parse_sourcemap(content, map_url)

    except (httpx.HTTPError, httpx.TimeoutException, Exception):
        return None


def parse_sourcemap(content: str, map_url: str) -> Optional[SourceMapResult]:
    """Parse source map JSON content.

    Standard source map format (v3):
    {
        "version": 3,
        "sources": ["src/app.js", "src/utils.js"],
        "sourcesContent": ["original source code...", ...],
        "mappings": "..."
    }
    """
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return None

    if not isinstance(data, dict):
        return None

    version = data.get("version")
    if version and version != 3:
        return None

    sources = data.get("sources", [])
    sources_content = data.get("sourcesContent", [])

    if not sources_content:
        return None

    # Filter out empty/null sources
    valid_sources: list[str] = []
    valid_content: list[str] = []

    for i, src_content in enumerate(sources_content):
        if src_content and isinstance(src_content, str) and len(src_content.strip()) > 10:
            source_name = sources[i] if i < len(sources) else f"source_{i}"
            valid_sources.append(source_name)
            valid_content.append(src_content)

    if not valid_content:
        return None

    return SourceMapResult(
        map_url=map_url,
        sources=valid_sources,
        sources_content=valid_content,
        original_file_count=len(valid_content),
    )
