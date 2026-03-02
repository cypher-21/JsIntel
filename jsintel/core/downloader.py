"""Async HTTP downloader for JavaScript files."""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx
from rich.progress import Progress

from jsintel.core.config import settings
from jsintel.core.models import JsFile


async def download_js(
    url: str,
    client: httpx.AsyncClient,
    timeout: int | None = None,
) -> Optional[JsFile]:
    """Download a single JS file. Returns None on failure."""
    _timeout = timeout or settings.timeout
    try:
        response = await client.get(
            url,
            timeout=_timeout,
            follow_redirects=True,
        )
        response.raise_for_status()

        # Validate content size
        content = response.text
        if len(content.encode()) > settings.max_file_size:
            return None

        js_file = JsFile(
            url=url,
            raw_content=content,
            size=len(content.encode()),
        )
        js_file.compute_hash()
        return js_file

    except (httpx.HTTPError, httpx.TimeoutException, Exception):
        return None


async def download_batch(
    urls: list[str],
    concurrency: int | None = None,
    timeout: int | None = None,
    progress: Progress | None = None,
    task_id=None,
) -> list[JsFile]:
    """Download multiple JS files with bounded concurrency.

    Returns a list of successfully downloaded JsFile objects.
    """
    _concurrency = concurrency or settings.concurrency
    sem = asyncio.Semaphore(_concurrency)
    results: list[JsFile] = []

    async def _fetch(url: str) -> Optional[JsFile]:
        async with sem:
            result = await download_js(url, client, timeout)
            if progress and task_id is not None:
                progress.advance(task_id)
            return result

    headers = {"User-Agent": settings.user_agent}
    async with httpx.AsyncClient(headers=headers) as client:
        tasks = [_fetch(url) for url in urls]
        completed = await asyncio.gather(*tasks, return_exceptions=True)

    for item in completed:
        if isinstance(item, JsFile):
            results.append(item)

    return results
