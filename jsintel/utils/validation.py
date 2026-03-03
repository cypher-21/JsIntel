"""URL validation and security utilities for JSIntel.

Prevents SSRF attacks by blocking dangerous URL schemes and private IPs.
Only affects URL-based scanning — file uploads are NOT blocked.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


# Private/reserved IP ranges that should not be scanned
_PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local
    ipaddress.ip_network("0.0.0.0/8"),          # "This" network
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),            # IPv6 private
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
]

# Blocked URL schemes
_BLOCKED_SCHEMES = {"file", "ftp", "gopher", "data", "javascript", "vbscript"}

# Cloud metadata endpoints (SSRF targets)
_METADATA_HOSTS = {
    "169.254.169.254",         # AWS/GCP/Azure metadata
    "metadata.google.internal", # GCP
    "100.100.100.200",         # Alibaba Cloud
}


class URLValidationError(Exception):
    """Raised when a URL fails security validation."""
    pass


def validate_scan_url(url: str) -> str:
    """Validate a URL for safe scanning.

    Args:
        url: The URL to validate.

    Returns:
        The validated URL (stripped).

    Raises:
        URLValidationError: If the URL is dangerous.

    Note:
        This only applies to URL-based scanning.
        File uploads bypass this validation entirely.
    """
    url = url.strip()

    if not url:
        raise URLValidationError("Empty URL")

    # Parse URL
    try:
        parsed = urlparse(url)
    except Exception:
        raise URLValidationError(f"Invalid URL format: {url}")

    # Check scheme
    scheme = parsed.scheme.lower()
    if scheme in _BLOCKED_SCHEMES:
        raise URLValidationError(
            f"Blocked URL scheme '{scheme}://' — only http:// and https:// are allowed for scanning"
        )

    if scheme not in ("http", "https", ""):
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}://' — use http:// or https://"
        )

    # Check hostname
    hostname = parsed.hostname
    if not hostname:
        raise URLValidationError(f"No hostname in URL: {url}")

    # Check for cloud metadata endpoints
    if hostname in _METADATA_HOSTS:
        raise URLValidationError(
            f"Blocked: {hostname} is a cloud metadata endpoint (SSRF protection)"
        )

    # Check for private IP addresses
    try:
        ip = ipaddress.ip_address(hostname)
        for network in _PRIVATE_RANGES:
            if ip in network:
                raise URLValidationError(
                    f"Blocked: {hostname} is a private/reserved IP address (SSRF protection)"
                )
    except ValueError:
        # Not an IP address — it's a hostname, which is fine
        pass

    # Check for localhost variations
    if hostname.lower() in ("localhost", "localtest.me", "127.0.0.1", "::1", "0.0.0.0"):
        raise URLValidationError(
            f"Blocked: {hostname} resolves to localhost (SSRF protection)"
        )

    return url


def validate_scan_urls(urls: list[str]) -> tuple[list[str], list[str]]:
    """Validate a list of URLs, separating valid from invalid.

    Returns:
        Tuple of (valid_urls, error_messages).
    """
    valid = []
    errors = []

    for url in urls:
        try:
            valid.append(validate_scan_url(url))
        except URLValidationError as e:
            errors.append(str(e))

    return valid, errors
