"""Shannon entropy calculator for secret detection."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Calculate the Shannon entropy of a string.

    Higher entropy (>4.5) suggests random/encoded content like tokens or keys.
    """
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def is_high_entropy(s: str, threshold: float = 4.5) -> bool:
    """Check if a string has high entropy (likely a secret/token)."""
    if len(s) < 8:
        return False
    return shannon_entropy(s) >= threshold
