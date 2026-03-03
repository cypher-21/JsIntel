"""Shannon entropy calculator for false-positive filtering.

High-entropy strings (> 3.5) are more likely to be real secrets/tokens.
Low-entropy strings are usually variable names, placeholders, or boilerplate.
"""

from __future__ import annotations

import math
import re
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy of a string.

    Returns:
        Float between 0.0 (all same char) and ~4.7 (for base64 charset).
        Empty strings return 0.0.
    """
    if not value:
        return 0.0

    counter = Counter(value)
    length = len(value)
    entropy = 0.0

    for count in counter.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)

    return round(entropy, 3)


def is_high_entropy(value: str, threshold: float = 3.5) -> bool:
    """Check if a value has high enough entropy to be a real secret."""
    return shannon_entropy(value) >= threshold


def extract_secret_value(matched_value: str) -> str:
    """Extract the actual secret portion from a matched string.

    For patterns like 'api_key=AKIAIOSFODNN7EXAMPLE', extract 'AKIAIOSFODNN7EXAMPLE'.
    For patterns like 'Bearer eyJhbG...', extract the token part.
    """
    # Try to extract value after common delimiters
    for delimiter in ["=", ":", "'", '"', " "]:
        if delimiter in matched_value:
            parts = matched_value.split(delimiter)
            # Take the longest part (likely the secret)
            candidate = max(parts, key=len).strip().strip("'\"`,; ")
            if len(candidate) >= 8:
                return candidate

    return matched_value


# ---------------------------------------------------------------------------
# Charset analysis — helps distinguish real secrets from code
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_ALPHA_ONLY_RE = re.compile(r"^[a-zA-Z]+$")


def looks_like_secret(value: str) -> bool:
    """Heuristic check: does this value look like a real secret?

    Returns True if the value has characteristics of a real secret:
    - High entropy
    - Mix of character types
    - Not a common word or variable name
    """
    clean = value.strip().strip("'\"`,; ")

    if len(clean) < 8:
        return False

    # All-alpha lowercase = probably a variable name
    if _ALPHA_ONLY_RE.match(clean) and clean.islower():
        return False

    # Check entropy
    ent = shannon_entropy(clean)

    # Very low entropy = repeated chars, not a secret
    if ent < 2.5:
        return False

    # Medium entropy + short = probably not a secret
    if ent < 3.5 and len(clean) < 20:
        return False

    # High entropy OR long base64/hex = likely a secret
    if ent >= 3.5:
        return True

    # Long hex/base64 strings are likely secrets even with moderate entropy
    if len(clean) >= 20 and (_HEX_RE.match(clean) or _BASE64_RE.match(clean)):
        return True

    return False
