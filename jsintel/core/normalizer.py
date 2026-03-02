"""JavaScript pretty-printing and normalization."""

from __future__ import annotations

import jsbeautifier


# jsbeautifier options for consistent output
_BEAUTIFIER_OPTS = jsbeautifier.default_options()
_BEAUTIFIER_OPTS.indent_size = 2
_BEAUTIFIER_OPTS.indent_char = " "
_BEAUTIFIER_OPTS.max_preserve_newlines = 2
_BEAUTIFIER_OPTS.preserve_newlines = True
_BEAUTIFIER_OPTS.keep_array_indentation = False
_BEAUTIFIER_OPTS.break_chained_methods = False
_BEAUTIFIER_OPTS.space_before_conditional = True
_BEAUTIFIER_OPTS.unescape_strings = False
_BEAUTIFIER_OPTS.wrap_line_length = 0
_BEAUTIFIER_OPTS.end_with_newline = True


def is_minified(content: str, threshold: int = 500) -> bool:
    """Heuristic: JS is considered minified if avg line length exceeds threshold."""
    lines = content.splitlines()
    if not lines:
        return False
    avg_len = sum(len(line) for line in lines) / len(lines)
    return avg_len > threshold


def normalize(raw_js: str) -> str:
    """Pretty-print / normalize JavaScript source.

    If the source appears already readable (not minified), it is returned
    mostly unchanged. Minified source is beautified for analysis.
    """
    if not raw_js or not raw_js.strip():
        return raw_js

    # Always beautify for consistency  — even non-minified code benefits
    # from normalized indentation for line-number-based analysis.
    try:
        return jsbeautifier.beautify(raw_js, _BEAUTIFIER_OPTS)
    except Exception:
        # If beautifier fails, return raw content
        return raw_js
