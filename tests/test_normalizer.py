"""Tests for the JS normalizer."""

from __future__ import annotations

from jsintel.core.normalizer import is_minified, normalize


class TestNormalizer:
    def test_minified_detection(self, sample_minified_js):
        assert is_minified(sample_minified_js), "Should detect minified JS"

    def test_non_minified_detection(self, sample_app_js):
        assert not is_minified(sample_app_js), "Should not flag readable JS as minified"

    def test_normalize_minified(self, sample_minified_js):
        result = normalize(sample_minified_js)
        lines = result.strip().splitlines()
        assert len(lines) > 1, "Minified JS should be expanded to multiple lines"

    def test_normalize_readable(self, sample_app_js):
        result = normalize(sample_app_js)
        assert result.strip(), "Readable JS should pass through normalization"

    def test_normalize_empty(self):
        assert normalize("") == ""
        assert normalize("   ") == "   "

    def test_normalize_preserves_content(self, sample_minified_js):
        result = normalize(sample_minified_js)
        assert "hello" in result, "Should preserve string content"
        assert "function" in result, "Should preserve keywords"
