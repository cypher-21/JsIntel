"""Tests for new detectors — StringExtractor, Framework, Auth."""

import pytest

from jsintel.detectors.stringextractor import StringExtractorDetector
from jsintel.detectors.frameworks import FrameworkDetector
from jsintel.detectors.auth import AuthDetector


class TestStringExtractor:
    def setup_method(self):
        self.detector = StringExtractorDetector()

    def test_finds_template_literals(self):
        code = 'const url = `${baseUrl}/api/v2/users/${userId}/profile`;'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("[Template Literal]" in f.value for f in findings)

    def test_finds_config_values(self):
        code = '''
        const config = {
            apiUrl: "https://api.example.com/v2",
            secretKey: "sk_live_abc123xyz"
        };
        '''
        findings = self.detector.detect(code)
        assert len(findings) >= 2
        assert any("apiUrl" in f.value or "api" in f.value.lower() for f in findings)
        assert any("secretKey" in f.value or "secret" in f.value.lower() for f in findings)

    def test_finds_window_config(self):
        code = 'window.__APP_CONFIG__ = {"apiKey": "xxx", "baseUrl": "/api"};'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("Window Config" in f.value for f in findings)

    def test_finds_concat_paths(self):
        code = 'var endpoint = baseUrl + "/api/admin/users";'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("Concatenated" in f.value for f in findings)

    def test_finds_destructured_secrets(self):
        code = 'const { apiKey, secretToken, name } = config;'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("Destructured" in f.value for f in findings)


class TestFrameworkDetector:
    def setup_method(self):
        self.detector = FrameworkDetector()

    def test_finds_react_routes(self):
        code = '<Route path="/admin/dashboard" component={AdminPanel} />'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("/admin/dashboard" in f.value for f in findings)

    def test_finds_route_config(self):
        code = '{ path: "/api/internal/health", component: HealthCheck }'
        findings = self.detector.detect(code)
        assert len(findings) >= 1

    def test_finds_webpack(self):
        code = 'var modules = __webpack_require__(123);'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("Webpack" in f.value for f in findings)

    def test_finds_dynamic_import(self):
        code = 'const AdminModule = import("./admin/AdminPanel");'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("Dynamic Import" in f.value for f in findings)


class TestAuthDetector:
    def setup_method(self):
        self.detector = AuthDetector()

    def test_finds_jwt_decode(self):
        code = 'const payload = atob(token.split(".")[1]);'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("JWT" in f.value for f in findings)

    def test_finds_jwt_library(self):
        code = 'import jwtDecode from "jwt-decode";'
        findings = self.detector.detect(code)
        assert len(findings) >= 1

    def test_finds_hardcoded_jwt(self):
        code = 'const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any(f.risk_score >= 9 for f in findings)

    def test_finds_oauth_redirect(self):
        code = 'redirect_uri: "https://evil.com/callback"'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any("OAuth Redirect" in f.value for f in findings)

    def test_finds_api_versioning(self):
        code = '''
        fetch("/v1/users/admin");
        fetch("/v2/users/admin");
        '''
        findings = self.detector.detect(code)
        assert len(findings) >= 2
        # Older version should have higher risk
        v1 = [f for f in findings if "v1" in f.value]
        v2 = [f for f in findings if "v2" in f.value]
        if v1 and v2:
            assert v1[0].risk_score >= v2[0].risk_score

    def test_finds_oauth_client_secret(self):
        code = 'client_secret: "abcdef123456789xyz"'
        findings = self.detector.detect(code)
        assert len(findings) >= 1
        assert any(f.risk_score >= 9 for f in findings)
