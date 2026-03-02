"""Tests for all detector modules against sample JS data."""

from __future__ import annotations

from jsintel.core.models import FindingCategory
from jsintel.detectors.debug import DebugDetector
from jsintel.detectors.endpoints import EndpointDetector
from jsintel.detectors.graphql import GraphqlDetector
from jsintel.detectors.keywords import KeywordDetector
from jsintel.detectors.secrets import SecretDetector
from jsintel.detectors.sinks import SinkDetector
from jsintel.detectors.websocket import WebSocketDetector


class TestEndpointDetector:
    def test_finds_api_endpoints(self, sample_app_js):
        detector = EndpointDetector()
        findings = detector.detect(sample_app_js, "https://example.com/app.js")

        values = [f.value for f in findings]
        # Should find API paths
        assert any("/api/" in v for v in values), f"Expected API path in {values}"

    def test_finds_admin_endpoints(self, sample_app_js):
        detector = EndpointDetector()
        findings = detector.detect(sample_app_js)

        admin_findings = [f for f in findings if "admin" in f.value.lower()]
        assert len(admin_findings) > 0, "Should find admin endpoints"

    def test_no_findings_in_clean_js(self, sample_clean_js):
        detector = EndpointDetector()
        findings = detector.detect(sample_clean_js)
        assert len(findings) == 0, f"Expected no findings, got {len(findings)}"


class TestSecretDetector:
    def test_finds_aws_key(self, sample_app_js):
        detector = SecretDetector()
        findings = detector.detect(sample_app_js)

        aws = [f for f in findings if "AWS" in f.value]
        assert len(aws) > 0, "Should detect AWS key"

    def test_finds_jwt(self, sample_app_js):
        detector = SecretDetector()
        findings = detector.detect(sample_app_js)

        jwt = [f for f in findings if "JWT" in f.value]
        assert len(jwt) > 0, "Should detect JWT token"

    def test_finds_stripe_key(self, sample_app_js):
        detector = SecretDetector()
        findings = detector.detect(sample_app_js)

        stripe = [f for f in findings if "Stripe" in f.value]
        assert len(stripe) > 0, "Should detect Stripe key"

    def test_finds_db_connection(self, sample_app_js):
        detector = SecretDetector()
        findings = detector.detect(sample_app_js)

        db = [f for f in findings if "Database" in f.value or "mongodb" in f.value.lower()]
        assert len(db) > 0, "Should detect database connection string"

    def test_finds_password(self, sample_app_js):
        detector = SecretDetector()
        findings = detector.detect(sample_app_js)

        pwd = [f for f in findings if "Password" in f.value or "password" in f.value.lower()]
        assert len(pwd) > 0, "Should detect hardcoded password"

    def test_no_findings_in_clean_js(self, sample_clean_js):
        detector = SecretDetector()
        findings = detector.detect(sample_clean_js)
        assert len(findings) == 0


class TestSinkDetector:
    def test_finds_eval(self, sample_app_js):
        detector = SinkDetector()
        findings = detector.detect(sample_app_js)

        eval_findings = [f for f in findings if "eval" in f.value.lower()]
        assert len(eval_findings) > 0, "Should detect eval()"

    def test_finds_innerhtml(self, sample_app_js):
        detector = SinkDetector()
        findings = detector.detect(sample_app_js)

        inner = [f for f in findings if "innerHTML" in f.value]
        assert len(inner) > 0, "Should detect innerHTML"

    def test_finds_document_write(self, sample_app_js):
        detector = SinkDetector()
        findings = detector.detect(sample_app_js)

        dw = [f for f in findings if "document.write" in f.value]
        assert len(dw) > 0, "Should detect document.write"

    def test_finds_postmessage(self, sample_app_js):
        detector = SinkDetector()
        findings = detector.detect(sample_app_js)

        pm = [f for f in findings if "postMessage" in f.value or "message" in f.value.lower()]
        assert len(pm) > 0, "Should detect postMessage/message listener"

    def test_no_findings_in_clean_js(self, sample_clean_js):
        detector = SinkDetector()
        findings = detector.detect(sample_clean_js)
        assert len(findings) == 0


class TestKeywordDetector:
    def test_finds_admin_references(self, sample_app_js):
        detector = KeywordDetector()
        findings = detector.detect(sample_app_js)

        admin = [f for f in findings if f.category == FindingCategory.ADMIN]
        assert len(admin) > 0, "Should detect admin references"

    def test_finds_feature_flags(self, sample_app_js):
        detector = KeywordDetector()
        findings = detector.detect(sample_app_js)

        flags = [f for f in findings if f.category == FindingCategory.FEATURE_FLAG]
        assert len(flags) > 0, "Should detect feature flag references"

    def test_no_findings_in_clean_js(self, sample_clean_js):
        detector = KeywordDetector()
        findings = detector.detect(sample_clean_js)
        assert len(findings) == 0


class TestGraphqlDetector:
    def test_finds_gql_endpoint(self, sample_app_js):
        detector = GraphqlDetector()
        findings = detector.detect(sample_app_js)

        endpoints = [f for f in findings if "Endpoint" in f.value]
        assert len(endpoints) > 0, "Should detect GraphQL endpoint"

    def test_finds_mutations(self, sample_app_js):
        detector = GraphqlDetector()
        findings = detector.detect(sample_app_js)

        mutations = [f for f in findings if "mutation" in f.value.lower()]
        assert len(mutations) > 0, "Should detect GraphQL mutations"

    def test_finds_introspection(self, sample_app_js):
        detector = GraphqlDetector()
        findings = detector.detect(sample_app_js)

        intro = [f for f in findings if "Introspection" in f.value or "__schema" in f.value]
        assert len(intro) > 0, "Should detect introspection"


class TestWebSocketDetector:
    def test_finds_ws_urls(self, sample_app_js):
        detector = WebSocketDetector()
        findings = detector.detect(sample_app_js)

        ws = [f for f in findings if "wss://" in f.value or "ws://" in f.value]
        assert len(ws) > 0, "Should detect WebSocket URLs"

    def test_finds_socketio(self, sample_app_js):
        detector = WebSocketDetector()
        findings = detector.detect(sample_app_js)

        sio = [f for f in findings if "Socket.io" in f.value]
        assert len(sio) > 0, "Should detect Socket.io usage"


class TestDebugDetector:
    def test_finds_debug_flags(self, sample_app_js):
        detector = DebugDetector()
        findings = detector.detect(sample_app_js)

        debug = [f for f in findings if "Debug" in f.value or "debug" in f.value.lower()]
        assert len(debug) > 0, "Should detect debug flags"

    def test_finds_source_map(self, sample_app_js):
        detector = DebugDetector()
        findings = detector.detect(sample_app_js)

        sm = [f for f in findings if "Source Map" in f.value or ".map" in f.value]
        assert len(sm) > 0, "Should detect source map references"

    def test_finds_env_references(self, sample_app_js):
        detector = DebugDetector()
        findings = detector.detect(sample_app_js)

        env = [f for f in findings if "env" in f.value.lower() or "Environment" in f.value]
        assert len(env) > 0, "Should detect environment variable references"

    def test_finds_dev_comments(self, sample_app_js):
        detector = DebugDetector()
        findings = detector.detect(sample_app_js)

        comments = [f for f in findings if "Comment" in f.value or "TODO" in f.value or "FIXME" in f.value]
        assert len(comments) > 0, "Should detect TODO/FIXME comments"
