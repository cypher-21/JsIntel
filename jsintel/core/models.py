"""Pydantic models for scans, JS files, and findings."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from uuid import uuid4

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class FindingCategory(str, Enum):
    """Categories of intelligence findings."""
    ENDPOINT = "endpoint"
    SECRET = "secret"
    SINK = "dangerous_sink"
    KEYWORD = "sensitive_keyword"
    GRAPHQL = "graphql"
    WEBSOCKET = "websocket"
    DEBUG = "debug_info"
    FEATURE_FLAG = "feature_flag"
    INTERNAL_URL = "internal_url"
    ADMIN = "admin_reference"
    FRAMEWORK = "framework"
    AUTH = "auth"
    CORS = "cors"
    CLOUD = "cloud_resource"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    SUBDOMAIN = "subdomain"
    TOKEN_SECURITY = "token_security"
    DEPENDENCY = "dependency"


class RiskLevel(str, Enum):
    """Human-readable risk labels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_score(cls, score: int) -> RiskLevel:
        if score >= 9:
            return cls.CRITICAL
        elif score >= 7:
            return cls.HIGH
        elif score >= 4:
            return cls.MEDIUM
        elif score >= 2:
            return cls.LOW
        return cls.INFO


class ScanStatus(str, Enum):
    """Lifecycle states of a scan."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# ---------------------------------------------------------------------------
# Core models
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    """A single intelligence finding extracted from JavaScript."""
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    category: FindingCategory
    detector: str  # name of the detector that found it
    value: str  # the extracted value (URL, key, pattern, etc.)
    context: str = ""  # surrounding code for manual review
    line_number: int = 0
    source_url: str = ""
    risk_score: int = 1  # 1-10
    risk_label: RiskLevel = RiskLevel.INFO
    suggestion: str = ""  # manual test recommendation
    is_duplicate: bool = False
    scan_id: str = ""
    js_file_id: str = ""
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def dedup_key(self) -> str:
        """Return a key for deduplication."""
        return hashlib.md5(
            f"{self.category.value}:{self.value}".encode()
        ).hexdigest()


class JsFile(BaseModel):
    """A downloaded JavaScript file."""
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    url: str
    raw_content: str = ""
    normalized_content: str = ""
    size: int = 0
    content_hash: str = ""
    scan_id: str = ""
    downloaded_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def compute_hash(self) -> str:
        self.content_hash = hashlib.sha256(self.raw_content.encode()).hexdigest()
        return self.content_hash


class Scan(BaseModel):
    """A scan job."""
    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    status: ScanStatus = ScanStatus.PENDING
    urls: list[str] = Field(default_factory=list)
    total_urls: int = 0
    processed_urls: int = 0
    finding_count: int = 0
    error_message: str = ""
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: Optional[str] = None


class ScanResult(BaseModel):
    """Result bundle after a scan completes."""
    scan: Scan
    js_files: list[JsFile] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len([f for f in self.findings if not f.is_duplicate])

    @property
    def critical_count(self) -> int:
        return len([f for f in self.findings
                    if f.risk_label == RiskLevel.CRITICAL and not f.is_duplicate])

    @property
    def high_count(self) -> int:
        return len([f for f in self.findings
                    if f.risk_label == RiskLevel.HIGH and not f.is_duplicate])
