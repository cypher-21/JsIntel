"""Cloud resource leak detector — finds exposed cloud infrastructure identifiers."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

_CLOUD_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    # AWS S3 bucket names
    (re.compile(
        r"""(?:https?://)?(?:s3[.-][\w-]*\.amazonaws\.com/[\w.-]+"""
        r"""|[\w.-]+\.s3[.-][\w-]*\.amazonaws\.com"""
        r"""|arn:aws:s3:::[\w.-]+)""",
        re.IGNORECASE,
    ), 7, "AWS S3 bucket reference — check bucket ACL and permissions for public access"),

    # AWS account ID
    (re.compile(
        r"""\b\d{12}(?=\.(?:dkr\.ecr|s3|execute-api|lambda|iam|rds))""",
    ), 6, "AWS account ID exposed — may allow resource enumeration"),

    # GCP project ID patterns
    (re.compile(
        r"""(?:project[_-]?id|projectId)[\s:='"]+([a-z][a-z0-9-]{4,28}[a-z0-9])""",
        re.IGNORECASE,
    ), 5, "GCP project ID found — verify project access controls"),

    # GCP service account
    (re.compile(
        r"""[\w.-]+@[\w.-]+\.iam\.gserviceaccount\.com""",
    ), 7, "GCP service account email exposed — review IAM permissions"),

    # Firebase config
    (re.compile(
        r"""(?:firebase|firebaseConfig)\s*[\({=]\s*\{[\s\S]{0,500}?apiKey\s*:\s*['"]""",
        re.IGNORECASE,
    ), 6, "Firebase configuration with API key — ensure security rules restrict access"),

    # Firebase database URL
    (re.compile(
        r"""https://[\w-]+\.firebaseio\.com""",
    ), 6, "Firebase Realtime Database URL — verify database rules"),

    # Azure tenant / subscription IDs
    (re.compile(
        r"""(?:tenant[_-]?id|tenantId|subscription[_-]?id|subscriptionId)"""
        r"""[\s:='"]+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}""",
        re.IGNORECASE,
    ), 6, "Azure tenant/subscription ID exposed — verify access controls"),

    # Azure storage account
    (re.compile(
        r"""https?://[\w]+\.blob\.core\.windows\.net""",
    ), 6, "Azure Blob Storage endpoint — check container access level"),

    # Cloudflare Workers / Pages
    (re.compile(
        r"""https?://[\w-]+\.[\w-]+\.workers\.dev""",
    ), 4, "Cloudflare Worker endpoint found — part of attack surface"),

    # Docker registry
    (re.compile(
        r"""(?:docker\.io|gcr\.io|[\w-]+\.dkr\.ecr\.[\w-]+\.amazonaws\.com)/[\w./-]+:[\w.-]+""",
    ), 5, "Docker image reference with tag — may reveal internal infrastructure"),

    # Kubernetes config
    (re.compile(
        r"""(?:apiVersion|kind)\s*:\s*(?:v1|apps/v1|Deployment|Service|Ingress|ConfigMap)""",
        re.IGNORECASE,
    ), 5, "Kubernetes manifest in JS — may expose cluster configuration"),

    # Heroku app
    (re.compile(
        r"""https?://[\w-]+\.herokuapp\.com""",
    ), 4, "Heroku application URL — part of attack surface"),

    # Supabase
    (re.compile(
        r"""https?://[\w]+\.supabase\.co""",
    ), 5, "Supabase project URL found — verify Row Level Security policies"),
]


class CloudDetector(BaseDetector):
    """Detect exposed cloud resource identifiers and misconfigurations."""

    name = "cloud"
    category = "cloud_resource"
    base_risk = 6

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        for pattern, risk, suggestion in _CLOUD_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0).strip()[:150]
                if value in seen:
                    continue
                seen.add(value)

                line_num = self._find_line_number(content, match.start())
                findings.append(Finding(
                    category=FindingCategory.CLOUD,
                    detector=self.name,
                    value=value,
                    context=self._extract_context(content, line_num),
                    line_number=line_num,
                    source_url=source_url,
                    risk_score=risk,
                    risk_label=RiskLevel.from_score(risk),
                    suggestion=suggestion,
                ))

        return findings
