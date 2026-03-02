"""GraphQL endpoint and query/mutation detection."""

from __future__ import annotations

import re

from jsintel.core.models import Finding, FindingCategory, RiskLevel
from jsintel.detectors.base import BaseDetector

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# GraphQL endpoints
_GQL_ENDPOINT = re.compile(
    r"""["'`](/(?:graphql|gql|graphiql|playground|altair|voyager)[^\s"'`]*)["'`]""",
    re.IGNORECASE,
)

# Introspection
_INTROSPECTION = re.compile(
    r"""(?:__schema|__type|__typename|IntrospectionQuery)""",
    re.ASCII,
)

# query / mutation keywords in template literals or strings
_GQL_QUERY = re.compile(
    r"""(?:query|mutation|subscription)\s+\w+""",
    re.IGNORECASE,
)

# gql tagged template literal
_GQL_TAG = re.compile(
    r"""\bgql\s*`""",
    re.ASCII,
)


class GraphqlDetector(BaseDetector):
    """Detects GraphQL endpoints, queries, mutations, and introspection usage."""

    name = "graphql"
    category = "graphql"
    base_risk = 6

    def detect(self, content: str, source_url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()

        # GraphQL endpoints
        for match in _GQL_ENDPOINT.finditer(content):
            value = match.group(1)
            if value in seen:
                continue
            seen.add(value)
            line_num = self._find_line_number(content, match.start())
            findings.append(Finding(
                category=FindingCategory.GRAPHQL,
                detector=self.name,
                value=f"[GQL Endpoint] {value}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=7,
                risk_label=RiskLevel.HIGH,
                suggestion="GraphQL endpoint — test introspection, query depth, auth on mutations",
            ))

        # Introspection queries
        for match in _INTROSPECTION.finditer(content):
            value = match.group(0)
            line_num = self._find_line_number(content, match.start())
            key = f"introspection:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.GRAPHQL,
                detector=self.name,
                value=f"[GQL Introspection] {value}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=6,
                risk_label=RiskLevel.MEDIUM,
                suggestion="Introspection reference — try full introspection query",
            ))

        # Named queries / mutations
        for match in _GQL_QUERY.finditer(content):
            value = match.group(0).strip()
            line_num = self._find_line_number(content, match.start())
            key = f"gql_op:{value.lower()}"
            if key in seen:
                continue
            seen.add(key)
            risk = 7 if "mutation" in value.lower() else 5
            findings.append(Finding(
                category=FindingCategory.GRAPHQL,
                detector=self.name,
                value=f"[GQL Operation] {value}",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=risk,
                risk_label=RiskLevel.from_score(risk),
                suggestion="GQL operation — test for auth bypass, IDOR on variables"
                if "mutation" in value.lower()
                else "GQL query — check for data exposure",
            ))

        # gql`` tagged templates
        for match in _GQL_TAG.finditer(content):
            line_num = self._find_line_number(content, match.start())
            key = f"gql_tag:{line_num}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                category=FindingCategory.GRAPHQL,
                detector=self.name,
                value="[GQL Template] gql`` usage",
                context=self._extract_context(content, line_num),
                line_number=line_num,
                source_url=source_url,
                risk_score=4,
                risk_label=RiskLevel.MEDIUM,
                suggestion="GraphQL template — review query structure for sensitive fields",
            ))

        return findings
