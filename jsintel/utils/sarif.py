"""SARIF 2.1.0 output generator for CI/CD integration.

Generates SARIF (Static Analysis Results Interchange Format) compatible
with GitHub Security tab, VS Code SARIF viewer, and other tools.
"""

from __future__ import annotations

from typing import Any

from jsintel.core.models import Finding, RiskLevel


# SARIF severity mapping
_SEVERITY_MAP = {
    RiskLevel.CRITICAL: "error",
    RiskLevel.HIGH: "error",
    RiskLevel.MEDIUM: "warning",
    RiskLevel.LOW: "note",
    RiskLevel.INFO: "note",
}

# SARIF security severity mapping
_SECURITY_SEVERITY_MAP = {
    RiskLevel.CRITICAL: "critical",
    RiskLevel.HIGH: "high",
    RiskLevel.MEDIUM: "medium",
    RiskLevel.LOW: "low",
    RiskLevel.INFO: "low",
}


def findings_to_sarif(
    findings: list[Finding],
    tool_name: str = "JSIntel",
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Convert findings to SARIF 2.1.0 format.

    Args:
        findings: List of Finding objects.
        tool_name: Name of the analysis tool.
        tool_version: Version of the tool.

    Returns:
        SARIF document as a dictionary.
    """
    # Build unique rules from detectors + categories
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for finding in findings:
        if finding.is_duplicate:
            continue

        rule_id = f"{finding.detector}/{finding.category.value}"

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": finding.category.value.replace("_", " ").title(),
                "shortDescription": {
                    "text": f"{finding.category.value} detection by {finding.detector}",
                },
                "defaultConfiguration": {
                    "level": _SEVERITY_MAP.get(finding.risk_label, "warning"),
                },
                "properties": {
                    "security-severity": str(finding.risk_score),
                    "tags": ["security", finding.category.value],
                },
            }

        # Build result
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEVERITY_MAP.get(finding.risk_label, "warning"),
            "message": {
                "text": f"{finding.value}\n\nSuggestion: {finding.suggestion}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.source_url,
                        },
                        "region": {
                            "startLine": finding.line_number or 1,
                        },
                    },
                }
            ],
            "properties": {
                "security-severity": _SECURITY_SEVERITY_MAP.get(
                    finding.risk_label, "medium"
                ),
                "risk_score": finding.risk_score,
            },
        }

        if finding.context:
            result["codeFlows"] = [
                {
                    "message": {"text": "Code context"},
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "location": {
                                        "message": {"text": finding.context[:500]},
                                        "physicalLocation": {
                                            "artifactLocation": {
                                                "uri": finding.source_url,
                                            },
                                            "region": {
                                                "startLine": finding.line_number or 1,
                                            },
                                        },
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]

        results.append(result)

    # Build SARIF document
    sarif: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/jsintel/jsintel",
                        "rules": list(rules_map.values()),
                    },
                },
                "results": results,
            }
        ],
    }

    return sarif
