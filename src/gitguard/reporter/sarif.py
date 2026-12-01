"""OASIS SARIF v2.1.0 Generator for GitHub Code Scanning and GitLab CI."""

import json
from typing import Any, Dict, List

from gitguard import __version__
from gitguard.engine.models import Finding, Severity


def generate_sarif(findings: List[Finding]) -> Dict[str, Any]:
    """Generates schema-compliant OASIS SARIF v2.1.0 JSON dictionary."""
    rules_dict: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for finding in findings:
        # Determine SARIF level
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            sarif_level = "error"
        elif finding.severity == Severity.MEDIUM:
            sarif_level = "warning"
        else:
            sarif_level = "note"

        if finding.id not in rules_dict:
            rules_dict[finding.id] = {
                "id": finding.id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.explanation},
                "defaultConfiguration": {"level": sarif_level},
                "help": {
                    "text": finding.fix_suggestion or finding.explanation,
                    "markdown": f"**GitGuard Advisory**\n\n{finding.explanation}\n\n**Remediation:**\n`{finding.fix_suggestion}`",
                },
            }

        # Normalize relative file path
        rel_path = str(finding.file).replace("\\", "/")

        results.append(
            {
                "ruleId": finding.id,
                "level": sarif_level,
                "message": {"text": finding.explanation},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": rel_path},
                            "region": {
                                "startLine": max(1, finding.line),
                                "startColumn": max(1, finding.column),
                            },
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "GitGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/gitguard/gitguard",
                        "rules": list(rules_dict.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif_json(findings: List[Finding], indent: int = 2) -> str:
    """Exports findings as formatted SARIF JSON string."""
    sarif_data = generate_sarif(findings)
    return json.dumps(sarif_data, indent=indent)
