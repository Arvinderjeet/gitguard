"""Base reporter for scan diagnostics and formats."""

import json
from typing import Any, List


def _safe_print(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        ascii_text = text.replace("✔", "[+]").replace("ℹ", "[*]").replace("✖", "[x]")
        print(ascii_text)


class Reporter:
    """Handles formatted output for findings."""

    @staticmethod
    def render(findings: List[Any], output_format: str, duration_secs: float) -> None:
        fmt = output_format.lower()
        if fmt == "text":
            if not findings:
                _safe_print(f"✔ GitGuard: 0 vulnerabilities found ({duration_secs:.2f}s)")
            else:
                _safe_print(f"✖ GitGuard: {len(findings)} vulnerability(ies) detected in {duration_secs:.2f}s:")
                for f in findings:
                    sev = getattr(f, "severity", "UNKNOWN")
                    sev_val = sev.value if hasattr(sev, "value") else str(sev)
                    title = getattr(f, "title", str(f))
                    file_p = getattr(f, "file", "")
                    line_no = getattr(f, "line", "")
                    _safe_print(f"  [{sev_val}] {title} ({file_p}:{line_no})")
        elif fmt == "json":
            serialized = [f.to_dict() if hasattr(f, "to_dict") else f for f in findings]
            print(json.dumps(serialized, indent=2))
        elif fmt == "sarif":
            rules = []
            results = []
            for f in findings:
                rule_id = getattr(f, "id", "UNKNOWN")
                rules.append({
                    "id": rule_id,
                    "name": getattr(f, "title", ""),
                    "shortDescription": {"text": getattr(f, "title", "")},
                })
                results.append({
                    "ruleId": rule_id,
                    "level": "error" if getattr(f, "severity", None) in ("HIGH", "CRITICAL") else "warning",
                    "message": {"text": getattr(f, "explanation", "")},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(getattr(f, "file", ""))},
                                "region": {"startLine": getattr(f, "line", 1), "startColumn": getattr(f, "column", 1)},
                            }
                        }
                    ],
                })
            sarif_payload = {
                "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "GitGuard",
                                "version": "0.1.0",
                                "rules": rules,
                            }
                        },
                        "results": results,
                    }
                ],
            }
            print(json.dumps(sarif_payload, indent=2))
        else:
            raise ValueError(f"Unsupported format: {output_format}")
