"""Unit tests for Phase 3: Terminal UI, Commit Exit Gates & SARIF Exporter."""

import io
import json
from pathlib import Path
import unittest
from click.testing import CliRunner
from rich.console import Console

from gitguard.cli import cli
from gitguard.engine.models import Finding, Severity
from gitguard.reporter.sarif import export_sarif_json, generate_sarif
from gitguard.reporter.terminal import render_terminal_cards


class TestTerminalDiagnostics(unittest.TestCase):
    def test_render_clean_terminal(self):
        output_io = io.StringIO()
        # force_terminal=False strips ANSI color escape codes for clean text assertion
        test_console = Console(file=output_io, force_terminal=False, width=100)
        render_terminal_cards([], 0.05, out_console=test_console)
        rendered = output_io.getvalue()
        self.assertIn("0 vulnerabilities found", rendered)
        self.assertIn("GitGuard Gatekeeper", rendered)

    def test_render_findings_cards(self):
        sample_findings = [
            Finding(
                id="CWE-89",
                title="SQL Injection Detected",
                severity=Severity.CRITICAL,
                file=Path("src/auth.py"),
                line=42,
                column=10,
                snippet='cursor.execute("SELECT * FROM users WHERE name = " + user)',
                explanation="Raw string concatenation inside SQL statement enables arbitrary SQL execution.",
                fix_suggestion="Use parameterized query arguments: cursor.execute(..., (user,))",
                standard_id="CWE-89",
            ),
            Finding(
                id="IAC-DOCKER-002",
                title="Unpinned Docker Base Image",
                severity=Severity.MEDIUM,
                file=Path("Dockerfile"),
                line=1,
                column=1,
                snippet="FROM python:latest",
                explanation="Using :latest tag introduces mutable dependencies.",
                fix_suggestion="Pin base image to an immutable SHA256 digest or version tag.",
                standard_id="CIS-Docker-4.2",
            ),
        ]
        output_io = io.StringIO()
        test_console = Console(file=output_io, force_terminal=False, width=120)
        render_terminal_cards(sample_findings, 0.12, fail_on_severity=Severity.HIGH, out_console=test_console)
        rendered = output_io.getvalue()

        # Check for tactical elements
        self.assertIn("CRITICAL", rendered)
        self.assertIn("CWE-89", rendered)
        self.assertIn("auth.py", rendered)
        self.assertIn("COMMIT BLOCKED", rendered)
        self.assertIn("Safe Fix", rendered)


class TestSarifExporter(unittest.TestCase):
    def test_sarif_schema_structure(self):
        findings = [
            Finding(
                id="SEC-AWS-001",
                title="AWS Access Key ID Detected",
                severity=Severity.CRITICAL,
                file=Path("credentials.py"),
                line=15,
                column=5,
                snippet='AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
                explanation="Hardcoded AWS Access Key ID detected.",
                fix_suggestion="Rotate key and inject via environment variables.",
                standard_id="CWE-798",
            ),
            Finding(
                id="CVE-2023-32681",
                title="Requests Proxy Authorization Leak",
                severity=Severity.MEDIUM,
                file=Path("requirements.txt"),
                line=1,
                column=1,
                snippet="requests==2.28.0",
                explanation="Requests Proxy-Authorization leak vulnerability.",
                fix_suggestion="Upgrade requests to >= 2.31.0.",
                standard_id="CVE-2023-32681",
            ),
        ]
        sarif_json = export_sarif_json(findings)
        data = json.loads(sarif_json)

        # Assert schema conformance
        self.assertEqual(data["version"], "2.1.0")
        self.assertIn("runs", data)
        self.assertEqual(len(data["runs"]), 1)
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "GitGuard")

        # Check rules
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertIn("SEC-AWS-001", rule_ids)
        self.assertIn("CVE-2023-32681", rule_ids)

        # Check results
        self.assertEqual(len(run["results"]), 2)
        r0 = run["results"][0]
        self.assertEqual(r0["ruleId"], "SEC-AWS-001")
        self.assertEqual(r0["level"], "error")  # CRITICAL maps to error
        self.assertEqual(r0["locations"][0]["physicalLocation"]["region"]["startLine"], 15)

        r1 = run["results"][1]
        self.assertEqual(r1["ruleId"], "CVE-2023-32681")
        self.assertEqual(r1["level"], "warning")  # MEDIUM maps to warning


class TestGatekeeperExitCodes(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()

    def test_scan_diff_only_clean_exit_zero(self):
        # Empty / no staged diffs returns exit code 0
        result = self.runner.invoke(cli, ["scan", "--diff-only"])
        self.assertEqual(result.exit_code, 0)
        self.assertIn("0 staged changes detected", result.output)


if __name__ == "__main__":
    unittest.main()
