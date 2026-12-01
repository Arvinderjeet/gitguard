"""Unit test suite for Phase 2: The 4-Vector Scanning Engine."""

from pathlib import Path
import tempfile
import unittest

from gitguard.engine.dependencies import init_cve_database, scan_dependencies
from gitguard.engine.iac import scan_iac
from gitguard.engine.models import Severity
from gitguard.engine.orchestrator import scan_staged_files
from gitguard.engine.sast import scan_sast
from gitguard.engine.secrets import calculate_shannon_entropy, is_entropy_whitelisted, scan_secrets
from gitguard.git.diff import DiffHunk, StagedFile


class TestVector1Secrets(unittest.TestCase):
    def test_aws_key_detection(self):
        staged = StagedFile(
            path=Path("config.py"),
            staged_lines=[(1, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
        )
        findings = scan_secrets(staged)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, "SEC-AWS-001")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_github_token_detection(self):
        staged = StagedFile(
            path=Path(".env"),
            staged_lines=[(5, "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789")],
        )
        findings = scan_secrets(staged)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, "SEC-GITHUB-001")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_private_key_detection(self):
        staged = StagedFile(
            path=Path("id_rsa"),
            staged_lines=[(1, "-----BEGIN RSA PRIVATE KEY-----")],
        )
        findings = scan_secrets(staged)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].id, "SEC-PRIVKEY-001")

    def test_shannon_entropy_calculation(self):
        # Predictable low-entropy string
        low_ent = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        self.assertLess(calculate_shannon_entropy(low_ent), 1.0)

        # High-entropy random-like token
        high_ent = "k9#vL2$pQ8*mZ1@wX5!bN7"
        self.assertGreater(calculate_shannon_entropy(high_ent), 4.0)

    def test_uuid_entropy_whitelisting(self):
        uuid_str = "123e4567-e89b-12d3-a456-426614174000"
        self.assertTrue(is_entropy_whitelisted(uuid_str))
        staged = StagedFile(
            path=Path("data.json"),
            staged_lines=[(1, f'RECORD_ID = "{uuid_str}"')],
        )
        findings = scan_secrets(staged)
        self.assertEqual(len(findings), 0)


class TestVector2SAST(unittest.TestCase):
    def test_cwe89_sql_injection(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write('def get_user(db, u):\n    db.execute("SELECT * FROM users WHERE u = \'" + u)\n')
            temp_path = Path(f.name)

        try:
            staged = StagedFile(
                path=temp_path,
                staged_lines=[(2, '    db.execute("SELECT * FROM users WHERE u = \'" + u)')],
            )
            findings = scan_sast(staged)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "CWE-89")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
        finally:
            temp_path.unlink(missing_ok=True)

    def test_cwe78_command_injection(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write('import os\ndef ping(host):\n    os.system("ping " + host)\n')
            temp_path = Path(f.name)

        try:
            staged = StagedFile(
                path=temp_path,
                staged_lines=[(3, '    os.system("ping " + host)')],
            )
            findings = scan_sast(staged)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "CWE-78")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
        finally:
            temp_path.unlink(missing_ok=True)

    def test_cwe798_hardcoded_credentials(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write('def connect():\n    api_key = "prod_secret_token_live_12345"\n')
            temp_path = Path(f.name)

        try:
            staged = StagedFile(
                path=temp_path,
                staged_lines=[(2, '    api_key = "prod_secret_token_live_12345"')],
            )
            findings = scan_sast(staged)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "CWE-798")
            self.assertEqual(findings[0].severity, Severity.HIGH)
        finally:
            temp_path.unlink(missing_ok=True)


class TestVector3Dependencies(unittest.TestCase):
    def test_vulnerable_python_dependency_match(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "test_cve.db"
            conn = init_cve_database(db_file)

            staged = StagedFile(
                path=Path("requirements.txt"),
                staged_lines=[
                    (1, "requests==2.28.0"),
                    (2, "safe-package==1.0.0"),
                ],
            )
            findings = scan_dependencies(staged, db_conn=conn)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "CVE-2023-32681")
            self.assertEqual(findings[0].severity, Severity.MEDIUM)
            conn.close()


class TestVector4IaC(unittest.TestCase):
    def test_dockerfile_running_as_root(self):
        staged = StagedFile(
            path=Path("Dockerfile"),
            staged_lines=[
                (1, "FROM python:3.11-slim"),
                (2, "COPY . /app"),
            ],
        )
        findings = scan_iac(staged)
        # Missing USER directive flagged
        rule_ids = [f.id for f in findings]
        self.assertIn("IAC-DOCKER-001", rule_ids)

    def test_dockerfile_sensitive_port_exposed(self):
        staged = StagedFile(
            path=Path("Dockerfile"),
            staged_lines=[
                (1, "FROM python:3.11-slim"),
                (2, "EXPOSE 22"),
            ],
        )
        findings = scan_iac(staged)
        rule_ids = [f.id for f in findings]
        self.assertIn("IAC-DOCKER-003", rule_ids)

    def test_kubernetes_privileged_container(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n  - name: c1\n    securityContext:\n      privileged: true\n"
            )
            temp_path = Path(f.name)

        try:
            staged = StagedFile(
                path=temp_path,
                staged_lines=[(8, "      privileged: true")],
            )
            findings = scan_iac(staged)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].id, "IAC-K8S-001")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
        finally:
            temp_path.unlink(missing_ok=True)


class TestParallelOrchestrator(unittest.TestCase):
    def test_multi_vector_parallel_scan(self):
        staged_files = [
            StagedFile(
                path=Path("auth.py"),
                staged_lines=[(1, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
            ),
            StagedFile(
                path=Path("requirements.txt"),
                staged_lines=[(1, "requests==2.28.0")],
            ),
            StagedFile(
                path=Path("Dockerfile"),
                staged_lines=[(1, "FROM python:3.11"), (2, "EXPOSE 22")],
            ),
        ]
        findings = scan_staged_files(staged_files)
        # Should aggregate findings across all files
        self.assertGreater(len(findings), 2)
        # Top finding should be CRITICAL
        self.assertEqual(findings[0].severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
