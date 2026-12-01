"""Synthetic Vulnerability Test Matrix for GitGuard v1.0.0.

Asserts 100% detection rate across all seeded security weaknesses and
0 false-positive exit codes on clean codebases.
"""

from pathlib import Path
import tempfile
import unittest

from gitguard.engine.dependencies import init_cve_database, scan_dependencies
from gitguard.engine.iac import scan_dockerfile, scan_kubernetes_yaml
from gitguard.engine.models import Severity
from gitguard.engine.orchestrator import scan_staged_files
from gitguard.engine.sast import scan_sast
from gitguard.engine.secrets import scan_secrets
from gitguard.git.diff import StagedFile


class TestSyntheticVulnerabilityMatrix(unittest.TestCase):
    def test_seeded_secrets_and_entropy_100_percent_detection(self):
        """Asserts 100% detection across 10 known secret patterns and 5 high-entropy tokens."""
        seeded_secrets = [
            # 10 Known Token Patterns
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
            'AWS_KEY_2 = "AKIA9876543210ZYXWVU"',
            'GH_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"',
            'GH_ORG_TOKEN = "gho_1234567890abcdefghijklmnopqrstuvwxyz"',
            'STRIPE_KEY = "sk_live_1234567890abcdefghijklmn"',
            'SLACK_URL = "https://hooks.slack.com/services/T12345678/B12345678/1234567890abcdefghijklmn"',
            'OPENAI_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890abcdefghijkl"',
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN EC PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            # 5 High-Entropy Unstructured Secrets (H >= 4.6, len >= 20)
            'PASS_1 = "s#9!Kx@7$mPq&2*vLz0(aB5?c"',
            'PASS_2 = "xP7$qW9!kL2@mR5&vN8*tB4^y"',
            'PASS_3 = "zM4@bT8!wK1#pL9$vR6%nY2^x"',
            'PASS_4 = "rL9#kP2$vM8!wT5@bX1&yN7*q"',
            'PASS_5 = "qW8!zM2#vK9$pL5@tB1^yR7&x"',
        ]

        staged_lines = [(idx + 1, content) for idx, content in enumerate(seeded_secrets)]
        staged_file = StagedFile(path=Path("src/secrets_vault.py"), staged_lines=staged_lines)

        findings = scan_secrets(staged_file)

        # Assert all 15 seeded secrets were successfully detected
        detected_lines = {f.line for f in findings}
        self.assertEqual(len(detected_lines), 15, f"Expected 15 detected lines, got {len(detected_lines)}")
        self.assertEqual(detected_lines, set(range(1, 16)))

    def test_vulnerable_ast_sast_patterns(self):
        """Asserts detection of SQLi, OS Command Injection, and hardcoded credentials."""
        vulnerable_code = """import os
import subprocess

def query_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)

def execute_command(target_ip):
    os.system("ping -c 1 " + target_ip)

def run_backup():
    auth_token = "live_prod_super_secret_token_12345"
"""
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(vulnerable_code)
            temp_path = Path(f.name)

        try:
            staged = StagedFile(
                path=temp_path,
                staged_lines=[
                    (5, '    cursor.execute("SELECT * FROM users WHERE id = " + user_id)'),
                    (8, '    os.system("ping -c 1 " + target_ip)'),
                    (11, '    auth_token = "live_prod_super_secret_token_12345"'),
                ],
            )
            findings = scan_sast(staged)
            rule_ids = {f.id for f in findings}

            self.assertIn("CWE-89", rule_ids)  # SQL Injection
            self.assertIn("CWE-78", rule_ids)  # Command Injection
            self.assertIn("CWE-798", rule_ids) # Hardcoded Credential
            self.assertEqual(len(findings), 3)
        finally:
            temp_path.unlink(missing_ok=True)

    def test_outdated_lockfile_cves(self):
        """Asserts offline matching of known vulnerable dependency versions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cve.db"
            conn = init_cve_database(db_path)

            staged = StagedFile(
                path=Path("requirements.txt"),
                staged_lines=[
                    (1, "requests==2.28.0"),  # CVE-2023-32681
                    (2, "urllib3==1.26.5"),   # CVE-2023-45803
                    (3, "safe-lib==5.0.0"),   # Benign
                ],
            )
            findings = scan_dependencies(staged, db_conn=conn)
            cve_ids = {f.id for f in findings}

            self.assertIn("CVE-2023-32681", cve_ids)
            self.assertIn("CVE-2023-45803", cve_ids)
            self.assertEqual(len(findings), 2)
            conn.close()

    def test_iac_dockerfile_and_k8s_misconfigurations(self):
        """Asserts detection of Dockerfile root user, latest tags, port 22, and K8s privileged mode."""
        dockerfile_staged = StagedFile(
            path=Path("Dockerfile"),
            staged_lines=[
                (1, "FROM python:latest"),
                (2, "EXPOSE 22"),
                (3, "ENV AWS_SECRET_KEY=my_raw_secret_key_123"),
            ],
        )
        d_findings = scan_dockerfile(dockerfile_staged)
        d_ids = {f.id for f in d_findings}

        self.assertIn("IAC-DOCKER-001", d_ids) # Missing non-root USER
        self.assertIn("IAC-DOCKER-002", d_ids) # Unpinned :latest tag
        self.assertIn("IAC-DOCKER-003", d_ids) # Sensitive port 22 exposed
        self.assertIn("IAC-DOCKER-004", d_ids) # Hardcoded ENV secret

        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: c\n    securityContext:\n      privileged: true\n")
            k8s_path = Path(f.name)

        try:
            k8s_staged = StagedFile(
                path=k8s_path,
                staged_lines=[(7, "      privileged: true")],
            )
            k_findings = scan_kubernetes_yaml(k8s_staged)
            self.assertEqual(len(k_findings), 1)
            self.assertEqual(k_findings[0].id, "IAC-K8S-001")
        finally:
            k8s_path.unlink(missing_ok=True)

    def test_clean_codebase_zero_false_positives(self):
        """Asserts that secure code and infrastructure produce 0 findings."""
        clean_python_code = """import os
import subprocess

def secure_query(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

def secure_command(filename):
    subprocess.run(["ls", "-la", filename], check=True)

def secure_auth():
    api_key = os.getenv("APP_API_KEY")
"""
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(clean_python_code)
            temp_path = Path(f.name)

        try:
            clean_staged = [
                StagedFile(
                    path=temp_path,
                    staged_lines=[
                        (5, '    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
                        (8, '    subprocess.run(["ls", "-la", filename], check=True)'),
                        (11, '    api_key = os.getenv("APP_API_KEY")'),
                    ],
                ),
                StagedFile(
                    path=Path("requirements.txt"),
                    staged_lines=[(1, "requests==2.32.0"), (2, "urllib3==2.1.0")],
                ),
            ]
            findings = scan_staged_files(clean_staged)
            self.assertEqual(len(findings), 0, f"Expected 0 findings on clean codebase, got: {findings}")
        finally:
            temp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
