"""Unit tests for Phase 4: Automated Remediation Engine & Noise Reduction."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from gitguard.engine.filter import filter_findings, is_test_path, parse_line_ignores
from gitguard.engine.models import Finding, Severity
from gitguard.fix.engine import is_sensitive_filename, run_fix, update_gitignore
from gitguard.git.diff import StagedFile


class TestInlineSuppressions(unittest.TestCase):
    def test_parse_line_ignores(self):
        # Wildcard ignore
        self.assertEqual(parse_line_ignores("pass  # gitguard:ignore"), set())
        self.assertEqual(parse_line_ignores("const x = 1; // gitguard:ignore"), set())

        # Specific rule ignore
        self.assertEqual(parse_line_ignores("db.execute(q) # gitguard:ignore[CWE-89]"), {"CWE-89"})
        self.assertEqual(
            parse_line_ignores("key = 'val' // gitguard:ignore[SEC-AWS-001, CWE-798]"),
            {"SEC-AWS-001", "CWE-798"},
        )

        # No directive
        self.assertIsNone(parse_line_ignores("def normal_code():"))

    def test_filter_findings_with_inline_ignore(self):
        finding = Finding(
            id="CWE-89",
            title="SQL Injection",
            severity=Severity.CRITICAL,
            file=Path("query.py"),
            line=2,
            snippet='db.execute("SELECT " + x)  # gitguard:ignore[CWE-89]',
            explanation="SQLi",
        )
        staged_file = StagedFile(
            path=Path("query.py"),
            staged_lines=[(2, 'db.execute("SELECT " + x)  # gitguard:ignore[CWE-89]')],
        )

        filtered = filter_findings([finding], [staged_file])
        self.assertEqual(len(filtered), 0)

    def test_filter_findings_preceding_line_ignore(self):
        finding = Finding(
            id="CWE-89",
            title="SQL Injection",
            severity=Severity.CRITICAL,
            file=Path("query.py"),
            line=3,
            snippet='db.execute("SELECT " + x)',
            explanation="SQLi",
        )
        staged_file = StagedFile(
            path=Path("query.py"),
            staged_lines=[
                (2, "# gitguard:ignore[CWE-89]"),
                (3, 'db.execute("SELECT " + x)'),
            ],
        )

        filtered = filter_findings([finding], [staged_file])
        self.assertEqual(len(filtered), 0)

    def test_unmatched_rule_ignore_not_suppressed(self):
        finding = Finding(
            id="CWE-89",
            title="SQL Injection",
            severity=Severity.CRITICAL,
            file=Path("query.py"),
            line=2,
            snippet='db.execute("SELECT " + x)  # gitguard:ignore[CWE-78]',
            explanation="SQLi",
        )
        staged_file = StagedFile(
            path=Path("query.py"),
            staged_lines=[(2, 'db.execute("SELECT " + x)  # gitguard:ignore[CWE-78]')],
        )

        filtered = filter_findings([finding], [staged_file])
        self.assertEqual(len(filtered), 1)


class TestContextualTestFilter(unittest.TestCase):
    def test_is_test_path_detection(self):
        self.assertTrue(is_test_path(Path("tests/test_auth.py")))
        self.assertTrue(is_test_path(Path("src/components/button.spec.ts")))
        self.assertTrue(is_test_path(Path("fixtures/keys.json")))
        self.assertFalse(is_test_path(Path("src/api/auth.py")))
        self.assertFalse(is_test_path(Path("app.py")))

    def test_test_scope_entropy_suppressed(self):
        finding = Finding(
            id="SEC-ENTROPY-001",
            title="High Entropy Secret",
            severity=Severity.HIGH,
            file=Path("tests/test_client.py"),
            line=10,
            snippet='mock_token = "k9#vL2$pQ8*mZ1@wX5!bN7"',
            explanation="Entropy",
        )
        staged_file = StagedFile(path=Path("tests/test_client.py"))
        filtered = filter_findings([finding], [staged_file])
        self.assertEqual(len(filtered), 0)


class TestRemediationEngine(unittest.TestCase):
    def test_is_sensitive_filename(self):
        self.assertTrue(is_sensitive_filename(Path(".env")))
        self.assertTrue(is_sensitive_filename(Path(".env.local")))
        self.assertTrue(is_sensitive_filename(Path("id_rsa")))
        self.assertTrue(is_sensitive_filename(Path("cert.pem")))
        self.assertFalse(is_sensitive_filename(Path("main.py")))
        self.assertFalse(is_sensitive_filename(Path("README.md")))

    def test_update_gitignore(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            gitignore = repo_root / ".gitignore"
            gitignore.write_text("*.log\n", encoding="utf-8")

            # Add .env
            changed = update_gitignore(repo_root, {".env", "*.pem"}, dry_run=False)
            self.assertTrue(changed)

            content = gitignore.read_text(encoding="utf-8")
            self.assertIn(".env", content)
            self.assertIn("*.pem", content)
            self.assertIn("*.log", content)

            # Avoid duplicates on second run
            changed_again = update_gitignore(repo_root, {".env"}, dry_run=False)
            self.assertFalse(changed_again)

    def test_run_fix_unstage_and_patch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            # Initialize a real Git repository in tmpdir
            subprocess.run(["git", "init"], cwd=str(repo_root), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            # Configure git user for test repo
            subprocess.run(["git", "config", "user.name", "TestUser"], cwd=str(repo_root), check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_root), check=True)

            # Create and stage a dummy .env file
            env_file = repo_root / ".env"
            env_file.write_text("API_SECRET=supersecret123\n", encoding="utf-8")
            subprocess.run(["git", "add", ".env"], cwd=str(repo_root), check=True)

            # Verify it is staged
            status_before = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_root), stdout=subprocess.PIPE, text=True).stdout
            self.assertIn("A  .env", status_before)

            # Run fix
            code = run_fix(repo_root, dry_run=False)
            self.assertEqual(code, 0)

            # Check status after fix: .env must NOT be staged (no A .env), and .gitignore must be staged (A  .gitignore)
            status_after = subprocess.run(["git", "status", "--porcelain"], cwd=str(repo_root), stdout=subprocess.PIPE, text=True).stdout
            self.assertNotIn("A  .env", status_after)
            self.assertIn("A  .gitignore", status_after)

            # With --ignored, Git should report .env as ignored (!! .env)
            status_ignored = subprocess.run(["git", "status", "--porcelain", "--ignored"], cwd=str(repo_root), stdout=subprocess.PIPE, text=True).stdout
            self.assertIn(".env", status_ignored)


if __name__ == "__main__":
    unittest.main()
