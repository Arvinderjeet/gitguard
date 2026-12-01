"""Unit tests for Phase 1: Diff parsing and Git Hook lifecycle."""

from pathlib import Path
import tempfile
import unittest

from gitguard.git.diff import parse_hunk_header, parse_unified_diff
from gitguard.git.hook import run_init


class TestDiffParsing(unittest.TestCase):
    def test_parse_hunk_header_formats(self):
        hunk1 = parse_hunk_header("@@ -1,5 +1,10 @@ def main():")
        self.assertIsNotNone(hunk1)
        self.assertEqual(hunk1.old_start, 1)
        self.assertEqual(hunk1.old_lines, 5)
        self.assertEqual(hunk1.new_start, 1)
        self.assertEqual(hunk1.new_lines, 10)

        hunk2 = parse_hunk_header("@@ -42 +42,3 @@")
        self.assertIsNotNone(hunk2)
        self.assertEqual(hunk2.old_start, 42)
        self.assertEqual(hunk2.old_lines, 1)
        self.assertEqual(hunk2.new_start, 42)
        self.assertEqual(hunk2.new_lines, 3)

    def test_parse_unified_diff_single_file(self):
        raw_diff = """diff --git a/src/app.py b/src/app.py
index e69de29..49e29a9 100644
--- a/src/app.py
+++ b/src/app.py
@@ -10,0 +11,2 @@
+API_KEY = "AKIAIOSFODNN7EXAMPLE"
+print("Hello world")
"""
        files = parse_unified_diff(raw_diff)
        self.assertEqual(len(files), 1)
        f = files[0]
        self.assertEqual(f.path, Path("src/app.py"))
        self.assertFalse(f.is_deleted)
        self.assertFalse(f.is_binary)
        self.assertEqual(len(f.hunks), 1)
        self.assertEqual(f.hunks[0].new_start, 11)
        self.assertEqual(f.hunks[0].new_lines, 2)
        self.assertEqual(len(f.staged_lines), 2)
        self.assertEqual(f.staged_lines[0], (11, 'API_KEY = "AKIAIOSFODNN7EXAMPLE"'))
        self.assertEqual(f.staged_lines[1], (12, 'print("Hello world")'))

    def test_parse_unified_diff_multiple_files_with_binary_and_deletion(self):
        raw_diff = """diff --git a/old_script.py b/old_script.py
deleted file mode 100644
--- a/old_script.py
+++ /dev/null
@@ -1,3 +0,0 @@
-import os
-print("old")
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git a/auth.py b/auth.py
new file mode 100644
--- /dev/null
+++ b/auth.py
@@ -0,0 +1,2 @@
+def login():
+    pass
"""
        files = parse_unified_diff(raw_diff)
        self.assertEqual(len(files), 3)

        self.assertTrue(files[0].is_deleted)
        self.assertEqual(files[0].path, Path("old_script.py"))

        self.assertTrue(files[1].is_binary)
        self.assertEqual(files[1].path, Path("logo.png"))

        self.assertFalse(files[2].is_deleted)
        self.assertEqual(files[2].path, Path("auth.py"))
        self.assertEqual(len(files[2].staged_lines), 2)
        self.assertEqual(files[2].staged_lines[0], (1, "def login():"))
        self.assertEqual(files[2].staged_lines[1], (2, "    pass"))


class TestHookLifecycle(unittest.TestCase):
    def test_init_in_clean_git_repo(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            git_dir = repo_root / ".git"
            git_dir.mkdir()

            run_init(repo_root, force=False)

            hook = git_dir / "hooks" / "pre-commit"
            self.assertTrue(hook.exists())
            content = hook.read_text(encoding="utf-8")
            self.assertIn("gitguard scan --diff-only", content)

            config = repo_root / ".gitguard.yaml"
            self.assertTrue(config.exists())
            cfg_content = config.read_text(encoding="utf-8")
            self.assertIn('version: "1.0"', cfg_content)

    def test_init_chains_existing_hook_non_destructively(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            git_dir = repo_root / ".git"
            hooks_dir = git_dir / "hooks"
            hooks_dir.mkdir(parents=True)

            hook = hooks_dir / "pre-commit"
            hook.write_text("#!/bin/sh\necho 'running existing linter'\n", encoding="utf-8")

            run_init(repo_root, force=False)

            updated = hook.read_text(encoding="utf-8")
            self.assertIn("running existing linter", updated)
            self.assertIn("GitGuard Security Gate", updated)


if __name__ == "__main__":
    unittest.main()
