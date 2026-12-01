"""Vector 2: Static Application Security Testing (SAST / CWE Engine)."""

import ast
from pathlib import Path
import re
from typing import List, Set

from gitguard.engine.models import Finding, Severity
from gitguard.git.diff import StagedFile

CREDENTIAL_VAR_RE = re.compile(r"(?i)(password|secret|api_key|apikey|token|access_key|auth_token)")


class SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, staged_lines: Set[int], file_path: Path, raw_lines: List[str]):
        self.staged_lines = staged_lines
        self.file_path = file_path
        self.raw_lines = raw_lines
        self.findings: List[Finding] = []

    def _get_snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.raw_lines):
            return self.raw_lines[lineno - 1].strip()
        return ""

    def visit_Call(self, node: ast.Call):
        # 1. CWE-89: SQL Injection check
        # Checking db.execute(...), cursor.execute(...), raw(...)
        method_name = ""
        if isinstance(node.func, ast.Attribute):
            method_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            method_name = node.func.id

        if method_name in ("execute", "executemany", "raw") and node.args:
            first_arg = node.args[0]
            if self._is_dynamic_string(first_arg):
                lineno = getattr(node, "lineno", 1)
                if lineno in self.staged_lines:
                    self.findings.append(
                        Finding(
                            id="CWE-89",
                            title="SQL Injection: Dynamic Query Construction Detected",
                            severity=Severity.CRITICAL,
                            file=self.file_path,
                            line=lineno,
                            column=getattr(node, "col_offset", 0) + 1,
                            snippet=self._get_snippet(lineno),
                            explanation="Dynamic string concatenation or formatting inside SQL query execution enables arbitrary SQL injection.",
                            fix_suggestion="Use parameterized query arguments (e.g. cursor.execute('SELECT * FROM tbl WHERE id = %s', (id,))) instead of string formatting.",
                            standard_id="CWE-89",
                        )
                    )

        # 2. CWE-78: OS Command Injection check
        # Checking os.system, os.popen, subprocess.run, subprocess.Popen, subprocess.call
        is_os_call = False
        if isinstance(node.func, ast.Attribute):
            val = node.func.value
            if isinstance(val, ast.Name):
                if val.id == "os" and node.func.attr in ("system", "popen"):
                    is_os_call = True
                elif val.id == "subprocess" and node.func.attr in ("run", "Popen", "call", "check_output"):
                    is_os_call = True

        if is_os_call and node.args:
            first_arg = node.args[0]
            # Check if command is dynamic or shell=True is passed with dynamic string
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if self._is_dynamic_string(first_arg) or has_shell_true:
                lineno = getattr(node, "lineno", 1)
                if lineno in self.staged_lines:
                    self.findings.append(
                        Finding(
                            id="CWE-78",
                            title="OS Command Injection: Unsanitized Execution Call Detected",
                            severity=Severity.CRITICAL,
                            file=self.file_path,
                            line=lineno,
                            column=getattr(node, "col_offset", 0) + 1,
                            snippet=self._get_snippet(lineno),
                            explanation="Passing dynamic strings or untrusted parameters to OS execution calls leads to arbitrary command injection.",
                            fix_suggestion="Pass argument lists without shell=True (e.g. subprocess.run(['cmd', arg1, arg2], check=True)).",
                            standard_id="CWE-78",
                        )
                    )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # 3. CWE-798: Hardcoded Credentials in Variable Assignment
        lineno = getattr(node, "lineno", 1)
        if lineno in self.staged_lines:
            # Check target variable names
            for target in node.targets:
                var_name = ""
                if isinstance(target, ast.Name):
                    var_name = target.id
                elif isinstance(target, ast.Attribute):
                    var_name = target.attr

                if var_name and CREDENTIAL_VAR_RE.search(var_name):
                    # Check if value is a hardcoded string constant
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value.strip()
                        if len(val) >= 4 and not val.startswith("ENV_") and not val.startswith("DUMMY_"):
                            self.findings.append(
                                Finding(
                                    id="CWE-798",
                                    title=f"Hardcoded Credential Assigned to Variable '{var_name}'",
                                    severity=Severity.HIGH,
                                    file=self.file_path,
                                    line=lineno,
                                    column=getattr(node, "col_offset", 0) + 1,
                                    snippet=self._get_snippet(lineno),
                                    explanation=f"Variable '{var_name}' is assigned a plaintext string literal, creating hardcoded secrets.",
                                    fix_suggestion=f"Load '{var_name}' via os.getenv('{var_name.upper()}') or a configuration secret store.",
                                    standard_id="CWE-798",
                                )
                            )

        self.generic_visit(node)

    def _is_dynamic_string(self, node: ast.AST) -> bool:
        """Determines if an AST node contains string concatenation, f-strings, or % formatting."""
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)):
                return True
        elif isinstance(node, ast.JoinedStr):  # f-string
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                return True
        return False


def scan_sast(staged_file: StagedFile) -> List[Finding]:
    """Runs Python AST static analysis across staged files."""
    if staged_file.is_binary or staged_file.is_deleted:
        return []

    # Currently AST engine runs on Python source files (.py)
    if not staged_file.path.name.endswith(".py"):
        return []

    staged_line_numbers = {lineno for lineno, _ in staged_file.staged_lines}
    if not staged_line_numbers:
        return []

    # Read the full file content to parse valid AST
    try:
        if staged_file.path.exists():
            source_text = staged_file.path.read_text(encoding="utf-8", errors="replace")
        else:
            # Construct synthetic source from staged lines
            source_text = "\n".join(content for _, content in staged_file.staged_lines)
    except Exception:
        return []

    try:
        tree = ast.parse(source_text, filename=str(staged_file.path))
    except SyntaxError:
        return []

    raw_lines = source_text.splitlines()
    visitor = SecurityASTVisitor(staged_line_numbers, staged_file.path, raw_lines)
    visitor.visit(tree)
    return visitor.findings
