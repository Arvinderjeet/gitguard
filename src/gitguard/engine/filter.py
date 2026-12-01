"""Noise reduction, inline comment suppression, and contextual false-positive filters."""

from pathlib import Path
import re
from typing import Dict, List, Optional, Set

from gitguard.engine.models import Finding
from gitguard.git.diff import StagedFile

# Regex for inline ignore directives: # gitguard:ignore or // gitguard:ignore[rule-id]
IGNORE_DIRECTIVE_RE = re.compile(
    r"(?:#|//)\s*gitguard:ignore(?:\[([a-zA-Z0-9_\-,\s]+)\])?",
    re.IGNORECASE,
)

# Test directories and file suffixes to filter benign mocks
TEST_PATH_PARTS = {"tests", "test", "fixtures", "mocks", "testing", "spec"}
TEST_FILENAME_RE = re.compile(r"^(?:test_.*|.*_test\.[a-zA-Z0-9]+|.*\.spec\.[a-zA-Z0-9]+|.*\.test\.[a-zA-Z0-9]+)$", re.IGNORECASE)
MOCK_IDENTIFIER_RE = re.compile(r"(?i)\b(?:mock|dummy|fake|sample|test|example)\b")


def is_test_path(file_path: Path) -> bool:
    """Detects if file resides in a test directory or matches test file naming patterns."""
    parts = {p.lower() for p in file_path.parts}
    if parts.intersection(TEST_PATH_PARTS):
        return True
    return bool(TEST_FILENAME_RE.match(file_path.name))


def parse_line_ignores(line_content: str) -> Optional[Set[str]]:
    """Extracts suppressed rule IDs from an inline comment. Returns empty set for wildcard ignore."""
    m = IGNORE_DIRECTIVE_RE.search(line_content)
    if not m:
        return None
    rules_group = m.group(1)
    if not rules_group:
        return set()  # Wildcard ignore: suppresses all rules on this line
    return {r.strip().upper() for r in rules_group.split(",") if r.strip()}


def build_file_line_map(staged_file: StagedFile) -> Dict[int, str]:
    """Builds a map from 1-based line number to content for fast lookup."""
    line_map: Dict[int, str] = dict(staged_file.staged_lines)
    # If full file exists on disk, read it to inspect unmodified preceding lines
    if staged_file.path.exists():
        try:
            full_lines = staged_file.path.read_text(encoding="utf-8", errors="replace").splitlines()
            for idx, text in enumerate(full_lines, start=1):
                if idx not in line_map:
                    line_map[idx] = text
        except Exception:
            pass
    return line_map


def filter_findings(findings: List[Finding], staged_files: List[StagedFile]) -> List[Finding]:
    """Filters out findings that match inline suppressions or test-scope false-positives."""
    if not findings:
        return []

    # Map staged files by normalized path string for quick lookup
    files_map = {str(sf.path).replace("\\", "/"): sf for sf in staged_files}
    line_maps: Dict[str, Dict[int, str]] = {}

    filtered: List[Finding] = []

    for finding in findings:
        norm_path = str(finding.file).replace("\\", "/")
        staged_file = files_map.get(norm_path)

        # 1. Contextual False-Positive Filter: Test paths and mock fixtures
        if is_test_path(finding.file):
            # Suppress high-entropy and credential alerts in test files
            if finding.id in ("SEC-ENTROPY-001", "CWE-798"):
                continue
            # Suppress if snippet contains mock/dummy indicators
            if MOCK_IDENTIFIER_RE.search(finding.snippet):
                continue

        # 2. Check mock identifier in snippet even in non-test files
        if MOCK_IDENTIFIER_RE.search(finding.snippet) and finding.id in ("SEC-ENTROPY-001", "CWE-798"):
            continue

        # 3. Inline Suppression Directives
        if staged_file:
            if norm_path not in line_maps:
                line_maps[norm_path] = build_file_line_map(staged_file)
            f_lines = line_maps[norm_path]

            target_line = f_lines.get(finding.line, finding.snippet)
            prev_line = f_lines.get(finding.line - 1, "")

            # Check target line
            target_ignores = parse_line_ignores(target_line)
            if target_ignores is not None:
                if len(target_ignores) == 0 or finding.id.upper() in target_ignores or (finding.standard_id and finding.standard_id.upper() in target_ignores):
                    continue

            # Check preceding line
            prev_ignores = parse_line_ignores(prev_line)
            if prev_ignores is not None:
                if len(prev_ignores) == 0 or finding.id.upper() in prev_ignores or (finding.standard_id and finding.standard_id.upper() in prev_ignores):
                    continue

        filtered.append(finding)

    return filtered
