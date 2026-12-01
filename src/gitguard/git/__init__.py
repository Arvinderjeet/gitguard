"""Git ingestion subsystem."""

from .diff import DiffHunk, StagedFile, get_staged_diff, parse_unified_diff
from .hook import find_git_repo_root, run_init

__all__ = [
    "DiffHunk",
    "StagedFile",
    "get_staged_diff",
    "parse_unified_diff",
    "find_git_repo_root",
    "run_init",
]
