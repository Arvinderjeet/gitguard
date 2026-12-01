"""Git staged diff ingestion and in-memory unified hunk parser."""

from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess
from typing import List, Optional, Tuple


@dataclass
class DiffHunk:
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    header: str


@dataclass
class StagedFile:
    path: Path
    hunks: List[DiffHunk] = field(default_factory=list)
    # List of (1-based line number in new file, stripped content without leading '+')
    staged_lines: List[Tuple[int, str]] = field(default_factory=list)
    is_deleted: bool = False
    is_binary: bool = False


HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")


def parse_hunk_header(line: str) -> Optional[DiffHunk]:
    """Parses hunk header `@@ -old_start[,old_len] +new_start[,new_len] @@`."""
    m = HUNK_HEADER_RE.match(line)
    if not m:
        return None
    old_start = int(m.group(1))
    old_lines = int(m.group(2)) if m.group(2) is not None else 1
    new_start = int(m.group(3))
    new_lines = int(m.group(4)) if m.group(4) is not None else 1
    return DiffHunk(
        old_start=old_start,
        old_lines=old_lines,
        new_start=new_start,
        new_lines=new_lines,
        header=line,
    )


def parse_unified_diff(diff_text: str) -> List[StagedFile]:
    """Parses raw unified diff text into structured StagedFile objects in memory."""
    files: List[StagedFile] = []
    current_file: Optional[StagedFile] = None
    current_new_line = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            if current_file is not None:
                files.append(current_file)

            parts = line.split()
            # diff --git a/path b/path
            if len(parts) >= 4 and parts[3].startswith("b/"):
                file_path = Path(parts[3][2:])
            else:
                file_path = Path("unknown")

            current_file = StagedFile(path=file_path)
            current_new_line = 0
            continue

        if current_file is not None:
            if line.startswith("deleted file mode "):
                current_file.is_deleted = True
                continue

            if line.startswith("Binary files ") and line.endswith(" differ"):
                current_file.is_binary = True
                continue

            if line.startswith("+++ "):
                target = line[4:].strip()
                if target == "/dev/null":
                    current_file.is_deleted = True
                elif target.startswith("b/"):
                    current_file.path = Path(target[2:])
                continue

            if line.startswith("--- "):
                continue

            if line.startswith("@@ "):
                hunk = parse_hunk_header(line)
                if hunk:
                    current_new_line = hunk.new_start
                    current_file.hunks.append(hunk)
                continue

            if line.startswith("+") and not line.startswith("+++"):
                content = line[1:]
                current_file.staged_lines.append((current_new_line, content))
                current_new_line += 1
                continue

            if line.startswith(" "):
                current_new_line += 1
                continue

    if current_file is not None:
        files.append(current_file)

    return files


def get_staged_diff(repo_root: Path) -> List[StagedFile]:
    """Executes `git diff --cached` to extract staged unified diffs."""
    cmd = ["git", "diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"git diff failed (exit code {e.returncode}): {e.stderr.strip()}") from e
    except FileNotFoundError as e:
        raise RuntimeError("git CLI executable not found in PATH.") from e

    return parse_unified_diff(proc.stdout)
