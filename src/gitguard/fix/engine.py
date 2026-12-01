"""Automated safe remediation engine (gitguard fix)."""

from pathlib import Path
import subprocess
from typing import List, Set

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from gitguard.engine.orchestrator import scan_staged_files
from gitguard.git.diff import get_staged_diff

SENSITIVE_PATTERNS = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "*.pem",
    "*.key",
    "*.pfx",
    "credentials.json",
    "service-account.json",
}

console = Console(highlight=False)


def is_sensitive_filename(file_path: Path) -> bool:
    """Checks if a file's name matches high-risk secret file patterns."""
    name = file_path.name.lower()
    if name in SENSITIVE_PATTERNS or name.startswith(".env."):
        return True
    if name.endswith(".pem") or name.endswith(".key") or name.endswith(".pfx"):
        return True
    return False


def unstage_file(repo_root: Path, file_path: Path) -> bool:
    """Safely unstages a file from the Git index."""
    norm_path = str(file_path).replace("\\", "/")
    # Try git restore --staged first (modern Git), fallback to git rm --cached
    try:
        subprocess.run(
            ["git", "restore", "--staged", norm_path],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return True
    except subprocess.CalledProcessError:
        try:
            subprocess.run(
                ["git", "rm", "--cached", norm_path],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            return True
        except subprocess.CalledProcessError:
            return False


def update_gitignore(repo_root: Path, patterns_to_add: Set[str], dry_run: bool = False) -> bool:
    """Appends patterns to .gitignore and stages .gitignore."""
    gitignore_path = repo_root / ".gitignore"
    existing_lines = set()
    if gitignore_path.exists():
        existing_lines = {l.strip() for l in gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()}

    new_patterns = [p for p in sorted(patterns_to_add) if p not in existing_lines]
    if not new_patterns:
        return False

    if not dry_run:
        with open(gitignore_path, "a", encoding="utf-8") as f:
            f.write("\n# GitGuard Secret Containment Rules\n")
            for p in new_patterns:
                f.write(f"{p}\n")

        # Stage the updated .gitignore
        subprocess.run(
            ["git", "add", ".gitignore"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    return True


def run_fix(repo_root: Path, dry_run: bool = False) -> int:
    """Executes automated safe remediations across the Git repository."""
    try:
        staged_files = get_staged_diff(repo_root)
    except Exception as e:
        console.print(f"[bold red]✖ Error reading staged changes:[/] {e}")
        return 1

    if not staged_files:
        console.print("[bold #10B981]✔ GitGuard Fix:[/] No staged files found in repository index.")
        return 0

    findings = scan_staged_files(staged_files)

    # 1. Identify files to unstage
    files_to_unstage: Set[Path] = set()
    gitignore_additions: Set[str] = set()

    for sf in staged_files:
        if is_sensitive_filename(sf.path):
            files_to_unstage.add(sf.path)
            gitignore_additions.add(sf.path.name)

    # Also unstage files flagged with critical secrets
    for f in findings:
        if f.id.startswith("SEC-"):
            files_to_unstage.add(f.file)
            if is_sensitive_filename(f.file) or f.file.name.startswith("."):
                gitignore_additions.add(f.file.name)

    table = Table(title="GitGuard Automated Safe Remediations", border_style="cyan")
    table.add_column("Action", style="bold cyan")
    table.add_column("Target", style="bold white")
    table.add_column("Status", style="bold green")

    actions_taken = 0

    for file_p in sorted(files_to_unstage):
        status_msg = "[yellow]Dry-run: Would unstage[/]" if dry_run else "[green]Unstaged from Git index[/]"
        if not dry_run:
            unstage_file(repo_root, file_p)
        table.add_row("Secret Containment", str(file_p), status_msg)
        actions_taken += 1

    if gitignore_additions:
        patterns_str = ", ".join(sorted(gitignore_additions))
        status_msg = "[yellow]Dry-run: Would patch .gitignore[/]" if dry_run else "[green]Appended & staged .gitignore[/]"
        update_gitignore(repo_root, gitignore_additions, dry_run=dry_run)
        table.add_row("Update .gitignore", patterns_str, status_msg)
        actions_taken += 1

    if actions_taken > 0:
        console.print(table)
        if dry_run:
            console.print("[dim yellow]ℹ Dry-run complete. Re-run without --dry-run to apply these changes.[/]")
        else:
            console.print("[bold #10B981]✔ Safe remediations applied. Sensitive credentials protected from Git history.[/]")
    else:
        console.print("[bold #10B981]✔ GitGuard Fix:[/] No auto-remediable violations detected in staged index.")

    return 0
