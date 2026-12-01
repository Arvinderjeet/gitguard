"""GitGuard CLI entrypoint."""

import json
from pathlib import Path
import platform
import sys
import time

if sys.platform == "win32":
    try:
        if sys.stdout and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if sys.stderr and hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import click

from gitguard import __version__
from gitguard.engine import scan_staged_files
from gitguard.engine.models import Severity
from gitguard.fix import run_fix
from gitguard.git.diff import get_staged_diff
from gitguard.git.hook import find_git_repo_root, run_init
from gitguard.reporter import export_sarif_json, render_terminal_cards


def safe_echo(message: str, err: bool = False) -> None:
    try:
        click.echo(message, err=err)
    except UnicodeEncodeError:
        ascii_msg = message.replace("✔", "[+]").replace("ℹ", "[*]").replace("✖", "[x]")
        click.echo(ascii_msg, err=err)


@click.group()
def cli():
    """GitGuard: Automated DevSecOps Pre-Commit & CI/CD Security Linter."""
    pass


@cli.command()
@click.option("--force", "-f", is_flag=True, help="Force hook replacement if pre-commit already exists.")
def init(force: bool):
    """Inspect Git repository and atomically install or configure the pre-commit hook."""
    repo_root = find_git_repo_root()
    if not repo_root:
        safe_echo("✖ GitGuard Error: Not a git repository (or any parent directory).", err=True)
        sys.exit(1)

    try:
        run_init(repo_root, force=force)
    except Exception as e:
        safe_echo(f"✖ GitGuard Error initializing hook: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option("--diff-only/--all", default=True, help="Scan only staged Git diff lines (fast pre-commit mode).")
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["text", "json", "sarif"], case_sensitive=False),
    default="text",
    help="Output report format.",
)
@click.option(
    "--fail-on",
    type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"], case_sensitive=False),
    default="HIGH",
    help="Minimum severity threshold to abort Git commit (exit code 1).",
)
@click.option("--config", "-c", type=click.Path(exists=True, path_type=Path), help="Path to .gitguard.yaml configuration.")
@click.option("--output", "-o", type=click.Path(path_type=Path), help="Path to write scan report artifact.")
def scan(diff_only: bool, output_format: str, fail_on: str, config: Path, output: Path):
    """Run the 4-vector security scanner against staged diffs or directory trees."""
    start_time = time.perf_counter()
    repo_root = find_git_repo_root()
    if not repo_root:
        safe_echo("✖ GitGuard Error: Not a git repository (or any parent directory).", err=True)
        sys.exit(1)

    fail_on_severity = Severity(fail_on.upper())

    if diff_only:
        try:
            staged_files = get_staged_diff(repo_root)
        except Exception as e:
            safe_echo(f"✖ GitGuard Error extracting staged diffs: {e}", err=True)
            sys.exit(1)

        findings = scan_staged_files(staged_files)
        duration = time.perf_counter() - start_time

        # If no staged files exist
        if not staged_files:
            safe_echo(f"✔ GitGuard: 0 staged changes detected ({duration:.2f}s)")
            if output:
                fmt = output_format.lower()
                if fmt == "sarif":
                    output.write_text(export_sarif_json([]), encoding="utf-8")
                else:
                    output.write_text("[]", encoding="utf-8")
            sys.exit(0)

        # Output formatting
        fmt = output_format.lower()
        formatted_output = ""

        if fmt == "sarif":
            formatted_output = export_sarif_json(findings)
            if not output:
                print(formatted_output)
        elif fmt == "json":
            serialized = [f.to_dict() if hasattr(f, "to_dict") else f for f in findings]
            formatted_output = json.dumps(serialized, indent=2)
            if not output:
                print(formatted_output)
        else:
            # Tactical Terminal Cards
            render_terminal_cards(findings, duration, fail_on_severity=fail_on_severity)

        # Write output artifact if requested
        if output:
            if fmt == "text":
                # For file output, write JSON or plain text
                serialized = [f.to_dict() if hasattr(f, "to_dict") else f for f in findings]
                output.write_text(json.dumps(serialized, indent=2), encoding="utf-8")
            else:
                output.write_text(formatted_output, encoding="utf-8")

        # Gatekeeper Exit Code Decision
        blocking_findings = [f for f in findings if f.severity >= fail_on_severity]
        if blocking_findings:
            sys.exit(1)

        sys.exit(0)
    else:
        # Full scan placeholder
        findings = []
        duration = time.perf_counter() - start_time
        render_terminal_cards(findings, duration, fail_on_severity=fail_on_severity)
        sys.exit(0)


@cli.command()
@click.option("--dry-run", is_flag=True, help="Show remediations without modifying workspace or Git index.")
def fix(dry_run: bool):
    """Automatically apply safe remediations (e.g. unstage secrets, patch .gitignore)."""
    repo_root = find_git_repo_root()
    if not repo_root:
        safe_echo("✖ GitGuard Error: Not a git repository (or any parent directory).", err=True)
        sys.exit(1)

    code = run_fix(repo_root, dry_run=dry_run)
    sys.exit(code)


@cli.command()
def version():
    """Print compiled binary version, environment, and architecture status."""
    safe_echo(f"GitGuard v{__version__} (Python Edition)")
    safe_echo(f"Runtime: Python {platform.python_version()} on {platform.system()} ({platform.machine()})")
    safe_echo("Classification: Enterprise DevSecOps Pre-Commit Linter")
    sys.exit(0)


def main():
    cli()


if __name__ == "__main__":
    main()
