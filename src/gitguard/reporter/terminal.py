"""Industrial Tactical Monolith Terminal Diagnostic Cards using Rich."""

import sys
from typing import List, Optional, Tuple
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from gitguard.engine.models import Finding, Severity

console = Console(highlight=False)
Tuple_Style = Tuple[str, str, str]


def get_severity_style(severity: Severity) -> Tuple_Style:
    if severity == Severity.CRITICAL:
        return "bold white on red", "bold red", "red"
    elif severity == Severity.HIGH:
        return "bold black on yellow", "bold yellow", "yellow"
    elif severity == Severity.MEDIUM:
        return "bold black on cyan", "bold cyan", "cyan"
    else:
        return "bold white on blue", "bold blue", "blue"


def render_terminal_cards(
    findings: List[Finding],
    duration_secs: float,
    fail_on_severity: Severity = Severity.HIGH,
    out_console: Optional[Console] = None,
) -> None:
    """Renders high-contrast Tactical Diagnostic Cards in developer terminal."""
    con = out_console or console

    if not findings:
        con.print(
            f"[bold #10B981]✔ GitGuard Gatekeeper:[/] 0 vulnerabilities found [dim]({duration_secs:.2f}s)[/]"
        )
        return

    # Header banner
    banner_text = Text()
    banner_text.append(" GITGUARD GATEKEEPER ── ", style="bold white")
    banner_text.append(f"{len(findings)} VULNERABILITY(IES) DETECTED ", style="bold red")
    banner_text.append(f"[SCAN TIME: {duration_secs:.2f}s]", style="dim white")

    con.print(Panel(banner_text, border_style="bold red", padding=(0, 1)))

    for finding in findings:
        badge_style, title_style, border_style = get_severity_style(finding.severity)

        # Card content table
        table = Table.grid(padding=(0, 1))
        table.add_column(style="bold dim white", justify="right", width=12)
        table.add_column()

        # Coordinates
        table.add_row("Coordinates:", f"[bold white]{finding.file}[/]:[cyan]{finding.line}[/]:[cyan]{finding.column}[/]")

        # Offending code snippet
        snippet_text = Text(finding.snippet.strip(), style="bold red")
        table.add_row("Offense:", snippet_text)

        # Root cause explanation
        table.add_row("Root Cause:", f"[white]{finding.explanation}[/]")

        # Safe fix recommendation
        if finding.fix_suggestion:
            table.add_row("Safe Fix:", f"[bold #10B981]{finding.fix_suggestion}[/]")

        # Standard taxonomy
        if finding.standard_id:
            table.add_row("Standard:", f"[dim cyan]{finding.standard_id}[/]")

        # Build card title
        title_text = Text()
        title_text.append(f" {finding.severity.value} ", style=badge_style)
        title_text.append(f" {finding.id}: {finding.title} ", style=title_style)

        con.print(
            Panel(
                table,
                title=title_text,
                title_align="left",
                border_style=border_style,
                padding=(0, 1),
            )
        )

    # Check if commit will be aborted
    blocking = [f for f in findings if f.severity >= fail_on_severity]
    if blocking:
        footer = Text()
        footer.append("✖ [COMMIT BLOCKED] ", style="bold red")
        footer.append(
            f"{len(blocking)} issue(s) meet or exceed the failure threshold ({fail_on_severity.value}).\n",
            style="bold white",
        )
        footer.append("Fix the coordinates listed above or run ", style="dim white")
        footer.append("gitguard fix", style="bold cyan")
        footer.append(" to apply safe automated remediations.", style="dim white")
        con.print(Panel(footer, border_style="bold red", padding=(0, 1)))
    else:
        con.print(
            f"[bold #F59E0B]ℹ GitGuard Advisory:[/] {len(findings)} low/medium warning(s) found below failure threshold ({fail_on_severity.value}). Commit permitted."
        )
