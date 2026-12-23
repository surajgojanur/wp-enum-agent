"""Render a Report as a human table (+ summary) and/or machine JSON.

To keep machine and human output from colliding, JSON always goes to stdout and the
human console output goes to stderr whenever ``--json`` is set.
"""

from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .config import Config
from .models import Report


def _header_lines(report: Report) -> str:
    bits = [
        f"[bold]Target[/]: {report.target}",
        f"[bold]WordPress[/]: {report.is_wordpress}"
        + (f" ({report.wp_version})" if report.wp_version else ""),
        f"[bold]REST[/]: {report.rest_state}  [bold]Permalinks[/]: {report.permalinks}",
        f"[bold]Techniques[/]: {', '.join(report.techniques_used) or 'none'}",
    ]
    return "\n".join(bits)


def _users_table(report: Report) -> Table:
    table = Table(title="Discovered users", title_style="bold", show_lines=False)
    table.add_column("Username", style="cyan", no_wrap=True)
    table.add_column("Conf.", justify="center")
    table.add_column("ID", justify="right")
    table.add_column("Sources")
    table.add_column("Evidence")
    conf_color = {"high": "green", "medium": "yellow", "low": "red"}
    for u in sorted(report.users, key=lambda x: (-int(x.confidence), x.username.lower())):
        c = str(u.confidence)
        table.add_row(
            u.username,
            f"[{conf_color.get(c, 'white')}]{c}[/]",
            str(u.user_id) if u.user_id is not None else "-",
            ", ".join(u.sources),
            (u.evidence[0] if u.evidence else ""),
        )
    return table


def render_console(report: Report, console: Console, *, verbose: bool = False) -> None:
    console.print(Panel(_header_lines(report), title="wp-enum-agent", expand=False))
    if report.users:
        console.print(_users_table(report))
    else:
        console.print("[yellow]No users discovered.[/]")

    bf = report.bruteforce
    if bf.attempted:
        if bf.found:
            console.print(
                f"[bold red]Brute-force[/]: weak password found for "
                f"'{bf.username}' after {bf.attempts} attempt(s)."
            )
        else:
            reason = bf.stopped_reason or f"no match in {bf.attempts} attempt(s)"
            console.print(f"[bold]Brute-force[/]: {bf.username}: {reason}.")

    if report.detections:
        sev_color = {"high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
        console.print("\n[bold]Misconfigurations[/]:")
        for d in report.detections:
            sev = d.get("severity", "info")
            console.print(f"  [{sev_color.get(sev, 'white')}]▪ {sev.upper():6}[/] {d.get('title')}")

    if verbose and report.notes:
        console.print("\n[bold]Notes[/]:")
        for n in report.notes:
            console.print(f"  • {n}")

    if report.summary:
        console.print(Panel(report.summary, title="Summary", expand=False))


def emit(report: Report, cfg: Config) -> None:
    # Human output to stderr when JSON is requested, so stdout stays pure JSON.
    console = Console(stderr=cfg.json_output)
    render_console(report, console, verbose=cfg.verbose)
    if cfg.json_output:
        print(json.dumps(report.to_dict(), indent=2))
