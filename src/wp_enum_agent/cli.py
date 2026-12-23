"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from rich.console import Console

from .agent import Agent
from .config import Config
from .llm import build_backend
from .llm.base import Action
from .report import emit


def _load_dotenv(path: str = ".env") -> None:
    """Minimal .env loader (no dependency); does not overwrite existing env vars."""
    p = Path(path)
    if not p.exists():
        return
    for raw in p.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        line = line.removeprefix("export ")
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if value and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]  # strip matching surrounding quotes, keep contents verbatim
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()  # drop inline comment on unquoted values
        if key:
            os.environ.setdefault(key, value)


def _parse_args(argv: list[str]) -> dict:
    parser = argparse.ArgumentParser(
        prog="wp-enum-agent",
        description="AI-driven WordPress user-enumeration agent (authorised targets only).",
    )
    parser.add_argument("-t", "--target", help="Target WordPress base URL.")
    parser.add_argument("--backend", choices=["auto", "http", "null"], help="LLM backend.")
    parser.add_argument("--model", help="LLM model name.")
    parser.add_argument("--base-url", dest="base_url", help="LLM API base URL.")
    parser.add_argument("--max-attempts", dest="max_attempts", type=int, help="Password cap.")
    parser.add_argument("--max-steps", dest="max_steps", type=int, help="Agent step budget.")
    parser.add_argument("--timeout", type=float, help="Per-request timeout (seconds).")
    parser.add_argument(
        "--passwords",
        help="Extra passwords to try first (comma-separated).",
    )
    parser.add_argument(
        "--json", dest="json_output", action="store_true", help="Emit JSON to stdout."
    )
    parser.add_argument("--insecure", action="store_true", help="Do not verify TLS certificates.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show per-step notes.")
    ns = parser.parse_args(argv)

    cli: dict = {k: v for k, v in vars(ns).items() if v is not None and v is not False}
    if ns.passwords:
        cli["extra_passwords"] = [p.strip() for p in ns.passwords.split(",") if p.strip()]
        cli.pop("passwords", None)
    return cli


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    _load_dotenv()
    cli = _parse_args(argv)

    err = Console(stderr=True)
    try:
        cfg = Config.resolve(cli=cli)
    except ValueError as exc:
        err.print(f"[red]Config error:[/] {exc}")
        return 2

    backend = build_backend(cfg)
    if cfg.effective_backend() == "null":
        err.print(
            "[yellow]No API key found — running the deterministic planner.[/] "
            "Set WP_ENUM_API_KEY (or OPENAI_API_KEY) to enable AI planning, "
            "interpretation and the written summary."
        )
    else:
        err.print(f"[green]LLM backend:[/] {backend.label}")

    def on_step(step: int, action: Action) -> None:
        reason = f" — {action.reasoning}" if action.reasoning else ""
        err.print(f"[dim]step {step}:[/] [bold]{action.tool}[/]{reason}")

    agent = Agent(cfg, backend, on_step=on_step)
    try:
        report = agent.run()
    except KeyboardInterrupt:
        err.print("[red]Interrupted.[/]")
        return 130

    emit(report, cfg)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
