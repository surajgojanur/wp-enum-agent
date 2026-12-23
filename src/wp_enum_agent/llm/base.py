"""LLM backend interface.

A backend does three jobs for the agent:
- ``plan``: given the current state and the available tools, choose the next
  action (with a short reasoning string);
- ``interpret``: pull usernames out of unstructured text (messy HTML, error pages)
  where regex is brittle;
- ``summarize``: write the human-readable findings summary.

Backends must not crash the run: on an unrecoverable error they raise ``LLMError``
and the agent falls back to the deterministic null backend for that call.
"""

from __future__ import annotations

from dataclasses import dataclass


class LLMError(Exception):
    """Raised when a backend cannot produce a usable response."""


@dataclass
class Action:
    tool: str
    reasoning: str = ""


class LLMBackend:
    label: str = "backend"

    def plan(self, state: dict, tools: list[str]) -> Action:  # pragma: no cover - interface
        raise NotImplementedError

    def interpret(self, text: str, hint: str = "") -> list[str]:  # pragma: no cover
        raise NotImplementedError

    def summarize(self, report: dict) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def suggest_passwords(self, context: dict) -> list[str]:
        """Propose a few targeted password guesses from known names/site info.

        Optional capability; the default proposes nothing. Backends override it.
        """
        return []
