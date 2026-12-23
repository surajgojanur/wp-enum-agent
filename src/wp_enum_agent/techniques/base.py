"""Technique interface and the shared context passed to each one.

Every enumeration technique is a small, self-contained unit with the same shape:
``run(ctx) -> list[User]``. A technique must never raise for an expected failure
(endpoint disabled, network error, odd response) — it records a note on the report
and returns what it found (possibly nothing), so the agent can calmly move on.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..http_client import WpHttp
from ..models import Report, User


@dataclass
class TechniqueContext:
    http: WpHttp
    report: Report


class Technique:
    name: str = "technique"

    def run(self, ctx: TechniqueContext) -> list[User]:  # pragma: no cover - interface
        raise NotImplementedError
