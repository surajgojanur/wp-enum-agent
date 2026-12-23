"""Lightweight misconfiguration-detection rules.

These are *not* user-enumeration techniques; they flag related WordPress exposure
that a pentester would note on the same pass (version disclosure, the XML-RPC
attack surface, open user enumeration). Each rule reads already-collected report
state (plus at most one cheap request) and returns a structured finding or ``None``.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..http_client import WpHttp
from ..models import Report


@dataclass
class Finding:
    rule: str
    severity: str  # "info" | "low" | "medium" | "high"
    title: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
        }


class Detection:
    name: str = "detection"

    def check(self, http: WpHttp, report: Report) -> Finding | None:  # pragma: no cover
        raise NotImplementedError
