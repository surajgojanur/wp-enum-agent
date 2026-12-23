"""Misconfiguration-detection rules (a complement to user enumeration)."""

from __future__ import annotations

from ..http_client import WpHttp
from ..models import Report
from .base import Detection, Finding
from .rules import DEFAULT_DETECTIONS


def run_detections(http: WpHttp, report: Report, detections: list[Detection] | None = None) -> None:
    """Run every rule and record its findings on the report."""
    for det in detections if detections is not None else DEFAULT_DETECTIONS:
        try:
            finding = det.check(http, report)
        except Exception as exc:  # noqa: BLE001 - a detection must never crash the run
            report.note(f"detection {det.name} errored: {exc}")
            continue
        if finding:
            report.detections.append(finding.to_dict())
    if report.detections:
        report.note(f"detections: flagged {len(report.detections)} misconfiguration(s)")


__all__ = ["DEFAULT_DETECTIONS", "Detection", "Finding", "run_detections"]
