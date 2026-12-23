"""Misconfiguration detection rules."""

from __future__ import annotations

import responses
from conftest import BASE

from wp_enum_agent.detections import run_detections
from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Confidence, Report, User


def _report():
    r = Report(target=BASE)
    r.is_wordpress = True
    r.wp_version = "WordPress 6.4.2"
    r.rest_state = "open"
    r.xmlrpc_enabled = True
    r.xmlrpc_multicall = True
    r.add_user(User("admin", user_id=1, confidence=Confidence.HIGH, sources=["rest_api"]))
    return r


@responses.activate
def test_all_three_rules_fire():
    responses.add(responses.GET, f"{BASE}/readme.html", body="Version 6.4.2", status=200)
    r = _report()
    run_detections(WpHttp(BASE, timeout=2.0), r)
    rules = {d["rule"] for d in r.detections}
    assert rules == {"version_disclosure", "xmlrpc_surface", "open_user_enumeration"}
    xmlrpc = next(d for d in r.detections if d["rule"] == "xmlrpc_surface")
    assert xmlrpc["severity"] == "medium"  # multicall present => higher severity


@responses.activate
def test_rules_are_quiet_when_hardened():
    responses.add(responses.GET, f"{BASE}/readme.html", status=404)
    r = Report(target=BASE)
    r.is_wordpress = True
    r.rest_state = "blocked"
    r.xmlrpc_enabled = False
    run_detections(WpHttp(BASE, timeout=2.0), r)
    assert r.detections == []
