"""Fingerprinting: detection, REST state, version, permalinks."""

from __future__ import annotations

import responses
from conftest import BASE, HOME_HTML, LOGIN_FORM

from wp_enum_agent.fingerprint import fingerprint
from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Report

LINK = '<http://wp.test/wp-json/>; rel="https://api.w.org/"'


def _register_wp(rest_status=200, with_login=True):
    responses.add(responses.GET, f"{BASE}/", body=HOME_HTML, headers={"Link": LINK}, status=200)
    responses.add(
        responses.GET,
        f"{BASE}/wp-json",
        json={"name": "Site"},
        status=rest_status,
        content_type="application/json",
    )
    if with_login:
        responses.add(responses.GET, f"{BASE}/wp-login.php", body=LOGIN_FORM, status=200)
    responses.add(
        responses.GET,
        f"{BASE}/wp-json/wp/v2/posts",
        json=[{"link": "http://wp.test/hello-world/"}],
        status=200,
    )


@responses.activate
def test_detects_wordpress_open_rest():
    _register_wp()
    r = Report(target=BASE)
    fingerprint(WpHttp(BASE, timeout=2.0), r)
    assert r.is_wordpress is True
    assert r.rest_state == "open"
    assert r.rest_base == "http://wp.test/wp-json"
    assert r.wp_version == "WordPress 6.4.2"
    assert r.permalinks == "pretty"


@responses.activate
def test_rest_blocked_still_detected_via_login():
    _register_wp(rest_status=401)
    r = Report(target=BASE)
    fingerprint(WpHttp(BASE, timeout=2.0), r)
    assert r.is_wordpress is True  # wp-login.php confirms it
    assert r.rest_state == "blocked"


@responses.activate
def test_non_wordpress():
    responses.add(responses.GET, f"{BASE}/", body="<html>just a site</html>", status=200)
    responses.add(responses.GET, f"{BASE}/wp-json", status=404)
    responses.add(responses.GET, f"{BASE}/wp-login.php", status=404)
    r = Report(target=BASE)
    fingerprint(WpHttp(BASE, timeout=2.0), r)
    assert r.is_wordpress is False
