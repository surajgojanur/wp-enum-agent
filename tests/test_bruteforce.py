"""Brute-force: success detection, cap, and lockout-stop."""

from __future__ import annotations

import responses
from conftest import BASE, LOGIN_FORM

from wp_enum_agent.bruteforce import bruteforce_login, build_password_list
from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Report


def _login_responses(correct: str | None = None, lockout_after: int | None = None):
    responses.add(responses.GET, f"{BASE}/wp-login.php", body=LOGIN_FORM, status=200)
    state = {"n": 0}

    def cb(request):
        state["n"] += 1
        body = request.body or ""
        pwd = dict(p.split("=", 1) for p in body.split("&") if "=" in p).get("pwd", "")
        if lockout_after and state["n"] >= lockout_after:
            return (200, {}, "ERROR: Too many failed login attempts.")
        if correct and pwd == correct:
            return (302, {"Set-Cookie": "wordpress_logged_in_abc=1; path=/"}, "")
        return (200, {}, "ERROR: incorrect password")

    responses.add_callback(responses.POST, f"{BASE}/wp-login.php", callback=cb)


@responses.activate
def test_finds_correct_password():
    _login_responses(correct="admin123")
    r = Report(target=BASE)
    res = bruteforce_login(
        WpHttp(BASE, timeout=2.0), r, "admin", ["wrong", "admin123", "nope"], delay=0
    )
    assert res.found is True
    assert res.password == "admin123"
    assert res.attempts == 2


@responses.activate
def test_no_match_within_cap():
    _login_responses(correct="never")
    r = Report(target=BASE)
    res = bruteforce_login(WpHttp(BASE, timeout=2.0), r, "admin", ["a", "b", "c"], delay=0)
    assert res.found is False
    assert res.attempts == 3


@responses.activate
def test_stops_on_lockout():
    _login_responses(correct="zzz", lockout_after=2)
    r = Report(target=BASE)
    res = bruteforce_login(WpHttp(BASE, timeout=2.0), r, "admin", ["a", "b", "c", "d"], delay=0)
    assert res.found is False
    assert res.stopped_reason == "lockout detected"
    assert res.attempts == 2


def test_password_list_cap_and_order():
    pw = build_password_list(extra=["x"], suggested=["Summer2024!"], cap=3)
    assert pw[0] == "Summer2024!"  # AI-suggested first
    assert pw[1] == "x"  # then user extras
    assert len(pw) == 3  # capped
