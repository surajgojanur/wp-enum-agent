"""The login-oracle must confirm real users, reject fake ones, and detect
generic-message hardening instead of false-confirming."""

from __future__ import annotations

import responses
from conftest import BASE, LOGIN_FORM

from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Confidence, Report, User
from wp_enum_agent.techniques.base import TechniqueContext
from wp_enum_agent.techniques.login_oracle import LoginOracleTechnique

VALID = "ERROR: The password you entered for the username <strong>%s</strong> is incorrect."
UNKNOWN = "ERROR: The username %s is not registered on this site."
GENERIC = (
    "ERROR: The password you entered for the username is incorrect."  # no username => generic-ish
)


def _ctx(existing_users=()):
    report = Report(target=BASE)
    for u in existing_users:
        report.add_user(u)
    return TechniqueContext(http=WpHttp(BASE, timeout=2.0), report=report)


@responses.activate
def test_confirms_real_rejects_fake():
    responses.add(responses.GET, f"{BASE}/wp-login.php", body=LOGIN_FORM, status=200)

    def login_cb(request):
        body = request.body or ""
        user = dict(p.split("=") for p in body.split("&") if "=" in p).get("log", "")
        if user == "admin":
            return (200, {}, VALID % "admin")
        return (200, {}, UNKNOWN % user)

    responses.add_callback(responses.POST, f"{BASE}/wp-login.php", callback=login_cb)

    ctx = _ctx(
        [
            User("admin", confidence=Confidence.MEDIUM, sources=["rest_api"]),
            User("ghost", confidence=Confidence.MEDIUM, sources=["rest_api"]),
        ]
    )
    found = LoginOracleTechnique().run(ctx)
    names = {u.username: u.confidence for u in found}
    assert names.get("admin") == Confidence.HIGH
    assert "ghost" not in names  # fake user is NOT confirmed


@responses.activate
def test_detects_generic_message_hardening():
    responses.add(responses.GET, f"{BASE}/wp-login.php", body=LOGIN_FORM, status=200)
    # Every response (incl. the control) carries the "valid user" phrase => oracle is blind.
    responses.add_callback(
        responses.POST,
        f"{BASE}/wp-login.php",
        callback=lambda r: (200, {}, VALID % "whatever"),
    )
    ctx = _ctx([User("admin", confidence=Confidence.MEDIUM, sources=["rest_api"])])
    found = LoginOracleTechnique().run(ctx)
    assert found == []  # nobody confirmed
    assert any("enumeration-protected" in n for n in ctx.report.notes)
