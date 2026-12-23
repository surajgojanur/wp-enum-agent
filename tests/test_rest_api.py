"""REST API user enumeration."""

from __future__ import annotations

import json

import responses
from conftest import BASE

from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Confidence, Report
from wp_enum_agent.techniques.base import TechniqueContext
from wp_enum_agent.techniques.rest_api import RestApiTechnique


def _ctx(rest_state="open"):
    report = Report(target=BASE)
    report.rest_base = f"{BASE}/wp-json"
    report.rest_state = rest_state
    return TechniqueContext(http=WpHttp(BASE, timeout=2.0), report=report)


@responses.activate
def test_enumerates_and_paginates():
    page1 = [
        {"id": 1, "slug": "admin", "name": "Admin"},
        {"id": 2, "slug": "jane", "name": "Jane"},
    ]

    def cb(request):
        page = "1"
        if "&page=" in (request.url or ""):
            page = request.url.split("&page=")[1].split("&")[0]
        return (200, {}, json.dumps(page1 if page == "1" else []))

    responses.add_callback(responses.GET, f"{BASE}/wp-json/wp/v2/users", callback=cb)

    users = RestApiTechnique().run(_ctx())
    assert {u.username for u in users} == {"admin", "jane"}
    assert all(u.confidence == Confidence.MEDIUM for u in users)
    assert users[0].user_id == 1


@responses.activate
def test_blocked_rest_skipped():
    ctx = _ctx(rest_state="blocked")
    users = RestApiTechnique().run(ctx)
    assert users == []
    assert any("locked" in n for n in ctx.report.notes)


@responses.activate
def test_handles_non_json_gracefully_and_captures_for_interpret():
    responses.add(
        responses.GET, f"{BASE}/wp-json/wp/v2/users", body="<html>nope</html>", status=200
    )
    ctx = _ctx()
    users = RestApiTechnique().run(ctx)  # must not raise
    assert users == []
    # The unparseable body is stashed so the LLM interpret tool can try it later.
    assert ctx.report.unparsed
    assert "rest_api" in ctx.report.unparsed[0]
