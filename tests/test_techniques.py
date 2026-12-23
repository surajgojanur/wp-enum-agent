"""Unit tests for the author-archive and oEmbed techniques against mocked HTTP."""

from __future__ import annotations

import responses
from conftest import BASE

from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.models import Report
from wp_enum_agent.techniques.author_archive import AuthorArchiveTechnique
from wp_enum_agent.techniques.base import TechniqueContext
from wp_enum_agent.techniques.oembed import OembedTechnique


def _ctx():
    report = Report(target=BASE)
    report.rest_base = f"{BASE}/wp-json"
    report.rest_state = "open"
    return TechniqueContext(http=WpHttp(BASE, timeout=2.0), report=report)


@responses.activate
def test_author_archive_recovers_slug_from_redirect():
    def root(request):
        # ?author=1 redirects to the pretty author URL; everything else (incl. the
        # ?author=999999 soft-404 baseline) is a plain 404.
        if "author=1&" in (request.url or "") or (request.url or "").endswith("author=1"):
            return (301, {"Location": "http://wp.test/author/admin/"}, "")
        return (404, {}, "")

    responses.add_callback(responses.GET, f"{BASE}/", callback=root)
    users = AuthorArchiveTechnique().run(_ctx())
    assert any(u.username == "admin" and u.user_id == 1 for u in users)


@responses.activate
def test_author_archive_ignores_soft_404():
    # Every author id returns the SAME generic page -> soft-404 -> nobody found.
    page = "<html><title>Not found</title><body class='error404'>no</body></html>"
    responses.add_callback(responses.GET, f"{BASE}/", callback=lambda r: (200, {}, page))
    users = AuthorArchiveTechnique().run(_ctx())
    assert users == []


@responses.activate
def test_oembed_extracts_slug_from_author_url():
    responses.add(
        responses.GET,
        f"{BASE}/wp-json/wp/v2/posts",
        json=[{"link": "http://wp.test/hello/"}],
        status=200,
    )
    responses.add(
        responses.GET,
        f"{BASE}/wp-json/oembed/1.0/embed",
        json={"author_name": "Jane Doe", "author_url": "http://wp.test/author/jane/"},
        status=200,
    )
    users = OembedTechnique().run(_ctx())
    assert len(users) == 1
    assert users[0].username == "jane"  # slug preferred over display name
    assert users[0].display_name == "Jane Doe"
