"""Shared test helpers: build a WpHttp whose requests are mocked with `responses`."""

from __future__ import annotations

import pytest

from wp_enum_agent.http_client import WpHttp

BASE = "http://wp.test"


@pytest.fixture
def http() -> WpHttp:
    return WpHttp(BASE, timeout=2.0)


HOME_HTML = """<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2" />
<link rel="https://api.w.org/" href="http://wp.test/wp-json/" />
</head><body class="home blog">
<a rel="bookmark" href="http://wp.test/hello-world/">Hello</a>
<img src="/wp-content/themes/x/style.css"></body></html>"""

LOGIN_FORM = '<form name="loginform" id="loginform"><input name="log"><input name="pwd"></form>'

LINK = '<http://wp.test/wp-json/>; rel="https://api.w.org/"'

_VALID = "ERROR: The password you entered for the username <strong>{u}</strong> is incorrect."
_UNKNOWN = "ERROR: The username {u} is not registered on this site."

_XMLRPC_METHODS = (
    "<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
    "<value><string>system.multicall</string></value>"
    "<value><string>wp.getUsersBlogs</string></value>"
    "</data></array></value></param></params></methodResponse>"
)

# A multicall response on modern WordPress: auth is aborted after the first wrong
# password, so every entry is a fault. multicall_login must therefore MISS and the
# agent must fall back to the reliable form login (which is what we want to exercise).
_XMLRPC_MULTICALL_FAULT = (
    "<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
    "<value><struct>"
    "<member><name>faultCode</name><value><int>403</int></value></member>"
    "<member><name>faultString</name><value><string>Incorrect username or password.</string>"
    "</value></member>"
    "</struct></value>"
    "</data></array></value></param></params></methodResponse>"
)


def _xmlrpc(request):
    body = request.body or ""
    if "system.multicall" in body:
        return (200, {}, _XMLRPC_MULTICALL_FAULT)  # mitigated: no crack via multicall
    return (200, {}, _XMLRPC_METHODS)  # system.listMethods introspection


def _form_field(body, key):
    for part in (body or "").split("&"):
        k, _, v = part.partition("=")
        if k == key:
            return v
    return ""


def register_full_wp(
    responses, *, known=("admin", "jane"), correct_pw="admin123", users_non_json=False
):
    """Register a complete, self-consistent fake WordPress for end-to-end agent tests.

    With ``users_non_json=True`` the /wp/v2/users endpoint returns an HTML interstitial
    (e.g. a security plugin) instead of JSON, so the agent's interpret path is exercised.
    """
    responses.add(responses.GET, f"{BASE}/wp-json", json={"name": "Site"}, status=200)
    responses.add(responses.GET, f"{BASE}/wp-login.php", body=LOGIN_FORM, status=200)
    responses.add(
        responses.GET,
        f"{BASE}/wp-json/wp/v2/posts",
        json=[{"link": "http://wp.test/hello-world/"}],
        status=200,
    )
    if users_non_json:
        responses.add(
            responses.GET,
            f"{BASE}/wp-json/wp/v2/users",
            body="<html><body>Access blocked by security plugin. user: ghost_admin</body></html>",
            status=200,
            content_type="text/html",
        )
    else:
        responses.add(
            responses.GET,
            f"{BASE}/wp-json/wp/v2/users",
            json=[
                {"id": 1, "slug": "admin", "name": "Admin"},
                {"id": 2, "slug": "jane", "name": "Jane"},
            ],
            status=200,
        )
    responses.add(
        responses.GET,
        f"{BASE}/wp-json/oembed/1.0/embed",
        json={"author_name": "Admin", "author_url": "http://wp.test/author/admin/"},
        status=200,
    )
    responses.add(responses.GET, f"{BASE}/readme.html", body="<br />Version 6.4.2", status=200)

    def root(request):
        url = request.url or ""
        if "author=" in url:
            aid = url.split("author=")[1].split("&")[0]
            slug = {"1": "admin", "2": "jane"}.get(aid)
            if slug:
                return (301, {"Location": f"http://wp.test/author/{slug}/"}, "")
            return (404, {}, "not found")
        return (200, {"Link": LINK}, HOME_HTML)  # homepage (with REST discovery header)

    responses.add_callback(responses.GET, f"{BASE}/", callback=root)

    def login(request):
        body = request.body or ""
        user = _form_field(body, "log")
        pwd = _form_field(body, "pwd")
        if pwd and pwd == correct_pw and user in known:
            return (302, {"Set-Cookie": "wordpress_logged_in_x=1; path=/"}, "")
        tmpl = _VALID if user in known else _UNKNOWN
        return (200, {}, tmpl.format(u=user))

    responses.add_callback(responses.POST, f"{BASE}/wp-login.php", callback=login)
    responses.add_callback(responses.POST, f"{BASE}/xmlrpc.php", callback=_xmlrpc)
