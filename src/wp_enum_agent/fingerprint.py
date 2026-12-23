"""Fingerprint the target before enumerating.

Answers the questions the agent's planner needs:
1. Is this actually WordPress?  (confirmed primarily via wp-login.php, which exists
   on essentially every install even when the REST API and homepage tells are hidden)
2. Where is the REST base, and is it open / blocked / absent?  (discovered from the
   ``Link`` header, not hardcoded, so subdirectory installs still work)
3. Are permalinks "pretty" or "plain"?  (derived from a real post URL, NOT from a
   guessed ``?author=1`` — author-archive slug leaks only work with pretty permalinks)
Also captures the advertised WordPress version and pins the canonical origin.
"""

from __future__ import annotations

import re

import requests

from .http_client import HttpError, WpHttp
from .models import Report

API_W_ORG = "https://api.w.org/"

_LINK_RE = re.compile(r"<([^>]+)>\s*;[^,]*rel=[\"']?https://api\.w\.org/[\"']?", re.IGNORECASE)
_GENERATOR_CONTENT_RE = re.compile(
    r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']*)["\']', re.IGNORECASE
)
_GENERATOR_CONTENT_RE2 = re.compile(
    r'<meta[^>]*content=["\']([^"\']*)["\'][^>]*name=["\']generator["\']', re.IGNORECASE
)
_HTML_LINK_RE = re.compile(
    r'<link[^>]+rel=["\']https://api\.w\.org/["\'][^>]+href=["\']([^"\']+)["\']', re.IGNORECASE
)
_HTML_LINK_RE2 = re.compile(
    r'<link[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\']https://api\.w\.org/["\']', re.IGNORECASE
)
_PLAIN_POST_RE = re.compile(r'href=["\'][^"\']*\?(?:p|page_id|cat)=\d+', re.IGNORECASE)
_BOOKMARK_RE = re.compile(r'rel=["\']bookmark["\']', re.IGNORECASE)


def _discover_rest_base(resp: requests.Response) -> str | None:
    """Find the REST base from the ``Link`` header or the HTML ``<link>`` tag."""
    m = _LINK_RE.search(resp.headers.get("Link", ""))
    if m:
        return m.group(1).rstrip("/")
    body = resp.text or ""
    m = _HTML_LINK_RE.search(body) or _HTML_LINK_RE2.search(body)
    return m.group(1).rstrip("/") if m else None


def _generator_version(resp: requests.Response) -> str | None:
    body = resp.text or ""
    m = _GENERATOR_CONTENT_RE.search(body) or _GENERATOR_CONTENT_RE2.search(body)
    if m and "wordpress" in m.group(1).lower():
        return m.group(1).strip()
    return None


def _homepage_signals(resp: requests.Response) -> tuple[list[str], str | None]:
    signals: list[str] = []
    body = resp.text or ""
    version = _generator_version(resp)
    if version:
        signals.append(f"meta generator: {version}")
    if "/wp-content/" in body or "/wp-includes/" in body:
        signals.append("wp-content/wp-includes asset paths")
    if resp.headers.get("X-Pingback"):
        signals.append("X-Pingback header")
    if API_W_ORG in resp.headers.get("Link", ""):
        signals.append("REST API Link header")
    return signals, version


def _probe_rest(http: WpHttp, rest_base: str | None) -> tuple[str, str | None]:
    """Return (state, base) where state is open | blocked | absent."""
    base = rest_base or http.url("/wp-json")
    try:
        r = http.get(base)
    except HttpError:
        return "absent", None
    ct = r.headers.get("Content-Type", "")
    if r.status_code == 200 and "application/json" in ct:
        return "open", base.rstrip("/")
    if r.status_code in (401, 403):
        return "blocked", base.rstrip("/")  # WP present, REST locked down
    return "absent", None


def _probe_login(http: WpHttp) -> bool:
    """wp-login.php is the most reliable WordPress tell; present on nearly all installs."""
    try:
        r = http.get("wp-login.php")
    except HttpError:
        return False
    body = r.text or ""
    set_cookie = r.headers.get("Set-Cookie", "")
    return r.status_code in (200, 302) and (
        'name="log"' in body
        or "loginform" in body
        or "user_login" in body
        or "wordpress_test_cookie" in set_cookie
    )


def _detect_permalinks(
    http: WpHttp, home: requests.Response, rest_base: str | None, rest_state: str
) -> str | None:
    """Derive permalink style from a real post URL (REST first, then homepage HTML)."""
    if rest_state == "open" and rest_base:
        try:
            r = http.get(f"{rest_base}/wp/v2/posts?per_page=1")
            if r.ok:
                data = r.json()
                if isinstance(data, list) and data:
                    link = data[0].get("link", "") or ""
                    if "?p=" in link or "?page_id=" in link:
                        return "plain"
                    if link:
                        return "pretty"
        except (HttpError, ValueError):
            pass
    body = home.text or ""
    if _PLAIN_POST_RE.search(body):
        return "plain"
    if _BOOKMARK_RE.search(body):
        return "pretty"
    return None


def fingerprint(http: WpHttp, report: Report) -> None:
    """Populate is_wordpress, rest_base/rest_state, wp_version and permalinks."""
    try:
        home = http.get("/")
    except HttpError as exc:
        report.is_wordpress = None  # unknown: host unreachable, not "confirmed not WP"
        report.note(f"could not reach target: {exc}")
        return

    changed = http.pin_canonical(home.url)
    if changed:
        report.note(f"canonical origin pinned to {changed} (followed a redirect)")

    signals, version = _homepage_signals(home)
    rest_base = _discover_rest_base(home)
    rest_state, rest_base = _probe_rest(http, rest_base)
    login_present = _probe_login(http)

    if rest_state in ("open", "blocked"):
        signals.append(f"/wp-json/ {rest_state}")
    if login_present:
        signals.append("wp-login.php present")

    report.is_wordpress = bool(signals) or login_present or rest_state in ("open", "blocked")
    report.rest_base = rest_base
    report.rest_state = rest_state
    report.wp_version = version
    for s in signals:
        report.note(f"fingerprint: {s}")

    if not report.is_wordpress:
        report.note("target does not look like WordPress")
        return

    report.permalinks = _detect_permalinks(http, home, rest_base, rest_state)
    if report.permalinks == "plain":
        report.note(
            "permalinks are plain: author-archive won't leak slugs; "
            "will rely on REST, oembed and ID probing"
        )
    if rest_state == "blocked":
        report.note(
            "REST API is locked down (401/403): planner should pivot to author-archive/oembed"
        )
