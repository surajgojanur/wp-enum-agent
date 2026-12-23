"""Small shared discovery helpers used by several techniques.

Keeps the "find a real post URL" logic in one place (it was duplicated in
fingerprint and oembed) and adds homepage harvesting so oEmbed can still work
when the REST API is locked down.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from .http_client import HttpError, WpHttp

_BOOKMARK_A = re.compile(
    r'<a[^>]+rel=["\']bookmark["\'][^>]+href=["\']([^"\']+)["\']', re.IGNORECASE
)
_A_BOOKMARK = re.compile(
    r'<a[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\']bookmark["\']', re.IGNORECASE
)
_PLAIN_POST = re.compile(r'href=["\']([^"\']*\?(?:p|page_id)=\d+[^"\']*)["\']', re.IGNORECASE)


def first_post_link(
    http: WpHttp, rest_base: str | None, rest_state: str | None = "open"
) -> str | None:
    """Return the permalink of one post via the REST API, or None."""
    if rest_state != "open" or not rest_base:
        return None
    try:
        r = http.get(f"{rest_base}/wp/v2/posts?per_page=1")
        if r.ok:
            data = r.json()
            if isinstance(data, list) and data and isinstance(data[0], dict):
                return data[0].get("link") or None
    except (HttpError, ValueError):
        return None
    return None


def harvest_post_urls(html: str, base_url: str, limit: int = 5) -> list[str]:
    """Pull a few likely post URLs out of homepage HTML (REST-down fallback)."""
    html = html or ""
    urls: list[str] = []
    for rx in (_BOOKMARK_A, _A_BOOKMARK, _PLAIN_POST):
        for href in rx.findall(html):
            full = urljoin(base_url + "/", href)
            if full not in urls:
                urls.append(full)
            if len(urls) >= limit:
                return urls
    return urls
