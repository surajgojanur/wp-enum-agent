"""oEmbed author leak via ``/wp-json/oembed/1.0/embed``.

The oEmbed endpoint returns ``author_name`` (and often ``author_url`` containing
``/author/<slug>/``) for a given post URL. It can stay open when ``/wp/v2/users``
is locked down, so when REST is blocked we harvest real post URLs from the
homepage and query a few of them — that is the case where oEmbed actually adds
value over REST.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from ..discovery import first_post_link, harvest_post_urls
from ..http_client import HttpError
from ..models import Confidence, User
from .base import Technique, TechniqueContext

_SLUG_RE = re.compile(r"/author/([^/?#]+)/?")


class OembedTechnique(Technique):
    name = "oembed"

    def _post_urls(self, ctx: TechniqueContext) -> list[str]:
        report = ctx.report
        link = first_post_link(ctx.http, report.rest_base, report.rest_state)
        if link:
            return [link]
        # REST down / no post via REST: harvest from the homepage HTML.
        try:
            home = ctx.http.get("/")
            return harvest_post_urls(home.text or "", ctx.http.base_url, limit=3)
        except HttpError:
            return []

    def _query(self, ctx: TechniqueContext, post_url: str) -> User | None:
        base = ctx.report.rest_base or ctx.http.url("/wp-json")
        endpoint = f"{base}/oembed/1.0/embed?url={quote(post_url, safe='')}&format=json"
        try:
            resp = ctx.http.get(endpoint)
        except HttpError as exc:
            ctx.report.note(f"oembed: request failed: {exc}")
            return None
        if resp.status_code != 200:
            return None
        try:
            data = resp.json()
        except ValueError:
            # Non-JSON oEmbed (e.g. XML/HTML variant) — let the LLM try to read it.
            ctx.report.unparsed.append(
                f"[oembed {post_url}] oEmbed response was not JSON; "
                f"look for an author/display name:\n{(resp.text or '')[:2000]}"
            )
            return None
        if not isinstance(data, dict):
            return None

        name = (data.get("author_name") or "").strip()
        author_url = data.get("author_url") or ""
        if not name and not author_url:
            return None
        m = _SLUG_RE.search(author_url)
        slug = m.group(1) if m else ""
        return User(
            username=slug or name,
            display_name=name,
            confidence=Confidence.MEDIUM if slug else Confidence.LOW,
            sources=[self.name],
            evidence=[f"oEmbed leaked author '{name}'" + (f" (slug '{slug}')" if slug else "")],
        )

    def run(self, ctx: TechniqueContext) -> list[User]:
        report = ctx.report
        urls = self._post_urls(ctx)
        if not urls:
            report.note("oembed: no post URL available to query")
            return []
        found: list[User] = []
        seen: set[str] = set()
        for url in urls:
            user = self._query(ctx, url)
            if user and user.username.lower() not in seen:
                found.append(user)
                seen.add(user.username.lower())
        if found:
            report.note("oembed: leaked author info (works even when /wp/v2/users is locked)")
        return found
