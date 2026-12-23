"""Author-archive enumeration via ``/?author=<id>``.

Classic fallback that works even when the REST API is disabled, and finds a
postless admin (invisible to REST) by ID.

- Pretty permalinks: ``/?author=1`` 301-redirects to ``/author/<slug>/`` → login slug.
- Canonical-redirect disabled / plain permalinks: the archive renders at 200; the
  login slug is still recoverable from the page's ``body_class`` (``author-<slug>``)
  or a ``/author/<slug>/`` link in the body.

Guards against soft-404s (themes that return HTTP 200 for a non-existent author)
by first probing an impossible ID and only trusting pages that self-identify as an
author archive and differ from that baseline.
"""

from __future__ import annotations

import re

from ..http_client import HttpError
from ..models import Confidence, User
from .base import Technique, TechniqueContext

MAX_AUTHOR_ID = 10
_SLUG_IN_BODY = re.compile(r"/author/([A-Za-z0-9_.\-]+)/?")
_BODYCLASS_AUTHOR = re.compile(r'class=["\'][^"\']*\bauthor\b[^"\']*["\']', re.IGNORECASE)
_BODYCLASS_SLUG = re.compile(r"\bauthor-([A-Za-z][A-Za-z0-9_.\-]*)", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title>([^<]+)</title>", re.IGNORECASE)


def _title(body: str) -> str:
    m = _TITLE_RE.search(body or "")
    if not m:
        return ""
    return re.split(r"\s[–\-|]\s", m.group(1).strip())[0].strip()


class AuthorArchiveTechnique(Technique):
    name = "author_archive"

    def _slug_from_body(self, body: str) -> str | None:
        m = _SLUG_IN_BODY.search(body)
        if m:
            return m.group(1)
        for token in _BODYCLASS_SLUG.findall(body):
            if not token.isdigit():  # skip the numeric "author-<id>" class
                return token
        return None

    def run(self, ctx: TechniqueContext) -> list[User]:
        report = ctx.report
        found: list[User] = []

        # Soft-404 baseline: an impossible author id.
        baseline_title = ""
        try:
            b = ctx.http.get("/?author=999999", allow_redirects=False)
            if b.status_code == 200:
                baseline_title = _title(b.text or "")
        except HttpError:
            pass

        for author_id in range(1, MAX_AUTHOR_ID + 1):
            try:
                resp = ctx.http.get(f"/?author={author_id}", allow_redirects=False)
            except HttpError as exc:
                report.note(f"author_archive: request failed at id={author_id}: {exc}")
                break

            slug: str | None = None
            confidence = Confidence.MEDIUM
            evidence = ""

            if resp.status_code in (301, 302):
                m = _SLUG_IN_BODY.search(resp.headers.get("Location", ""))
                if m:
                    slug = m.group(1)
                    evidence = f"/?author={author_id} -> /author/{slug}/"
            elif resp.status_code == 200:
                body = resp.text or ""
                is_author_page = bool(_BODYCLASS_AUTHOR.search(body)) or "/author/" in body
                title = _title(body)
                soft_404 = title and title == baseline_title
                if is_author_page and not soft_404:
                    slug = self._slug_from_body(body)
                    if slug:
                        evidence = f"/?author={author_id} archive exposed login '{slug}'"
                    elif title:
                        # Real archive but only a display name is recoverable.
                        slug = title
                        confidence = Confidence.LOW
                        evidence = (
                            f"/?author={author_id} archive (display name '{title}'; "
                            "login not revealed)"
                        )
                    else:
                        # A real author archive whose markup defeats our regexes
                        # (custom theme). Hand the page to the LLM interpreter.
                        report.unparsed.append(
                            f"[author_archive /?author={author_id}] author archive page "
                            f"whose author name could not be parsed structurally:\n{body[:2000]}"
                        )

            if slug:
                found.append(
                    User(
                        username=slug,
                        display_name=slug if confidence == Confidence.LOW else "",
                        user_id=author_id,
                        confidence=confidence,
                        sources=[self.name],
                        evidence=[evidence],
                    )
                )

        if found:
            report.note(f"author_archive: discovered {len(found)} author(s) by ID probing")
        return found
