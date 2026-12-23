"""REST API user enumeration via ``/wp/v2/users``.

The primary, highest-signal vector. On a default install this endpoint returns
user objects to anonymous callers. The ``slug`` field is ``user_nicename`` — a
*probable* login (derived from the login by default, but editable), so users are
reported at MEDIUM confidence until the login-oracle confirms them.

Caveat handled: the unauthenticated endpoint only lists users who have authored a
published post in a public post type, so an admin with no posts is invisible here.
That is why the agent still runs author-archive/oembed afterwards.
"""

from __future__ import annotations

from ..http_client import HttpError
from ..models import Confidence, User
from .base import Technique, TechniqueContext

PER_PAGE = 100
MAX_PAGES = 10  # safety bound


class RestApiTechnique(Technique):
    name = "rest_api"

    def run(self, ctx: TechniqueContext) -> list[User]:
        report = ctx.report
        if report.rest_state == "blocked":
            report.note("rest_api: /wp-json is locked (401/403); skipping REST user enum")
            return []
        base = report.rest_base or ctx.http.url("/wp-json")

        found: list[User] = []
        seen_ids: set[int] = set()
        for page in range(1, MAX_PAGES + 1):
            url = f"{base}/wp/v2/users?per_page={PER_PAGE}&page={page}"
            try:
                resp = ctx.http.get(url)
            except HttpError as exc:
                report.note(f"rest_api: request failed: {exc}")
                break
            if resp.status_code in (401, 403):
                report.note("rest_api: endpoint requires auth (401/403)")
                break
            if resp.status_code == 400:
                break  # paged past the last page
            if resp.status_code != 200:
                report.note(f"rest_api: unexpected status {resp.status_code}")
                break
            try:
                data = resp.json()
            except ValueError:
                report.note("rest_api: response was not valid JSON; captured for AI interpretation")
                report.unparsed.append(
                    f"[rest_api {url}] 200 OK but body was not valid JSON "
                    f"(possible HTML page or wrapped error):\n{(resp.text or '')[:2000]}"
                )
                break
            if not isinstance(data, list) or not data:
                break

            for obj in data:
                if not isinstance(obj, dict):
                    continue
                uid = obj.get("id")
                slug = (obj.get("slug") or "").strip()
                name = (obj.get("name") or "").strip()
                if not slug or uid in seen_ids:
                    continue
                seen_ids.add(uid)
                found.append(
                    User(
                        username=slug,
                        display_name=name,
                        user_id=uid if isinstance(uid, int) else None,
                        confidence=Confidence.MEDIUM,
                        sources=[self.name],
                        evidence=[f"REST /wp/v2/users exposed id={uid}, slug='{slug}'"],
                    )
                )
            if len(data) < PER_PAGE:
                break

        if found:
            report.note(
                f"rest_api: found {len(found)} user(s); slug=user_nicename is a probable "
                "login. Note: only users with a published post appear here."
            )
        return found
