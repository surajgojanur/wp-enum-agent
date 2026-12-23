"""Deterministic, no-API-key backend.

Runs the same decision tree a language model would, so the tool works end-to-end
with zero setup. It is the safety net (and the test oracle), not the headline: with
a real key the HTTP backend adds genuine reasoning, unstructured interpretation and
a written summary. Keeping this logic here also lets the agent fall back per-call if
the LLM errors mid-run.
"""

from __future__ import annotations

import re

from .base import Action, LLMBackend

_SLUG_RE = re.compile(r"/author/([A-Za-z0-9_.\-]+)/?")
_USERNAME_RE = re.compile(r"username[^A-Za-z0-9]{0,4}([A-Za-z0-9_.\-]{2,60})", re.IGNORECASE)
_BYLINE_RE = re.compile(r"\bby\s+([A-Z][A-Za-z0-9_.\- ]{1,40})", re.IGNORECASE)


class NullBackend(LLMBackend):
    label = "null (deterministic, no API key)"

    def plan(self, state: dict, tools: list[str]) -> Action:
        tried = set(state.get("techniques_tried", []))
        rest_state = state.get("rest_state")

        def available(name: str) -> bool:
            return name in tools and name not in tried

        if available("rest_api") and rest_state != "blocked":
            return Action(
                "rest_api", "REST /wp/v2/users is the highest-signal vector; try it first."
            )
        if available("author_archive"):
            why = (
                "REST is locked; fall back to author-archive ID probing."
                if rest_state == "blocked"
                else "Corroborate via author-archive and catch any postless users."
            )
            return Action("author_archive", why)
        if available("oembed"):
            return Action(
                "oembed", "oEmbed can leak an author even when the users endpoint is locked."
            )
        if available("xmlrpc"):
            return Action(
                "xmlrpc", "Check xmlrpc.php (brute-force amplifier / extra attack surface)."
            )
        if state.get("has_unparsed") and available("interpret_unstructured"):
            return Action(
                "interpret_unstructured", "Some responses were unstructured; extract names."
            )
        if available("login_oracle"):
            return Action(
                "login_oracle", "Confirm candidate usernames via the wp-login error oracle."
            )
        if "bruteforce_admin" in tools and state.get("admin_user") and not state.get("bruteforced"):
            return Action(
                "bruteforce_admin", "Admin identified; attempt the capped password check."
            )
        return Action("finish", "No further actions worthwhile; compile the report.")

    def suggest_passwords(self, context: dict) -> list[str]:
        """Deterministic, name-derived guesses (no model needed)."""
        import datetime

        year = datetime.date.today().year
        seeds: list[str] = []
        for name in context.get("names", []):
            base = str(name).split()[0] if name else ""
            if not base or " " in base and len(base) < 2:
                continue
            cap = base.capitalize()
            seeds += [f"{cap}@123", f"{cap}{year}", f"{cap}{year}!", f"{base}123", f"{cap}123!"]
        out: list[str] = []
        for s in seeds:
            if s and s not in out:
                out.append(s)
        return out[:10]

    def interpret(self, text: str, hint: str = "") -> list[str]:
        names: list[str] = []
        for rx in (_SLUG_RE, _USERNAME_RE):
            for m in rx.findall(text or ""):
                cand = m.strip()
                if cand and cand.lower() not in (n.lower() for n in names):
                    names.append(cand)
        return names

    def summarize(self, report: dict) -> str:
        users = report.get("users", [])
        names = ", ".join(u["username"] for u in users) or "no users"
        # List only techniques that actually produced a user (xmlrpc enumerates nobody;
        # interpret only when it recovered a name), preserving execution order.
        producing = {src for u in users for src in u.get("sources", [])}
        enum_techniques = (
            ", ".join(t for t in report.get("techniques_used", []) if t in producing) or "none"
        )
        bf = report.get("bruteforce", {})
        version = report.get("wp_version") or ""
        kind = (
            version if version.lower().startswith("wordpress") else (f"WordPress {version}".strip())
        )
        parts = [
            (
                f"Target {report.get('target')} was fingerprinted as {kind}."
                if report.get("is_wordpress")
                else f"Target {report.get('target')} did not appear to be WordPress."
            ),
        ]
        if users:
            parts.append(
                f"Discovered {len(users)} user(s) ({names}) via {enum_techniques}. "
                "The slug these endpoints expose is a probable login name, "
                "which enables targeted brute-force or phishing."
            )
        if bf.get("attempted"):
            if bf.get("found"):
                parts.append(
                    f"A weak password was confirmed for '{bf.get('username')}' "
                    "against the authorised target."
                )
            else:
                reason = bf.get("stopped_reason")
                parts.append(
                    "No weak password was found"
                    + (f" ({reason})" if reason else " within the attempt cap")
                    + "."
                )
        # Load-bearing caveats (slug != login, postless blind spot) are appended
        # uniformly by the agent's _enforce_caveats, for both backends.
        return " ".join(parts)
