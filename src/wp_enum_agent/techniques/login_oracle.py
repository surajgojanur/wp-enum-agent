"""Login-oracle confirmation via ``wp-login.php``.

Default WordPress returns a *different* error for an unknown username than for a
valid username with a wrong password, which lets us confirm an enumerated account.

Two things make this trustworthy rather than a false-positive generator:
1. A **differential baseline**: we first probe a guaranteed-nonexistent username.
   If that control already shows the "valid user" signal, the site is using a
   generic login error (e.g. a security plugin) — the oracle is blind, so we
   report that honestly and confirm nobody.
2. **Discriminating signals only**: we match the specific valid-user phrase and
   the specific unknown-user phrases — never generic words like "incorrect" or the
   ever-present "lost your password" link.

It is the noisiest vector (each probe is a failed login that counts toward any
lockout plugin), so the agent runs it last, after the passive vectors, on a small
candidate set. Native WordPress has no lockout; the absence of a lockout signal
does not mean one isn't being counted elsewhere.
"""

from __future__ import annotations

import secrets

from ..http_client import HttpError
from ..models import Confidence, User
from .base import Technique, TechniqueContext

# Specific "valid user, wrong password" phrase (not generic "incorrect").
_VALID_USER = "the password you entered for the username"
# Specific "no such user" phrases.
_UNKNOWN_USER = ("is not registered", "invalid username", "unknown email")
_LOCKOUT = ("too many failed login", "locked out")

SEED_CANDIDATES = ("admin",)


class LoginOracleTechnique(Technique):
    name = "login_oracle"

    def _candidates(self, ctx: TechniqueContext) -> list[str]:
        names: list[str] = []
        seen: set[str] = set()
        for u in ctx.report.users:
            # Display names (with spaces) aren't logins; don't POST them as users.
            if u.confidence < Confidence.HIGH and " " not in u.username:
                low = u.username.lower()
                if low not in seen:
                    names.append(u.username)
                    seen.add(low)
        for seed in SEED_CANDIDATES:
            if seed.lower() not in seen and not ctx.report.has_user(seed):
                names.append(seed)
                seen.add(seed.lower())
        return names

    def _attempt(self, ctx: TechniqueContext, username: str) -> str | None:
        """Return the response body (lowercased), or None on error."""
        try:
            resp = ctx.http.post(
                "wp-login.php",
                data={
                    "log": username,
                    "pwd": secrets.token_hex(16),
                    "wp-submit": "Log In",
                    "testcookie": "1",
                    "redirect_to": "",
                },
            )
        except HttpError as exc:
            ctx.report.note(f"login_oracle: request failed for '{username}': {exc}")
            return None
        if resp.status_code == 429:
            ctx.report.note("login_oracle: rate-limited (429) — stopping to avoid lockout")
            return "__stop__"
        return (resp.text or "").lower()

    def run(self, ctx: TechniqueContext) -> list[User]:
        report = ctx.report
        ctx.http.prime_login_cookie()

        # 1) Differential baseline with a username that cannot exist.
        control = "zz_" + secrets.token_hex(12)
        baseline = self._attempt(ctx, control)
        if baseline is None:
            return []
        if baseline == "__stop__":
            return []
        if _VALID_USER in baseline:
            report.note(
                "login_oracle: generic login error detected (control username matched the "
                "'valid user' signal) — site appears enumeration-protected; not confirming via oracle"
            )
            return []

        # 2) Confirm real candidates against that baseline.
        found: list[User] = []
        for username in self._candidates(ctx):
            body = self._attempt(ctx, username)
            if body is None:
                continue
            if body == "__stop__":
                break
            if any(s in body for s in _LOCKOUT):
                report.note("login_oracle: lockout signal — stopping")
                break
            if any(s in body for s in _UNKNOWN_USER):
                report.note(f"login_oracle: '{username}' is not a valid account")
            elif _VALID_USER in body:
                found.append(
                    User(
                        username=username,
                        confidence=Confidence.HIGH,
                        sources=[self.name],
                        evidence=[
                            "wp-login.php confirmed this username (valid-user error vs control)"
                        ],
                    )
                )
            # else: ambiguous — leave the candidate unchanged

        if found:
            report.note(
                f"login_oracle: confirmed {len(found)} username(s) against a control baseline"
            )
        return found
