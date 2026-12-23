"""Core data models shared across the tool.

Kept dependency-free so every other module (and the tests) can import these
without needing the network stack installed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Confidence(IntEnum):
    """How sure we are that a discovered name is a real, usable login.

    IntEnum so we can take ``max()`` when the same user is found by several
    techniques (e.g. REST gives a *probable* login; the login-oracle *confirms* it).
    """

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:  # nicer output in tables / JSON
        return self.name.lower()

    def __format__(self, spec: str) -> str:
        # IntEnum would otherwise format as the int in f-strings ("1" not "low").
        return self.name.lower()


@dataclass
class User:
    """A discovered WordPress user.

    ``username`` is the best-known login handle. Note it usually comes from the
    REST/author-archive *slug*, which is ``user_nicename`` — derived from the
    login by default but editable, so it is only a *probable* login until the
    login-oracle confirms it. ``confidence`` records that distinction.
    """

    username: str
    display_name: str = ""
    user_id: int | None = None
    roles: list[str] = field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    sources: list[str] = field(default_factory=list)  # technique names
    evidence: list[str] = field(default_factory=list)  # human-readable proof

    def merge(self, other: User) -> None:
        """Fold another sighting of the same user into this record."""
        self.confidence = max(self.confidence, other.confidence)
        if not self.display_name and other.display_name:
            self.display_name = other.display_name
        if self.user_id is None and other.user_id is not None:
            self.user_id = other.user_id
        for role in other.roles:
            if role not in self.roles:
                self.roles.append(role)
        for src in other.sources:
            if src not in self.sources:
                self.sources.append(src)
        for ev in other.evidence:
            if ev not in self.evidence:
                self.evidence.append(ev)

    def to_dict(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "user_id": self.user_id,
            "roles": self.roles,
            "confidence": str(self.confidence),
            "sources": self.sources,
            "evidence": self.evidence,
        }


@dataclass
class BruteforceResult:
    attempted: bool = False
    username: str | None = None
    found: bool = False
    password: str | None = None
    attempts: int = 0
    stopped_reason: str | None = None  # e.g. "lockout detected"

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "username": self.username,
            "found": self.found,
            # never expose the password unless we actually cracked it on our own box
            "password": self.password if self.found else None,
            "attempts": self.attempts,
            "stopped_reason": self.stopped_reason,
        }


@dataclass
class Report:
    """The full result of one run; serialises straight to the JSON output."""

    target: str
    scanned_at: str = field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    )
    is_wordpress: bool | None = None  # None = unknown/unreachable; False = reachable, not WP
    rest_base: str | None = None
    rest_state: str | None = None  # "open" | "blocked" | "absent" | None
    wp_version: str | None = None
    permalinks: str | None = None  # "pretty" | "plain" | None
    xmlrpc_enabled: bool | None = None
    xmlrpc_multicall: bool | None = None
    techniques_used: list[str] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    users: list[User] = field(default_factory=list)
    bruteforce: BruteforceResult = field(default_factory=BruteforceResult)
    summary: str = ""
    notes: list[str] = field(default_factory=list)  # caveats surfaced during the run
    unparsed: list[str] = field(default_factory=list)  # raw snippets awaiting LLM interpretation

    # -- user bookkeeping ---------------------------------------------------
    def _find(self, username: str) -> User | None:
        key = username.strip().lower()
        for u in self.users:
            if u.username.strip().lower() == key:
                return u
        return None

    def find_user(self, username: str) -> User | None:
        """Public lookup (case-insensitive) for use by techniques."""
        return self._find(username)

    def has_user(self, username: str) -> bool:
        return self._find(username) is not None

    def add_user(self, user: User) -> User:
        """Add a user or merge into the existing record; returns the live record."""
        existing = self._find(user.username)
        if existing:
            existing.merge(user)
            return existing
        self.users.append(user)
        return user

    def mark_technique(self, name: str) -> None:
        if name not in self.techniques_used:
            self.techniques_used.append(name)

    def note(self, msg: str) -> None:
        if msg not in self.notes:
            self.notes.append(msg)

    def admin_user(self) -> User | None:
        """Best guess at the administrator account, if one is known."""
        for u in self.users:
            if any(r.lower() == "administrator" for r in u.roles):
                return u
        # common fallback: the user with id 1 is the default admin
        for u in self.users:
            if u.user_id == 1:
                return u
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scanned_at": self.scanned_at,
            "is_wordpress": self.is_wordpress,
            "rest_base": self.rest_base,
            "rest_state": self.rest_state,
            "wp_version": self.wp_version,
            "permalinks": self.permalinks,
            "xmlrpc_enabled": self.xmlrpc_enabled,
            "xmlrpc_multicall": self.xmlrpc_multicall,
            "techniques_used": self.techniques_used,
            "detections": self.detections,
            "users": [u.to_dict() for u in self.users],
            "bruteforce": self.bruteforce.to_dict(),
            "summary": self.summary,
            "notes": self.notes,
        }
