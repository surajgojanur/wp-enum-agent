"""The enumeration agent: fingerprint, then a planner/executor/summarizer loop.

The planner (LLM, or the deterministic null backend) chooses one action at a time
from the tools still available, the executor runs it, results merge into the report,
and the loop ends when the planner says ``finish`` or the step budget runs out. Any
LLM error falls back to the null backend for that single call, so a run never crashes
because the model misbehaved.
"""

from __future__ import annotations

from collections.abc import Callable

from .bruteforce import bruteforce_login, build_password_list
from .config import Config
from .detections import run_detections
from .fingerprint import fingerprint
from .http_client import WpHttp
from .llm.base import Action, LLMBackend, LLMError
from .llm.null_backend import NullBackend
from .models import Confidence, Report, User
from .techniques.author_archive import AuthorArchiveTechnique
from .techniques.base import Technique, TechniqueContext
from .techniques.login_oracle import LoginOracleTechnique
from .techniques.oembed import OembedTechnique
from .techniques.rest_api import RestApiTechnique
from .techniques.xmlrpc import XmlrpcTechnique

StepCallback = Callable[[int, Action], None]


def default_techniques() -> dict[str, Technique]:
    techs = [
        RestApiTechnique(),
        AuthorArchiveTechnique(),
        OembedTechnique(),
        XmlrpcTechnique(),
        LoginOracleTechnique(),
    ]
    return {t.name: t for t in techs}


class Agent:
    def __init__(
        self,
        cfg: Config,
        llm: LLMBackend,
        techniques: dict[str, Technique] | None = None,
        on_step: StepCallback | None = None,
    ) -> None:
        self.cfg = cfg
        self.llm = llm
        self.techniques = techniques if techniques is not None else default_techniques()
        self.on_step = on_step
        self._null = NullBackend()

    # -- public -------------------------------------------------------------
    def run(self, http: WpHttp | None = None) -> Report:
        if http is None:
            http = WpHttp(self.cfg.target, timeout=self.cfg.timeout, verify_tls=self.cfg.verify_tls)
        report = Report(target=self.cfg.target)
        fingerprint(http, report)
        report.target = http.base_url  # reflect any canonical pin

        if report.is_wordpress:
            self._loop(TechniqueContext(http=http, report=report), http, report)
            run_detections(http, report)

        report.summary = self._summarize(report)
        return report

    def _loop(self, ctx: TechniqueContext, http: WpHttp, report: Report) -> None:
        """Plan/execute until the planner finishes or the step budget runs out."""
        tried: set[str] = set()
        for step in range(1, self.cfg.max_steps + 1):
            tools = self._available_tools(report, tried)
            state = self._state(report, tried, step)
            action = self._plan(state, tools)

            # Deterministic floor: never let the planner finish before the cheap,
            # high-signal enumeration techniques have actually run. The AI still owns
            # ordering, interpretation, password synthesis and the narrative — but a
            # flaky/over-cautious model can't abort the scan to an empty report.
            if action.tool == "finish":
                pending = [t for t in self.techniques if t not in tried]
                if pending:
                    action = self._null.plan(state, tools)
                    report.note(
                        "agent: planner tried to finish early; continuing the deterministic "
                        f"enumeration sweep ({', '.join(pending)} still pending)"
                    )

            if self.on_step:
                self.on_step(step, action)
            if action.tool == "finish":
                break
            self._execute(action.tool, ctx, http, report)
            tried.add(action.tool)

    # -- planning -----------------------------------------------------------
    def _available_tools(self, report: Report, tried: set[str]) -> list[str]:
        tools = [name for name in self.techniques if name not in tried]
        if report.unparsed and "interpret_unstructured" not in tried:
            tools.append("interpret_unstructured")
        if self._brute_target(report) and "bruteforce_admin" not in tried:
            tools.append("bruteforce_admin")
        tools.append("finish")
        return tools

    def _brute_target(self, report: Report) -> User | None:
        """The account to brute-force: the admin if identified, else the highest-confidence
        user (lowest id breaks ties). Roles are not exposed anonymously, so on a site whose
        admin is not user 1 we still test the strongest candidate rather than giving up."""
        admin = report.admin_user()
        if admin:
            return admin
        if not report.users:
            return None
        return min(
            report.users,
            key=lambda u: (-int(u.confidence), u.user_id if u.user_id else 1_000_000),
        )

    def _plan(self, state: dict, tools: list[str]) -> Action:
        try:
            return self.llm.plan(state, tools)
        except LLMError as exc:
            # Fall back to the deterministic planner for this single decision.
            return self._null.plan({**state, "llm_error": str(exc)}, tools)

    def _state(self, report: Report, tried: set[str], step: int) -> dict:
        admin = report.admin_user()
        return {
            "step": step,
            "is_wordpress": report.is_wordpress,
            "wp_version": report.wp_version,
            "rest_state": report.rest_state,
            "permalinks": report.permalinks,
            "techniques_tried": sorted(tried),
            "users": [
                {"username": u.username, "confidence": str(u.confidence), "user_id": u.user_id}
                for u in report.users
            ],
            "admin_user": admin.username if admin else None,
            "bruteforced": report.bruteforce.attempted,
            "cracked": report.bruteforce.found,
            "has_unparsed": bool(report.unparsed),
        }

    # -- execution ----------------------------------------------------------
    def _execute(self, tool: str, ctx: TechniqueContext, http: WpHttp, report: Report) -> None:
        if tool in self.techniques:
            for user in self.techniques[tool].run(ctx):
                report.add_user(user)
            report.mark_technique(tool)
        elif tool == "interpret_unstructured":
            self._interpret(report)
        elif tool == "bruteforce_admin":
            self._bruteforce(http, report)
        else:  # pragma: no cover - inputs are constrained to _available_tools
            report.note(f"agent: ignored unknown tool '{tool}'")

    def _interpret(self, report: Report) -> None:
        snippets, report.unparsed = report.unparsed[:], []
        total = 0
        for snippet in snippets:
            try:
                names = self.llm.interpret(snippet, hint="WordPress author/login names")
            except LLMError:
                names = self._null.interpret(snippet)
            for name in names:
                report.add_user(
                    User(
                        username=name,
                        confidence=Confidence.LOW,
                        sources=["interpret_unstructured"],
                        evidence=["extracted from an unstructured response via the LLM"],
                    )
                )
                total += 1
        report.mark_technique("interpret_unstructured")
        report.note(f"interpret_unstructured: recovered {total} name(s) from unstructured data")

    def _bruteforce(self, http: WpHttp, report: Report) -> None:
        target = self._brute_target(report)
        if not target:
            report.note("bruteforce: no user identified to target; skipping")
            return
        if report.admin_user() is target and target.user_id == 1:
            report.note(
                f"bruteforce: targeting '{target.username}' as the likely admin "
                "(role not confirmable anonymously; inferred from user id 1)"
            )
        elif report.admin_user() is None:
            report.note(
                f"bruteforce: no user id 1 / administrator role found; testing the "
                f"highest-confidence account '{target.username}' instead"
            )
        info = {
            "username": target.username,
            "names": [u.display_name or u.username for u in report.users],
            "wp_version": report.wp_version,
        }
        try:
            suggested = self.llm.suggest_passwords(info)
        except LLMError:
            suggested = self._null.suggest_passwords(info)
        passwords = build_password_list(self.cfg.extra_passwords, suggested, self.cfg.max_attempts)
        report.bruteforce = bruteforce_login(http, report, target.username, passwords)
        report.mark_technique("bruteforce_admin")

    # -- summary ------------------------------------------------------------
    def _summarize(self, report: Report) -> str:
        try:
            summary = self.llm.summarize(report.to_dict())
        except LLMError:
            summary = self._null.summarize(report.to_dict())
        return self._enforce_caveats(summary, report)

    def _enforce_caveats(self, summary: str, report: Report) -> str:
        """Guarantee the load-bearing caveats are present even if the (LLM) summary drops
        them, so a run can never overclaim certainty it does not have."""
        if not report.users:
            return summary
        slug_sources = {"rest_api", "author_archive", "oembed"}
        low = summary.lower()
        # Each caveat is skipped if the summary already conveys it, detected by a
        # distinctive phrase (so a differently-worded LLM summary isn't duplicated).
        caveats: list[tuple[tuple[str, ...], str]] = []
        if any(slug_sources & set(u.sources) for u in report.users):
            caveats.append(
                (
                    ("user_nicename", "probable login", "not a guaranteed", "not guaranteed"),
                    (
                        "the enumerated name is the account slug (user_nicename), a probable "
                        "login but not a guaranteed one"
                    ),
                )
            )
        if any("rest_api" in u.sources for u in report.users):
            caveats.append(
                (
                    ("published post", "postless", "with a post"),
                    (
                        "the unauthenticated REST endpoint only lists users with a published "
                        "post, so a postless admin can be missed there"
                    ),
                )
            )
        missing = [text for markers, text in caveats if not any(m in low for m in markers)]
        if missing:
            summary = summary.rstrip() + " Caveats: " + "; ".join(missing) + "."
        return summary
