"""End-to-end agent-loop tests with a mocked HTTP stack and a fake LLM backend.

These prove the *AI path* (not just the deterministic null planner): a backend that
drives the loop, one that finishes early (floor must still run the sweep), and one
that errors (must fall back to null without crashing)."""

from __future__ import annotations

import responses
from conftest import BASE, register_full_wp

from wp_enum_agent.agent import Agent
from wp_enum_agent.config import Config
from wp_enum_agent.http_client import WpHttp
from wp_enum_agent.llm.base import Action, LLMBackend, LLMError


class ScriptedBackend(LLMBackend):
    """Plays a fixed sequence of tool choices, then finish."""

    label = "scripted"

    def __init__(self, script):
        self._script = list(script)

    def plan(self, state, tools):
        while self._script:
            tool = self._script.pop(0)
            if tool in tools:
                return Action(tool=tool, reasoning=f"scripted: {tool}")
        return Action(tool="finish", reasoning="scripted: done")

    def interpret(self, text, hint=""):
        return []

    def summarize(self, report):
        return "Scripted summary."

    def suggest_passwords(self, info):
        return ["admin123"]


class FinishImmediately(ScriptedBackend):
    def plan(self, state, tools):
        return Action(tool="finish", reasoning="bail")


class BrokenPlanner(ScriptedBackend):
    def plan(self, state, tools):
        raise LLMError("model exploded")


def _cfg():
    return Config.resolve(cli={"target": BASE, "max_attempts": 5}, env={})


def _run(backend):
    agent = Agent(_cfg(), backend)
    return agent.run(http=WpHttp(BASE, timeout=2.0))


@responses.activate
def test_full_run_with_scripted_ai():
    register_full_wp(responses)
    report = _run(
        ScriptedBackend(
            ["rest_api", "author_archive", "oembed", "login_oracle", "xmlrpc", "bruteforce_admin"]
        )
    )
    assert report.is_wordpress is True
    names = {u.username for u in report.users}
    assert {"admin", "jane"} <= names
    assert report.bruteforce.found is True
    assert report.bruteforce.password == "admin123"
    assert report.summary  # summarizer ran
    assert report.detections  # detection pass ran after the loop
    # highest-confidence user 'admin' confirmed by the oracle
    admin = report.find_user("admin")
    assert str(admin.confidence) == "high"


@responses.activate
def test_early_finish_is_overridden_by_floor():
    register_full_wp(responses)
    report = _run(FinishImmediately([]))
    # Even though the planner said "finish" on step 1, the deterministic floor
    # forces the enumeration sweep, so users are still discovered.
    assert {u.username for u in report.users} >= {"admin", "jane"}
    assert any("finish early" in n for n in report.notes)


@responses.activate
def test_llm_error_falls_back_to_null():
    register_full_wp(responses)
    report = _run(BrokenPlanner([]))  # plan() always raises
    assert report.is_wordpress is True
    assert {u.username for u in report.users} >= {"admin", "jane"}
    assert report.summary  # null summarizer carried the run


class InterpretingBackend(ScriptedBackend):
    """A backend whose interpret() recovers a name a regex would miss."""

    def interpret(self, text, hint=""):
        return ["ghost_admin"] if "ghost_admin" in text else []


@responses.activate
def test_interpret_chain_recovers_name_from_unstructured_body():
    # /wp/v2/users returns an HTML interstitial, not JSON -> rest_api stashes it in
    # report.unparsed -> the interpret tool hands it to the LLM -> a LOW user appears.
    register_full_wp(responses, users_non_json=True)
    report = _run(InterpretingBackend(["rest_api", "interpret_unstructured"]))
    ghost = report.find_user("ghost_admin")
    assert ghost is not None
    assert str(ghost.confidence) == "low"
    assert "interpret_unstructured" in ghost.sources
