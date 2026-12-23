"""The real LLM adapter: request shape, JSON extraction, and error handling."""

from __future__ import annotations

import json

import pytest
import responses

from wp_enum_agent.llm.base import LLMError
from wp_enum_agent.llm.http_backend import HttpBackend

LLM = "https://llm.test"
MSGS = f"{LLM}/v1/messages"


def _backend():
    return HttpBackend(api_key="k", base_url=LLM, model="test-model", timeout=2.0)


def _reply(text):
    """Shape of an Anthropic-style /v1/messages response."""
    return {"content": [{"type": "text", "text": text}]}


@responses.activate
def test_plan_parses_tool_and_reasoning():
    responses.add(responses.POST, MSGS, json=_reply('{"tool": "rest_api", "reasoning": "go"}'))
    action = _backend().plan({"step": 1}, ["rest_api", "finish"])
    assert action.tool == "rest_api"
    assert action.reasoning == "go"
    # Correct auth + endpoint were used.
    sent = responses.calls[0].request
    assert sent.headers["x-api-key"] == "k"
    assert json.loads(sent.body)["model"] == "test-model"


@responses.activate
def test_plan_rejects_unknown_tool():
    responses.add(responses.POST, MSGS, json=_reply('{"tool": "nmap_scan"}'))
    with pytest.raises(LLMError):
        _backend().plan({}, ["rest_api", "finish"])


@responses.activate
def test_non_200_raises_llm_error():
    responses.add(responses.POST, MSGS, status=500, body="upstream boom")
    with pytest.raises(LLMError):
        _backend().plan({}, ["rest_api"])


@responses.activate
def test_empty_response_raises():
    responses.add(responses.POST, MSGS, json=_reply("   "))
    with pytest.raises(LLMError):
        _backend().summarize({"target": "x"})


@responses.activate
def test_no_json_raises():
    responses.add(responses.POST, MSGS, json=_reply("I cannot help with that."))
    with pytest.raises(LLMError):
        _backend().plan({}, ["rest_api"])


@responses.activate
def test_interpret_returns_string_list():
    responses.add(responses.POST, MSGS, json=_reply('Here: ["admin", "jane", ""]'))
    assert _backend().interpret("blob") == ["admin", "jane"]


@responses.activate
def test_summarize_returns_plain_text():
    responses.add(responses.POST, MSGS, json=_reply("  Three users were found.  "))
    assert _backend().summarize({"target": "x"}) == "Three users were found."


@responses.activate
def test_suggest_passwords_degrades_to_empty_on_garbage():
    responses.add(responses.POST, MSGS, json=_reply("not a json array at all"))
    assert _backend().suggest_passwords({"username": "admin"}) == []
