"""LLM backend over an Anthropic-compatible HTTP API (e.g. AgentRouter).

Uses the ``/v1/messages`` endpoint. Prompts are small and ask for strict JSON so
responses are easy to parse; any failure raises ``LLMError`` and the agent falls
back to the deterministic null backend for that call.
"""

from __future__ import annotations

import json
import re

import requests

from .base import Action, LLMBackend, LLMError

_JSON_OBJ = re.compile(r"\{.*\}", re.DOTALL)
_JSON_ARR = re.compile(r"\[.*\]", re.DOTALL)


class HttpBackend(LLMBackend):
    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        *,
        timeout: float = 45.0,
        user_agent: str = "",
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.label = f"http ({model})"
        self.session = requests.Session()
        # Some gateways gate on the User-Agent; make it overridable via config
        # (WP_ENUM_LLM_UA) without touching code. Default is a neutral client string.
        self.session.headers.update(
            {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
                "User-Agent": user_agent or "wp-enum-agent/0.1 (anthropic-compatible client)",
            }
        )

    # -- low-level call -----------------------------------------------------
    def _call(self, system: str, user: str, *, max_tokens: int = 700) -> str:
        payload = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        try:
            resp = self.session.post(
                f"{self.base_url}/v1/messages", json=payload, timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        if resp.status_code != 200:
            raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:200]}")
        try:
            data = resp.json()
            parts = data.get("content", [])
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
        except (ValueError, AttributeError) as exc:
            raise LLMError(f"LLM response parse error: {exc}") from exc
        if not text.strip():
            raise LLMError("LLM returned an empty response")
        return text

    @staticmethod
    def _extract_json(text: str, array: bool = False):
        rx = _JSON_ARR if array else _JSON_OBJ
        m = rx.search(text)
        if not m:
            raise LLMError(f"no JSON found in LLM response: {text[:120]!r}")
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError as exc:
            raise LLMError(f"invalid JSON from LLM: {exc}") from exc

    # -- capabilities -------------------------------------------------------
    def plan(self, state: dict, tools: list[str]) -> Action:
        system = (
            "You are the planner of a WordPress user-enumeration security agent, run "
            "ONLY against authorised targets. Pick the single best next action from the "
            "allowed tools given the current state. Think like an attacker: enumerate "
            "quietly first, confirm, then exploit; pivot when a vector is blocked. "
            'Reply with ONLY compact JSON: {"tool": "<one of the allowed tools>", '
            '"reasoning": "<one short sentence>"}.'
        )
        user = (
            f"Allowed tools: {tools}\n"
            f"State:\n{json.dumps(state, indent=2, default=str)}\n"
            "Choose the next tool."
        )
        data = self._extract_json(self._call(system, user, max_tokens=900))
        tool = str(data.get("tool", "")).strip()
        if tool not in tools:
            raise LLMError(f"LLM chose an unknown tool: {tool!r}")
        return Action(tool=tool, reasoning=str(data.get("reasoning", "")).strip())

    def interpret(self, text: str, hint: str = "") -> list[str]:
        system = (
            "Extract WordPress usernames/login handles from the given text. "
            'Reply with ONLY a JSON array of strings, e.g. ["admin","jane"]. '
            "Return [] if none are present."
        )
        user = (f"Hint: {hint}\n" if hint else "") + f"Text:\n{text[:4000]}"
        data = self._extract_json(self._call(system, user, max_tokens=500), array=True)
        if not isinstance(data, list):
            raise LLMError("interpret expected a JSON array")
        return [str(x).strip() for x in data if str(x).strip()]

    def suggest_passwords(self, context: dict) -> list[str]:
        system = (
            "You are a red-team assistant for an AUTHORISED WordPress test. Given the "
            "known usernames, display names and site title, propose up to 10 plausible "
            "weak passwords a person might actually use (name+year, seasons, site name, "
            "common patterns). Reply with ONLY a JSON array of strings."
        )
        user = json.dumps(context, default=str)[:2000]
        try:
            data = self._extract_json(self._call(system, user, max_tokens=400), array=True)
        except LLMError:
            return []
        if not isinstance(data, list):
            return []
        return [str(x).strip() for x in data if str(x).strip()][:10]

    def summarize(self, report: dict) -> str:
        system = (
            "You are a penetration tester writing the findings summary for a WordPress "
            "user-enumeration test. Write 2-4 clear sentences: what was found, how, the "
            "security impact, and honest limitations. If users were found, state that the "
            "enumerated name is a probable login (the slug/user_nicename), not a guaranteed "
            "one, and that the anonymous REST endpoint only lists users with a published "
            "post. No preamble, no markdown."
        )
        user = json.dumps(report, indent=2, default=str)[:6000]
        return self._call(system, user, max_tokens=800).strip()
