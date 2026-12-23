"""Runtime configuration with a clear precedence: CLI flag > env var > default.

``Config.resolve`` takes a mapping of CLI overrides (only the flags the user
actually set) plus an environment mapping (defaults to ``os.environ``). Keeping
the env injectable makes the precedence rules straightforward to unit-test.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

DEFAULT_BASE_URL = "https://agentrouter.org"
DEFAULT_MODEL = "deepseek-v4.1-flash"
DEFAULT_TIMEOUT = 10.0
DEFAULT_MAX_ATTEMPTS = 40
DEFAULT_MAX_STEPS = 12


@dataclass
class Config:
    target: str
    backend: str = "auto"  # auto | http | null
    api_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    llm_user_agent: str = ""  # override for gateways that gate on User-Agent
    timeout: float = DEFAULT_TIMEOUT
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    max_steps: int = DEFAULT_MAX_STEPS
    json_output: bool = False
    verify_tls: bool = True
    verbose: bool = False
    extra_passwords: list[str] = field(default_factory=list)

    @classmethod
    def resolve(
        cls,
        cli: dict | None = None,
        env: dict | None = None,
    ) -> Config:
        """Build a Config with precedence CLI flag > env var > default.

        Note: ``extra_passwords`` is CLI-only (it is a list, not a scalar env var).
        """
        cli = {k: v for k, v in (cli or {}).items() if v is not None}
        env = os.environ if env is None else env

        def pick(cli_key: str, *env_keys: str, default=None):
            if cli_key in cli:
                return cli[cli_key]
            for ek in env_keys:
                val = env.get(ek)
                if val not in (None, ""):
                    return val
            return default

        def pick_bool(cli_key: str, *env_keys: str, default=False) -> bool:
            val = pick(cli_key, *env_keys, default=None)
            if val is None:
                return default
            if isinstance(val, bool):
                return val
            return str(val).strip().lower() in ("1", "true", "yes", "on")

        def pick_num(cli_key: str, env_key: str, cast, default):
            raw = pick(cli_key, env_key, default=default)
            try:
                return cast(raw)
            except (TypeError, ValueError):
                raise ValueError(f"Invalid value for {env_key}: {raw!r}") from None

        target = pick("target", "WP_ENUM_TARGET")
        if not target:
            raise ValueError("A target URL is required (--target or WP_ENUM_TARGET).")

        api_key = pick("api_key", "WP_ENUM_API_KEY", "OPENAI_API_KEY")

        cfg = cls(
            target=str(target).rstrip("/"),
            backend=str(pick("backend", "WP_ENUM_LLM", default="auto")).lower(),
            api_key=api_key or None,
            base_url=str(pick("base_url", "WP_ENUM_BASE_URL", default=DEFAULT_BASE_URL)).rstrip(
                "/"
            ),
            model=str(pick("model", "WP_ENUM_MODEL", default=DEFAULT_MODEL)),
            llm_user_agent=str(pick("llm_user_agent", "WP_ENUM_LLM_UA", default="")),
            timeout=pick_num("timeout", "WP_ENUM_TIMEOUT", float, DEFAULT_TIMEOUT),
            max_attempts=pick_num(
                "max_attempts", "WP_ENUM_MAX_ATTEMPTS", int, DEFAULT_MAX_ATTEMPTS
            ),
            max_steps=pick_num("max_steps", "WP_ENUM_MAX_STEPS", int, DEFAULT_MAX_STEPS),
            json_output=pick_bool("json_output", "WP_ENUM_JSON"),
            verify_tls=not pick_bool("insecure", "WP_ENUM_INSECURE"),
            verbose=pick_bool("verbose", "WP_ENUM_VERBOSE"),
            extra_passwords=list(cli.get("extra_passwords") or []),
        )
        if cfg.backend not in ("auto", "http", "null"):
            raise ValueError(f"Unknown backend: {cfg.backend!r} (use auto|http|null).")
        return cfg

    def effective_backend(self) -> str:
        """Resolve ``auto`` to a concrete backend based on key availability."""
        if self.backend == "auto":
            return "http" if self.api_key else "null"
        return self.backend
