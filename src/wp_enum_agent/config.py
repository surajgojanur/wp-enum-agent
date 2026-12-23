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
DEFAULT_MAX_ATTEMPTS = 20
DEFAULT_MAX_STEPS = 12


@dataclass
class Config:
    target: str
    backend: str = "auto"  # auto | http | null
    api_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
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
    ) -> "Config":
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

        target = pick("target", "WP_ENUM_TARGET")
        if not target:
            raise ValueError("A target URL is required (--target or WP_ENUM_TARGET).")

        api_key = pick("api_key", "WP_ENUM_API_KEY", "OPENAI_API_KEY")

        cfg = cls(
            target=str(target).rstrip("/"),
            backend=str(pick("backend", "WP_ENUM_LLM", default="auto")).lower(),
            api_key=api_key or None,
            base_url=str(pick("base_url", "WP_ENUM_BASE_URL", default=DEFAULT_BASE_URL)).rstrip("/"),
            model=str(pick("model", "WP_ENUM_MODEL", default=DEFAULT_MODEL)),
            timeout=float(pick("timeout", "WP_ENUM_TIMEOUT", default=DEFAULT_TIMEOUT)),
            max_attempts=int(pick("max_attempts", "WP_ENUM_MAX_ATTEMPTS", default=DEFAULT_MAX_ATTEMPTS)),
            max_steps=int(pick("max_steps", "WP_ENUM_MAX_STEPS", default=DEFAULT_MAX_STEPS)),
            json_output=bool(cli.get("json_output", False)),
            verify_tls=not bool(cli.get("insecure", False)),
            verbose=bool(cli.get("verbose", False)),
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
