"""LLM backends and a small factory to pick one from config."""

from __future__ import annotations

from ..config import Config
from .base import LLMBackend
from .null_backend import NullBackend


def build_backend(cfg: Config) -> LLMBackend:
    """Resolve the configured backend (``auto`` -> http if a key is set, else null)."""
    if cfg.effective_backend() == "http":
        from .http_backend import HttpBackend

        return HttpBackend(
            cfg.api_key,
            cfg.base_url,
            cfg.model,
            timeout=max(cfg.timeout, 30.0),
            user_agent=cfg.llm_user_agent,
        )
    return NullBackend()
