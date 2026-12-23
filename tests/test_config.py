"""Config precedence and validation."""

from __future__ import annotations

import pytest

from wp_enum_agent.config import Config


def test_target_required():
    with pytest.raises(ValueError):
        Config.resolve(cli={}, env={})


def test_cli_beats_env():
    cfg = Config.resolve(cli={"target": "http://cli"}, env={"WP_ENUM_TARGET": "http://env"})
    assert cfg.target == "http://cli"


def test_env_used_when_no_cli():
    cfg = Config.resolve(cli={}, env={"WP_ENUM_TARGET": "http://env/"})
    assert cfg.target == "http://env"  # trailing slash stripped


def test_api_key_aliases():
    a = Config.resolve(cli={"target": "x"}, env={"WP_ENUM_API_KEY": "k1"})
    b = Config.resolve(cli={"target": "x"}, env={"OPENAI_API_KEY": "k2"})
    assert a.api_key == "k1" and b.api_key == "k2"


def test_backend_auto_resolves_on_key():
    no_key = Config.resolve(cli={"target": "x", "backend": "auto"}, env={})
    with_key = Config.resolve(cli={"target": "x"}, env={"WP_ENUM_API_KEY": "k"})
    assert no_key.effective_backend() == "null"
    assert with_key.effective_backend() == "http"


def test_bad_backend_rejected():
    with pytest.raises(ValueError):
        Config.resolve(cli={"target": "x", "backend": "bogus"}, env={})


def test_bool_flags_via_env():
    cfg = Config.resolve(cli={"target": "x"}, env={"WP_ENUM_JSON": "true", "WP_ENUM_INSECURE": "1"})
    assert cfg.json_output is True
    assert cfg.verify_tls is False


def test_friendly_numeric_error():
    with pytest.raises(ValueError, match="WP_ENUM_TIMEOUT"):
        Config.resolve(cli={"target": "x"}, env={"WP_ENUM_TIMEOUT": "fast"})
