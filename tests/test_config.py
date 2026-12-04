"""Unit tests for the configuration loader (task 1.2).

Requirements: 2.7, 2.8, 5.1, 5.3, 9.4, 10.6, 14.5, 14.6, 15.1.
All values are synthetic placeholders; nothing here is a real credential.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from incident_to_fix.config import (
    ConfigError,
    I2fConfig,
    default_config,
    expand_env,
    find_literal_secrets,
    load_config,
    parse_config,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FAKE = "not-a-real-value-0000"  # synthetic placeholder


def test_shipped_default_config_matches_documented_defaults():
    cfg = load_config(REPO_ROOT / "i2f.config.yaml", env={})
    assert cfg.adapters.telemetry == "mock"
    assert cfg.adapters.dead_letter == "mock"
    assert cfg.adapters.source_control == "mock"
    assert cfg.adapters.pull_request == "mock"
    assert cfg.thresholds.confidence == 0.6
    assert cfg.thresholds.specialist_timeout_s == 120
    assert cfg.thresholds.lookback_days == 7
    assert cfg.thresholds.max_candidates == 5
    assert cfg.fix.max_revisions == 2
    # Unset whole-value env reference resolves to None (no endpoint configured).
    assert cfg.model.endpoint is None
    assert cfg == default_config()


def test_model_provider_and_endpoint_configurable_via_env():
    doc = {"model": {"provider": "openai_compatible", "model_id": "m-1",
                     "endpoint": "${I2F_MODEL_ENDPOINT}"}}
    cfg = parse_config(doc, env={"I2F_MODEL_ENDPOINT": "https://model.example.com/v1"})
    assert cfg.model.provider == "openai_compatible"
    assert cfg.model.model_id == "m-1"
    assert cfg.model.endpoint == "https://model.example.com/v1"


def test_embedded_env_reference_expanded_and_missing_raises():
    assert expand_env({"a": "x-${V}-y"}, env={"V": "1"}) == {"a": "x-1-y"}
    with pytest.raises(ConfigError, match="'MISSING'"):
        expand_env({"a": "x-${MISSING}"}, env={})


def test_adapter_selection_by_name_without_code_changes():
    cfg = parse_config({"adapters": {"telemetry": "appinsights", "pull_request": "github"}}, env={})
    assert cfg.adapters.telemetry == "appinsights"
    assert cfg.adapters.pull_request == "github"
    with pytest.raises(ConfigError, match="adapters.telemetry"):
        parse_config({"adapters": {"telemetry": "nonexistent"}}, env={})


@pytest.mark.parametrize("doc", [
    {"approval": {"bypass": True}},
    {"approval_gate": False},
    {"thresholds": {"auto_approve": True}},
    {"fix": {"skip_approval": True}},
])
def test_no_approval_bypass_key_is_accepted(doc):
    with pytest.raises(ConfigError):
        parse_config(doc, env={})
    assert not any("approv" in name for name in I2fConfig.model_fields)


@pytest.mark.parametrize("doc,path", [
    ({"model": {"api_key": FAKE}}, "model.api_key"),
    ({"adapters": {"github_token": FAKE}}, "adapters.github_token"),
    ({"servicebus": {"connection_string": FAKE}}, "servicebus.connection_string"),
    ({"servicebus": {"ConnectionString": FAKE}}, "servicebus.ConnectionString"),
    ({"db": {"Password": 1234}}, "db.Password"),
    ({"client_secret": {"nested": FAKE}}, "client_secret.nested"),
])
def test_literal_secret_values_rejected_without_echoing_value(doc, path):
    with pytest.raises(ConfigError) as info:
        parse_config(doc, env={})
    assert path in str(info.value)
    assert FAKE not in str(info.value)
    assert "1234" not in str(info.value)


def test_env_reference_for_secret_key_passes_secret_scan():
    # Passes the secret scan; the key itself is still unknown to the closed schema.
    assert find_literal_secrets({"model": {"api_key": "${I2F_MODEL_KEY}", "max_tokens": 10}}) == []
    with pytest.raises(ConfigError, match="model.api_key"):
        parse_config({"model": {"api_key": "${I2F_MODEL_KEY}"}}, env={"I2F_MODEL_KEY": FAKE})


def test_unknown_keys_and_out_of_range_values_rejected():
    with pytest.raises(ConfigError, match="extra_section: Extra inputs are not permitted"):
        parse_config({"extra_section": {}}, env={})
    with pytest.raises(ConfigError, match="thresholds.confidence"):
        parse_config({"thresholds": {"confidence": 1.5}}, env={})
    with pytest.raises(ConfigError, match="thresholds.max_candidates"):
        parse_config({"thresholds": {"max_candidates": 0}}, env={})


def test_load_config_resolution_and_file_errors(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load_config(env={}) == default_config()
    with pytest.raises(ConfigError, match="not found"):
        load_config(env={"I2F_CONFIG": str(tmp_path / "missing.yaml")})

    good = tmp_path / "custom.yaml"
    good.write_text("thresholds:\n  confidence: 0.75\n", encoding="utf-8")
    assert load_config(env={"I2F_CONFIG": str(good)}).thresholds.confidence == 0.75

    bad = tmp_path / "bad.yaml"
    bad.write_text(f"model:\n  password: {FAKE}\n  : [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError) as info:
        load_config(bad, env={})
    assert FAKE not in str(info.value)


def test_config_is_frozen():
    cfg = default_config()
    with pytest.raises(Exception):
        cfg.thresholds.confidence = 0.1  # type: ignore[misc]
