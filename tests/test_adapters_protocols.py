"""Unit tests for adapter protocols, AdapterError, and AdapterRegistry (task 5.1).

Requirements: 9.7, 14.1, 14.6, 14.7, 14.9, 14.10.
"""

from __future__ import annotations

from datetime import datetime

import pytest
from pydantic import ValidationError

from incident_to_fix.adapters import (
    ADAPTER_KINDS,
    UNKNOWN_ADAPTER,
    UNKNOWN_REASON,
    AdapterError,
    AdapterRegistry,
    AdapterResolutionError,
    DeadLetterAdapter,
    DraftPrRequest,
    PrRef,
    PullRequestAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.config import parse_config

# --------------------------------------------------------------------------- fakes


class FakeTelemetry:
    def __init__(self, config, **options):
        self.name = "fake-telemetry"
        self.options = options

    def query_logs(self, scope):
        return []

    def query_traces(self, scope):
        return []


class FakeDeadLetter:
    name = "fake-dlq"

    def __init__(self, config, **options):
        pass

    def peek_dead_letters(self, scope):
        return []


class FakeSourceControl:
    name = "fake-scm"

    def __init__(self, config, **options):
        pass

    def list_commits(self, services, since: datetime, until: datetime):
        return []

    def diff(self, commit_id, paths=None):
        return ""


class FakePullRequest:
    name = "fake-pr"

    def __init__(self, config, **options):
        pass

    def create_branch(self, run_id, base, patch):
        return f"i2f/{run_id}"

    def open_draft_pr(self, request):
        return PrRef(id="1", url="file://pr", branch=request.branch)


FAKES = {
    "telemetry": FakeTelemetry,
    "dead_letter": FakeDeadLetter,
    "source_control": FakeSourceControl,
    "pull_request": FakePullRequest,
}


def _registry_with_fakes(name: str = "mock") -> AdapterRegistry:
    reg = AdapterRegistry(include_builtins=False)
    for kind, cls in FAKES.items():
        reg.register(kind, name, cls)
    return reg


# --------------------------------------------------------------------------- AdapterError


def test_adapter_error_keeps_name_and_reason():
    err = AdapterError("appinsights", "connection refused")
    assert (err.adapter_name, err.reason) == ("appinsights", "connection refused")
    assert str(err) == "appinsights: connection refused"


@pytest.mark.parametrize("name", [None, "", "   "])
def test_adapter_error_missing_name_uses_placeholder(name):
    err = AdapterError(name, "timeout")
    assert err.adapter_name == UNKNOWN_ADAPTER == "unknown adapter"
    assert err.reason == "timeout"


@pytest.mark.parametrize("reason", [None, "", "\t"])
def test_adapter_error_missing_reason_uses_placeholder(reason):
    err = AdapterError("servicebus", reason)
    assert err.reason == UNKNOWN_REASON == "unknown reason"


def test_adapter_error_defaults_both():
    assert AdapterError().to_dict() == {
        "adapter_name": "unknown adapter",
        "reason": "unknown reason",
    }


def test_adapter_error_from_exception():
    err = AdapterError.from_exception("github", ConnectionError("dns failure"))
    assert err.adapter_name == "github"
    assert err.reason == "ConnectionError: dns failure"
    bare = AdapterError.from_exception(None, TimeoutError())
    assert (bare.adapter_name, bare.reason) == ("unknown adapter", "TimeoutError")
    inner = AdapterError.from_exception("outer", AdapterError(None, "boom"))
    assert (inner.adapter_name, inner.reason) == ("outer", "boom")


# --------------------------------------------------------------------------- protocols


def test_fakes_satisfy_protocols():
    cfg = parse_config({})
    assert isinstance(FakeTelemetry(cfg), TelemetryAdapter)
    assert isinstance(FakeDeadLetter(cfg), DeadLetterAdapter)
    assert isinstance(FakeSourceControl(cfg), SourceControlAdapter)
    assert isinstance(FakePullRequest(cfg), PullRequestAdapter)


def test_dead_letter_protocol_is_peek_only():
    members = {m for m in dir(DeadLetterAdapter) if not m.startswith("_")}
    assert "peek_dead_letters" in members
    assert not members & {"receive", "receive_messages", "complete", "complete_message", "delete"}


def test_pull_request_protocol_has_no_merge_or_ready():
    members = {m for m in dir(PullRequestAdapter) if not m.startswith("_")}
    assert {"create_branch", "open_draft_pr"} <= members
    assert not any("merge" in m or "ready" in m for m in members)


def test_draft_pr_request_is_always_draft():
    req = DraftPrRequest(run_id="r1", branch="i2f/r1", base="main", title="t", description="d")
    assert req.draft is True
    with pytest.raises(ValidationError):
        DraftPrRequest(
            run_id="r1", branch="b", base="main", title="t", description="d", draft=False
        )
    with pytest.raises(ValidationError):
        PrRef(id="1", url="u", branch="b", draft=False)


# --------------------------------------------------------------------------- registry


def test_from_config_selects_by_name():
    reg = _registry_with_fakes("mock")
    adapters = reg.from_config(parse_config({}), dataset_root="ds")
    for kind, cls in FAKES.items():
        assert type(adapters.get(kind)) is cls
    assert adapters.telemetry.options == {"dataset_root": "ds"}


def test_from_config_switches_implementation_without_code_change():
    reg = _registry_with_fakes("mock")

    class OtherTelemetry(FakeTelemetry):
        pass

    reg.register("telemetry", "appinsights", OtherTelemetry)
    cfg = parse_config({"adapters": {"telemetry": "appinsights"}})
    assert type(reg.from_config(cfg).telemetry) is OtherTelemetry


def test_unregistered_name_raises_resolution_error():
    reg = AdapterRegistry(include_builtins=False)
    with pytest.raises(AdapterResolutionError, match="no telemetry adapter"):
        reg.create("telemetry", "mock", parse_config({}))


def test_factory_not_implementing_protocol_is_rejected():
    reg = AdapterRegistry(include_builtins=False)
    reg.register("dead_letter", "bad", lambda cfg, **kw: object())
    with pytest.raises(AdapterResolutionError, match="does not implement"):
        reg.create("dead_letter", "bad", parse_config({}))


def test_lazy_path_resolution_and_missing_module():
    reg = AdapterRegistry(include_builtins=False)
    reg.register("telemetry", "lazy", f"{__name__}:FakeTelemetry")
    assert isinstance(reg.create("telemetry", "lazy", parse_config({})), FakeTelemetry)
    reg.register("telemetry", "missing", "incident_to_fix.adapters.nope:Nothing")
    with pytest.raises(AdapterResolutionError, match="not available"):
        reg.create("telemetry", "missing", parse_config({}))


def test_builtins_cover_every_configurable_name():
    reg = AdapterRegistry()
    assert reg.names("telemetry") == ["appinsights", "mock"]
    assert reg.names("dead_letter") == ["mock", "servicebus"]
    assert reg.names("source_control") == ["azure_devops", "github", "mock"]
    assert reg.names("pull_request") == ["azure_devops", "github", "mock"]


def test_register_rejects_bad_kind_or_name():
    reg = AdapterRegistry(include_builtins=False)
    with pytest.raises(ValueError):
        reg.register("tickets", "x", FakeTelemetry)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        reg.register("telemetry", " ", FakeTelemetry)
    assert set(ADAPTER_KINDS) == set(FAKES)
