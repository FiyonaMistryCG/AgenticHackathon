"""Unit tests for the ModelGateway and providers (Req 8.1, 8.6, 8.7-8.9, 8.11, 15.1, 15.3).

No real network: HTTP providers use ``httpx.MockTransport``. All sample values are
synthetic (example.com, RFC 5737 IPs, fake keys).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

import httpx
import pytest

from incident_to_fix.audit import AuditKind, AuditTrail
from incident_to_fix.config import ConfigError, ModelConfig
from incident_to_fix.masking import Masker, MaskingError
from incident_to_fix.model import (
    API_KEY_ENV,
    AzureOpenAIProvider,
    Message,
    ModelEndpointUnavailable,
    ModelGateway,
    ModelParams,
    ModelProviderError,
    ModelResponse,
    ModelRunHalted,
    OpenAICompatibleProvider,
    RecordingProvider,
    ReplayMiss,
    ReplayProvider,
    build_provider,
    prompt_hash,
)

RUN = "run_20260115T101500Z_7f3a0c1d"
EMAIL = "alice.moreau@example.com"
FAKE_KEY = "FAKE-test-key-0000"
PARAMS = ModelParams(model_id="gpt-4o", temperature=0.1, max_tokens=512)


def _clock():
    base = datetime(2026, 1, 15, 10, 15, tzinfo=UTC)
    ticks = count()
    return lambda: base + timedelta(milliseconds=next(ticks))


class _Spy:
    """Real provider stand-in that records what it was sent."""

    name = "spy"

    def __init__(self, reply: str = "ok") -> None:
        self.reply = reply
        self.calls: list[list[Message]] = []

    def complete(self, messages, params):
        self.calls.append(list(messages))
        return ModelResponse(content=self.reply, model_id=params.model_id)


class _BoomDetector:
    category = "EMAIL"

    def find(self, text):
        raise RuntimeError("detector crashed")


@pytest.fixture
def trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "runs", lambda _run: Masker(), clock=_clock(), env={})


def _entries(trail: AuditTrail, kind: AuditKind):
    return [e for e in trail.entries(RUN) if e.kind == kind]


# --------------------------------------------------------------------------- gateway


def test_invoke_masks_before_transmission_and_audits_counts(trail: AuditTrail) -> None:
    spy = _Spy()
    gw = ModelGateway(spy, PARAMS, trail)
    resp = gw.invoke(
        RUN,
        "i2f-orchestrator",
        [Message(role="system", content="You triage."), {"role": "user", "content": f"mail {EMAIL} at 192.0.2.10"}],
    )
    assert resp.content == "ok"
    sent = spy.calls[0]
    assert all(EMAIL not in m.content and "192.0.2.10" not in m.content for m in sent)
    assert sent[1].content == "mail <EMAIL_1> at <IP_ADDRESS_1>"

    (inp,) = _entries(trail, AuditKind.MODEL_INPUT)
    p = inp.payload
    assert inp.actor == "i2f-orchestrator"
    assert p["model_id"] == "gpt-4o" and p["provider"] == "spy"
    assert p["temperature"] == "0.1" and p["max_tokens"] == 512  # floats canonicalised as strings
    assert p["mask_counts"] == {"EMAIL": 1, "IP_ADDRESS": 1}
    assert p["prompt_hash"] == prompt_hash(sent)
    assert len(_entries(trail, AuditKind.MODEL_OUTPUT)) == 1
    assert trail.verify(RUN).intact


def test_tokens_shared_with_audit_vault_and_output_masked(trail: AuditTrail) -> None:
    spy = _Spy(reply=f"The customer {EMAIL} is affected")
    gw = ModelGateway(spy, PARAMS, trail)
    resp = gw.invoke(RUN, "i2f-orchestrator", [Message(role="user", content=EMAIL)])
    # same per-run vault: the output's email gets the same token as the input's
    assert resp.content == "The customer <EMAIL_1> is affected"
    (out,) = _entries(trail, AuditKind.MODEL_OUTPUT)
    assert out.payload["content"] == resp.content
    assert out.payload["mask_counts"] == {"EMAIL": 1}
    raw = trail.path_for(RUN).read_text(encoding="utf-8")
    assert EMAIL not in raw


def test_masking_failure_blocks_transmission_and_halts(trail: AuditTrail) -> None:
    spy = _Spy()
    halts: list[tuple[str, str]] = []
    gw = ModelGateway(
        spy, PARAMS, trail, masker=Masker(detectors=[_BoomDetector()]),
        halt=lambda run_id, reason: halts.append((run_id, reason)),
    )
    with pytest.raises(MaskingError):
        gw.invoke(RUN, "i2f-orchestrator", [Message(role="user", content=EMAIL)])
    assert spy.calls == []
    assert halts and halts[0][0] == RUN and EMAIL not in halts[0][1]
    assert gw.halted(RUN)
    assert _entries(trail, AuditKind.MODEL_INPUT) == []
    with pytest.raises(ModelRunHalted):
        gw.invoke(RUN, "i2f-orchestrator", [Message(role="user", content="hello")])
    assert spy.calls == []


def test_external_halt_state_is_respected(trail: AuditTrail) -> None:
    spy = _Spy()
    gw = ModelGateway(spy, PARAMS, trail, is_halted=lambda run_id: run_id == RUN)
    with pytest.raises(ModelRunHalted):
        gw.invoke(RUN, "a", [Message(role="user", content="x")])
    assert spy.calls == []


def test_provider_errors_propagate_after_input_audit(trail: AuditTrail) -> None:
    class _Down:
        name = "down"

        def complete(self, messages, params):
            raise ModelEndpointUnavailable("down", "ConnectError")

    gw = ModelGateway(_Down(), PARAMS, trail)
    with pytest.raises(ModelEndpointUnavailable):
        gw.invoke(RUN, "a", [Message(role="user", content="x")])
    assert len(_entries(trail, AuditKind.MODEL_INPUT)) == 1
    assert _entries(trail, AuditKind.MODEL_OUTPUT) == []
    assert not gw.halted(RUN)


def test_vault_mapping_never_in_audit(trail: AuditTrail) -> None:
    gw = ModelGateway(_Spy(), PARAMS, trail)
    gw.invoke(RUN, "a", [Message(role="user", content=f"{EMAIL} and omar.haddad@example.com")])
    raw = trail.path_for(RUN).read_text(encoding="utf-8")
    assert EMAIL not in raw and "omar.haddad" not in raw


# --------------------------------------------------------------------------- replay


def test_replay_provider_keyed_by_masked_prompt(trail: AuditTrail, tmp_path: Path) -> None:
    masked = [Message(role="user", content="mail <EMAIL_1>")]
    fixtures = tmp_path / "replay"
    fixtures.mkdir()
    key = prompt_hash(masked)
    (fixtures / f"{key}.json").write_text(
        json.dumps({"prompt_hash": key, "response": {"content": "replayed", "model_id": "gpt-4o"}}),
        encoding="utf-8",
    )
    gw = ModelGateway.from_config(ModelConfig(provider="replay"), trail, replay_dir=fixtures, env={})
    # the raw prompt hashes differently; the gateway masks first, so the fixture matches
    resp = gw.invoke(RUN, "a", [Message(role="user", content=f"mail {EMAIL}")])
    assert resp.content == "replayed"


def test_replay_miss_and_jsonl_and_recording(tmp_path: Path) -> None:
    msgs = [Message(role="user", content="q")]
    with pytest.raises(ReplayMiss):
        ReplayProvider().complete(msgs, PARAMS)

    rec_dir = tmp_path / "rec"
    RecordingProvider(_Spy(reply="live"), rec_dir).complete(msgs, PARAMS)
    assert ReplayProvider.from_dir(rec_dir).complete(msgs, PARAMS).content == "live"

    jl = tmp_path / "jl"
    jl.mkdir()
    (jl / "f.jsonl").write_text(
        json.dumps({"prompt_hash": prompt_hash(msgs), "response": {"content": "a", "model_id": "m"}}) + "\n",
        encoding="utf-8",
    )
    assert len(ReplayProvider.from_dir(jl)) == 1
    (jl / "bad.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigError):
        ReplayProvider.from_dir(jl)


# --------------------------------------------------------------------------- HTTP providers


def _ok_body(content: str = "hi") -> dict:
    return {"model": "gpt-4o", "choices": [{"message": {"content": content}, "finish_reason": "stop"}]}


def test_openai_compatible_request_shape() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_ok_body())

    p = OpenAICompatibleProvider("https://llm.example.test/v1/", FAKE_KEY, transport=httpx.MockTransport(handler))
    resp = p.complete([Message(role="user", content="q")], PARAMS)
    assert resp == ModelResponse(content="hi", model_id="gpt-4o", finish_reason="stop")
    req = seen[0]
    assert str(req.url) == "https://llm.example.test/v1/chat/completions"
    assert req.headers["Authorization"] == f"Bearer {FAKE_KEY}"
    body = json.loads(req.content)
    assert body["model"] == "gpt-4o" and body["max_tokens"] == 512 and body["temperature"] == 0.1


def test_azure_request_shape() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_ok_body())

    p = AzureOpenAIProvider("https://aoai.example.test", FAKE_KEY, transport=httpx.MockTransport(handler))
    p.complete([Message(role="user", content="q")], PARAMS)
    url = seen[0].url
    assert url.path == "/openai/deployments/gpt-4o/chat/completions"
    assert url.params["api-version"]
    assert seen[0].headers["api-key"] == FAKE_KEY


@pytest.mark.parametrize("status", [502, 503, 504])
def test_unavailable_statuses_map_to_endpoint_unavailable(status: int) -> None:
    t = httpx.MockTransport(lambda r: httpx.Response(status))
    p = OpenAICompatibleProvider("https://llm.example.test", FAKE_KEY, transport=t)
    with pytest.raises(ModelEndpointUnavailable) as info:
        p.complete([Message(role="user", content="q")], PARAMS)
    assert FAKE_KEY not in str(info.value)


@pytest.mark.parametrize(
    "exc", [httpx.ConnectError("dns failure"), httpx.ConnectTimeout("t"), httpx.ReadTimeout("t")]
)
def test_transport_errors_map_to_endpoint_unavailable(exc: Exception) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    p = OpenAICompatibleProvider("https://llm.example.test", FAKE_KEY, transport=httpx.MockTransport(handler))
    with pytest.raises(ModelEndpointUnavailable):
        p.complete([Message(role="user", content="q")], PARAMS)


def test_other_errors_map_to_provider_error() -> None:
    for resp in (httpx.Response(401, text=FAKE_KEY), httpx.Response(200, text="not json")):
        p = OpenAICompatibleProvider(
            "https://llm.example.test", FAKE_KEY, transport=httpx.MockTransport(lambda r, resp=resp: resp)
        )
        with pytest.raises(ModelProviderError) as info:
            p.complete([Message(role="user", content="q")], PARAMS)
        assert FAKE_KEY not in str(info.value)


def test_build_provider_reads_key_from_env_only() -> None:
    cfg = ModelConfig(provider="azure_openai", endpoint="https://aoai.example.test")
    with pytest.raises(ConfigError, match=API_KEY_ENV):
        build_provider(cfg, env={})
    p = build_provider(cfg, env={API_KEY_ENV: FAKE_KEY})
    assert isinstance(p, AzureOpenAIProvider) and FAKE_KEY not in repr(p)
    with pytest.raises(ConfigError, match="endpoint"):
        build_provider(ModelConfig(provider="openai_compatible"), env={})
    assert isinstance(build_provider(ModelConfig(provider="replay"), env={}), ReplayProvider)
