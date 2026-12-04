"""Unit tests for the mock adapters over the Synthetic_Dataset (task 5.2).

Fixtures build a tiny dataset in ``tmp_path`` following the design layout:
``incidents/INC-00N/{logs,traces,dlq}.jsonl``, ``repo.bundle``, ``ground_truth/``.

Requirements: 4.5, 14.2, 14.3.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from incident_to_fix.adapters import (
    AdapterError,
    AdapterRegistry,
    DeadLetterAdapter,
    DraftPrRequest,
    PullRequestAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.adapters.mock import (
    DatasetAccessDenied,
    MockDatasetFS,
    MockDeadLetterAdapter,
    MockPullRequestAdapter,
    MockSourceControlAdapter,
    MockTelemetryAdapter,
)
from incident_to_fix.config import parse_config
from incident_to_fix.models import InvestigationScope

T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
TRACE_A = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACE_B = "0af7651916cd43dd8448eb211c80319c"


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


@pytest.fixture()
def dataset(tmp_path: Path) -> Path:
    root = tmp_path / "dataset"
    inc = root / "incidents" / "INC-002"
    _write_jsonl(
        inc / "logs.jsonl",
        [
            {"id": "log-2", "ts": _iso(T0 + timedelta(minutes=2)), "service": "FulfilmentWorker",
             "component": "OrderConsumer", "level": "Error", "message": "deserialisation failed",
             "exception_type": "System.Text.Json.JsonException", "trace_id": TRACE_A, "span_id": "00f067aa0ba902b7"},
            {"id": "log-1", "ts": _iso(T0 + timedelta(minutes=1)), "service": "OrderService",
             "component": "OrderApi", "level": "Information", "message": "order placed"},
            {"id": "log-old", "ts": _iso(T0 - timedelta(days=3)), "service": "FulfilmentWorker",
             "component": "OrderConsumer", "level": "Error", "message": "old"},
        ],
    )
    _write_jsonl(
        inc / "traces.jsonl",
        [
            {"trace_id": TRACE_A, "span_id": "a1a1a1a1a1a1a1a1", "service": "OrderService", "operation": "POST /orders",
             "start": _iso(T0), "end": _iso(T0 + timedelta(seconds=1)), "status": "OK"},
            {"trace_id": TRACE_A, "span_id": "00f067aa0ba902b7", "parent_span_id": "a1a1a1a1a1a1a1a1",
             "service": "FulfilmentWorker", "operation": "process OrderPlaced",
             "start": _iso(T0 + timedelta(minutes=2)), "end": _iso(T0 + timedelta(minutes=2, seconds=1)),
             "status": "ERROR", "status_description": "JsonException"},
            {"trace_id": TRACE_B, "span_id": "b2b2b2b2b2b2b2b2", "service": "PaymentGateway", "operation": "charge",
             "start": _iso(T0), "end": _iso(T0 + timedelta(seconds=1)), "status": "OK"},
        ],
    )
    _write_jsonl(
        inc / "dlq.jsonl",
        [
            {"message_id": "msg-0042", "entity": "orders/subscriptions/fulfilment", "enqueued_at": _iso(T0 + timedelta(minutes=3)),
             "delivery_count": 10, "dead_letter_reason": "MaxDeliveryCountExceeded",
             "dead_letter_error_description": "customerId missing",
             "application_properties": {"traceparent": f"00-{TRACE_A}-00f067aa0ba902b7-01"}, "body": "{\"customerRef\": \"C-1\"}"},
            {"message_id": "msg-0099", "entity": "payments", "enqueued_at": _iso(T0 + timedelta(minutes=3)),
             "delivery_count": 1, "dead_letter_reason": "Other", "body": "{}"},
        ],
    )
    gt = root / "ground_truth" / "INC-002"
    gt.mkdir(parents=True)
    (gt / "truth.json").write_text('{"category": "message_contract_mismatch"}', encoding="utf-8")
    return root


def _scope(**kw) -> InvestigationScope:
    base = dict(run_id="run_x", window_start=T0 - timedelta(hours=1), window_end=T0 + timedelta(hours=1),
                services=["FulfilmentWorker"], queues=[], correlation_ids=[])
    base.update(kw)
    return InvestigationScope(**base)


def _cfg(dataset: Path):
    return parse_config({"dataset": {"root": str(dataset)}})


# --------------------------------------------------------------------------- dataset FS


def test_ground_truth_paths_are_denied(dataset: Path):
    fs = MockDatasetFS(dataset)
    for rel in ("ground_truth/INC-002/truth.json", "ground_truth", "incidents/../ground_truth/INC-002/truth.json",
                "GROUND_TRUTH/INC-002/truth.json" if os.name == "nt" else "ground_truth/./INC-002"):
        with pytest.raises(DatasetAccessDenied):
            fs.read_text(rel)


def test_paths_outside_dataset_root_are_denied(dataset: Path):
    fs = MockDatasetFS(dataset)
    with pytest.raises(DatasetAccessDenied):
        fs.resolve("../outside.txt")
    with pytest.raises(DatasetAccessDenied):
        fs.resolve(str((dataset / "incidents").resolve()))
    with pytest.raises(DatasetAccessDenied):
        fs.incident_dirs("../ground_truth")


def test_incident_dirs_never_include_ground_truth(dataset: Path):
    assert MockDatasetFS(dataset).incident_dirs() == ["incidents/INC-002"]


# --------------------------------------------------------------------------- telemetry


def test_telemetry_filters_logs_by_service_and_window(dataset: Path):
    adapter = MockTelemetryAdapter(_cfg(dataset))
    logs = adapter.query_logs(_scope())
    assert [e.id for e in logs] == ["log-2"]
    all_logs = adapter.query_logs(_scope(services=[]))
    assert [e.id for e in all_logs] == ["log-1", "log-2"]  # time-ordered


def test_telemetry_returns_whole_traces_touching_scope(dataset: Path):
    spans = MockTelemetryAdapter(_cfg(dataset)).query_traces(_scope())
    assert {s.trace_id for s in spans} == {TRACE_A}
    assert {s.span_id for s in spans} == {"a1a1a1a1a1a1a1a1", "00f067aa0ba902b7"}


def test_telemetry_incident_filter_and_empty_scope(dataset: Path):
    cfg = _cfg(dataset)
    assert MockTelemetryAdapter(cfg, incident="INC-999").query_logs(_scope()) == []
    assert len(MockTelemetryAdapter(cfg, incident="INC-002").query_logs(_scope())) == 1
    far = _scope(window_start=T0 + timedelta(days=1), window_end=T0 + timedelta(days=2))
    assert MockTelemetryAdapter(cfg).query_traces(far) == []


def test_malformed_record_raises_adapter_error(dataset: Path):
    (dataset / "incidents" / "INC-002" / "logs.jsonl").write_text('{"id": "x"}\n', encoding="utf-8")
    with pytest.raises(AdapterError) as exc:
        MockTelemetryAdapter(_cfg(dataset)).query_logs(_scope())
    assert exc.value.adapter_name == "mock-telemetry"
    assert "logs.jsonl:1" in exc.value.reason


def test_missing_dataset_root_raises_adapter_error(tmp_path: Path):
    with pytest.raises(AdapterError, match="dataset root not found"):
        MockTelemetryAdapter(_cfg(tmp_path / "nope")).query_logs(_scope())


# --------------------------------------------------------------------------- dead letters


def test_dlq_peek_filters_by_queue_and_leaves_file_unchanged(dataset: Path):
    path = dataset / "incidents" / "INC-002" / "dlq.jsonl"
    before = path.read_bytes()
    before_mtime = path.stat().st_mtime_ns
    adapter = MockDeadLetterAdapter(_cfg(dataset))
    msgs = adapter.peek_dead_letters(_scope(queues=["orders"]))
    assert [m.message_id for m in msgs] == ["msg-0042"]
    again = adapter.peek_dead_letters(_scope(queues=["orders"]))
    assert again == msgs  # peeking twice sees the same messages
    assert len(adapter.peek_dead_letters(_scope())) == 2
    assert path.read_bytes() == before
    assert path.stat().st_mtime_ns == before_mtime
    assert not hasattr(adapter, "receive") and not hasattr(adapter, "complete")


# --------------------------------------------------------------------------- source control


def _git(cwd: Path, *args: str, date: datetime | None = None) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "dev-alias-1", "GIT_AUTHOR_EMAIL": "dev1@example.com",
           "GIT_COMMITTER_NAME": "dev-alias-1", "GIT_COMMITTER_EMAIL": "dev1@example.com"}
    if date is not None:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date.isoformat()
    out = subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                         cwd=cwd, env=env, capture_output=True, text=True, check=True)
    return out.stdout.strip()


@pytest.fixture()
def repo_dataset(dataset: Path, tmp_path: Path) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git not available")
    src = tmp_path / "src-repo"
    src.mkdir()
    _git(src, "init", "--quiet")
    (src / "components.yaml").write_text(
        "components:\n  FulfilmentWorker: [src/FulfilmentWorker, src/Shared.Contracts]\n  OrderService: src/OrderService\n",
        encoding="utf-8",
    )
    (src / "README.md").write_text("sample\n", encoding="utf-8")
    _git(src, "add", "-A")
    _git(src, "commit", "--quiet", "-m", "initial", date=T0 - timedelta(days=30))
    contracts = src / "src" / "Shared.Contracts"
    contracts.mkdir(parents=True)
    (contracts / "OrderPlaced.cs").write_text(
        "namespace Shared.Contracts;\npublic record OrderPlaced(string CustomerRef);\n", encoding="utf-8")
    _git(src, "add", "-A")
    _git(src, "commit", "--quiet", "-m", "Rename customerId to customerRef", date=T0 - timedelta(days=2))
    svc = src / "src" / "OrderService"
    svc.mkdir(parents=True)
    (svc / "Api.cs").write_text("public class Api {\n  public void Place() {}\n}\n", encoding="utf-8")
    _git(src, "add", "-A")
    _git(src, "commit", "--quiet", "-m", "Add order API", date=T0 - timedelta(days=1))
    _git(src, "bundle", "create", str(dataset / "repo.bundle"), "--all")
    return dataset


def test_source_control_lists_commits_in_window_for_services(repo_dataset: Path, tmp_path: Path):
    adapter = MockSourceControlAdapter(_cfg(repo_dataset), work_dir=str(tmp_path / "clone"))
    since, until = T0 - timedelta(days=7), T0
    commits = adapter.list_commits(["FulfilmentWorker"], since, until)
    assert [c.message for c in commits] == ["Rename customerId to customerRef"]
    c = commits[0]
    assert c.author_alias == "dev-alias-1"
    assert c.changed_files == ["src/Shared.Contracts/OrderPlaced.cs"]
    assert "OrderPlaced" in c.changed_symbols
    assert c.timestamp == T0 - timedelta(days=2)

    every = adapter.list_commits([], since, until)  # no service filter, newest first
    assert [x.message for x in every] == ["Add order API", "Rename customerId to customerRef"]
    assert {"Api", "Place"} <= set(every[0].changed_symbols)

    diff = adapter.diff(c.commit_id, ["src/Shared.Contracts/OrderPlaced.cs"])
    assert "+public record OrderPlaced(string CustomerRef);" in diff


def test_source_control_rejects_unsafe_diff_arguments(repo_dataset: Path, tmp_path: Path):
    adapter = MockSourceControlAdapter(_cfg(repo_dataset), work_dir=str(tmp_path / "clone"))
    with pytest.raises(AdapterError, match="invalid commit identifier"):
        adapter.diff("--output=/tmp/x")
    with pytest.raises(AdapterError, match="invalid path filter"):
        adapter.diff("abcdef1", ["../secret"])


def test_source_control_missing_bundle_raises_adapter_error(dataset: Path):
    with pytest.raises(AdapterError, match="bundle not found"):
        MockSourceControlAdapter(_cfg(dataset)).list_commits([], T0 - timedelta(days=7), T0)


# --------------------------------------------------------------------------- pull requests


def test_pull_request_mock_writes_draft_artefacts(tmp_path: Path):
    runs = tmp_path / "runs"
    adapter = MockPullRequestAdapter(parse_config({}), runs_root=str(runs))
    branch = adapter.create_branch("run_20260115T101500Z_7f3a0c1d", "main", "--- a/x\n+++ b/x\n")
    assert branch == "i2f/run_20260115T101500Z_7f3a0c1d"
    ref = adapter.open_draft_pr(DraftPrRequest(run_id="run_20260115T101500Z_7f3a0c1d", branch=branch, base="main",
                                               title="AI-generated fix", description="RCA body"))
    pr_dir = runs / "run_20260115T101500Z_7f3a0c1d" / "pr"
    assert ref.draft is True and ref.branch == branch
    assert (pr_dir / "fix.patch").read_text(encoding="utf-8") == "--- a/x\n+++ b/x\n"
    assert (pr_dir / "branch.txt").read_text(encoding="utf-8").startswith(branch)
    assert "RCA body" in (pr_dir / "description.md").read_text(encoding="utf-8")
    assert not hasattr(adapter, "merge") and not hasattr(adapter, "mark_ready")


def test_pull_request_mock_rejects_bad_run_ids_and_reused_branches(tmp_path: Path):
    adapter = MockPullRequestAdapter(parse_config({}), runs_root=str(tmp_path / "runs"))
    with pytest.raises(AdapterError, match="invalid run identifier"):
        adapter.create_branch("../escape", "main", "")
    adapter.create_branch("run_1", "main", "")
    with pytest.raises(AdapterError, match="already exists"):
        adapter.create_branch("run_1", "main", "")
    with pytest.raises(AdapterError, match="no branch created"):
        adapter.open_draft_pr(DraftPrRequest(run_id="run_2", branch="i2f/run_2", base="main", title="t", description=""))


# --------------------------------------------------------------------------- registry


def test_registry_builds_mock_adapters_from_default_config(dataset: Path, tmp_path: Path):
    adapters = AdapterRegistry().from_config(_cfg(dataset), runs_root=str(tmp_path / "runs"))
    assert isinstance(adapters.telemetry, MockTelemetryAdapter) and isinstance(adapters.telemetry, TelemetryAdapter)
    assert isinstance(adapters.dead_letter, MockDeadLetterAdapter) and isinstance(adapters.dead_letter, DeadLetterAdapter)
    assert isinstance(adapters.source_control, MockSourceControlAdapter)
    assert isinstance(adapters.source_control, SourceControlAdapter)
    assert isinstance(adapters.pull_request, MockPullRequestAdapter) and isinstance(adapters.pull_request, PullRequestAdapter)
    for a in (adapters.telemetry, adapters.dead_letter, adapters.source_control, adapters.pull_request):
        assert a.name.startswith("mock-")
