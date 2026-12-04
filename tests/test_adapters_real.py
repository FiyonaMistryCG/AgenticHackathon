"""Unit tests for the real adapters (tasks 18.1-18.3) with fake SDK clients and
``httpx.MockTransport``. No real network access."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from incident_to_fix.adapters.azure import (
    AppInsightsTelemetryAdapter,
    ServiceBusDeadLetterAdapter,
    kql_string,
)
from incident_to_fix.adapters.azure_devops import (
    AzureDevOpsPullRequestAdapter,
    AzureDevOpsSourceControlAdapter,
)
from incident_to_fix.adapters.base import (
    AdapterError,
    DeadLetterAdapter,
    DraftPrRequest,
    PullRequestAdapter,
    SourceControlAdapter,
    TelemetryAdapter,
)
from incident_to_fix.adapters.github import (
    GitHubPullRequestAdapter,
    GitHubSourceControlAdapter,
    apply_file_patch,
    parse_unified_diff,
)
from incident_to_fix.adapters.registry import AdapterRegistry
from incident_to_fix.config import default_config, parse_config
from incident_to_fix.models import InvestigationScope

CFG = default_config()
T0 = datetime(2026, 1, 15, 9, 0, tzinfo=UTC)
GH_TOKEN = "ghp_SUPERSECRETtoken1234567890"
ADO_PAT = "adoPATsecretvalue0987654321"
RESOURCE = "/subscriptions/0000/resourceGroups/rg/providers/microsoft.insights/components/shop-ai"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def scope(**kw: Any) -> InvestigationScope:
    base = dict(
        run_id="run_1",
        window_start=T0,
        window_end=T0 + timedelta(hours=1),
        services=["FulfilmentWorker"],
        queues=["orders"],
        correlation_ids=[],
    )
    base.update(kw)
    return InvestigationScope(**base)


# =========================================================================== App Insights


class FakeLogsClient:
    def __init__(self, tables_by_kind: dict[str, list[dict[str, Any]]], status: str = "Success") -> None:
        self.tables_by_kind = tables_by_kind
        self.status = status
        self.calls: list[tuple[str, str, Any]] = []

    def query_resource(self, resource_id: str, query: str, *, timespan: Any) -> Any:
        self.calls.append((resource_id, query, timespan))
        if self.status != "Success":
            return SimpleNamespace(status=self.status, partial_error=SimpleNamespace(message="quota exceeded"))
        kind = query.split(" ", 1)[0] if not query.startswith("let ") else "spans"
        rows = self.tables_by_kind.get(kind, [])
        cols = sorted({k for r in rows for k in r})
        table = SimpleNamespace(columns=cols, rows=[[r.get(c) for c in cols] for r in rows])
        return SimpleNamespace(status=SimpleNamespace(value="Success"), tables=[table])


def _ai_rows() -> dict[str, list[dict[str, Any]]]:
    return {
        "traces": [
            {
                "itemId": "t1", "timestamp": T0 + timedelta(minutes=5), "cloud_RoleName": "FulfilmentWorker",
                "operation_Id": TRACE, "operation_ParentId": "4db7416d88053446", "severityLevel": 1,
                "message": "processing order", "customDimensions": json.dumps({"CategoryName": "OrderConsumer"}),
            }
        ],
        "exceptions": [
            {
                "itemId": "x1", "timestamp": T0 + timedelta(minutes=6), "cloud_RoleName": "FulfilmentWorker",
                "operation_Id": TRACE, "operation_ParentId": TRACE, "severityLevel": 3,
                "type": "System.Text.Json.JsonException", "message": "customerRef could not be mapped",
                "details": [{"parsedStack": [{"method": "OrderConsumer.Handle", "fileName": "OrderConsumer.cs", "line": 42}]}],
                "customDimensions": {},
            }
        ],
        "spans": [
            {
                "id": "d9764d946c950c63", "operation_Id": TRACE, "operation_ParentId": TRACE,
                "cloud_RoleName": "OrderService", "name": "PlaceOrder", "timestamp": T0 + timedelta(minutes=5),
                "duration": 15.0, "success": True, "resultCode": "200", "kind": "request",
            },
            {
                "id": "4db7416d88053446", "operation_Id": TRACE, "operation_ParentId": "d9764d946c950c63",
                "cloud_RoleName": "FulfilmentWorker", "name": "Consume OrderPlaced",
                "timestamp": T0 + timedelta(minutes=5, seconds=1), "duration": 3.0, "success": False,
                "resultCode": "500", "kind": "dependency",
            },
        ],
    }


def test_appinsights_maps_logs_and_exceptions() -> None:
    client = FakeLogsClient(_ai_rows())
    ad = AppInsightsTelemetryAdapter(CFG, logs_client=client, appinsights_resource_id=RESOURCE)
    logs = ad.query_logs(scope())
    assert [e.id for e in logs] == ["t1", "x1"]
    info, exc = logs
    assert info.component == "OrderConsumer" and info.level == "Information"
    assert info.trace_id == TRACE and info.span_id == "4db7416d88053446"
    assert exc.exception_type == "System.Text.Json.JsonException" and exc.level == "Error"
    assert exc.stack == ["at OrderConsumer.Handle in OrderConsumer.cs:line 42"]
    assert exc.span_id is None  # root parent id equals the operation id
    queried = [q for _, q, _ in client.calls]
    assert queried[0].startswith("traces ") and queried[1].startswith("exceptions ")
    assert all('cloud_RoleName in ("FulfilmentWorker")' in q for q in queried)
    assert all(r == RESOURCE for r, _, _ in client.calls)


def test_appinsights_maps_requests_and_dependencies_to_spans() -> None:
    ad = AppInsightsTelemetryAdapter(CFG, logs_client=FakeLogsClient(_ai_rows()), appinsights_resource_id=RESOURCE)
    spans = ad.query_traces(scope())
    root, child = spans
    assert root.parent_span_id is None and root.status == "OK"
    assert root.end - root.start == timedelta(milliseconds=15)
    assert child.parent_span_id == root.span_id and child.status == "ERROR"
    assert child.status_description == "result code 500"
    q = ad.traces_query(scope())
    assert "union requests, dependencies" in q


def test_kql_strings_are_escaped() -> None:
    assert kql_string('a"b\\c') == '"a\\"b\\\\c"'
    ad = AppInsightsTelemetryAdapter(CFG, logs_client=FakeLogsClient({}), appinsights_resource_id=RESOURCE)
    q = ad.logs_queries(scope(services=['x") | take 1 //']))[0]
    assert 'in ("x\\") | take 1 //")' in q


def test_appinsights_partial_result_and_sdk_errors_become_adapter_errors() -> None:
    ad = AppInsightsTelemetryAdapter(
        CFG, logs_client=FakeLogsClient({}, status="PartialError"), appinsights_resource_id=RESOURCE
    )
    with pytest.raises(AdapterError) as ei:
        ad.query_logs(scope())
    assert ei.value.adapter_name == "appinsights-telemetry" and "quota exceeded" in ei.value.reason

    class Boom:
        def query_resource(self, *a: Any, **k: Any) -> Any:
            raise ConnectionError("dns failure")

    ad2 = AppInsightsTelemetryAdapter(CFG, logs_client=Boom(), appinsights_resource_id=RESOURCE)
    with pytest.raises(AdapterError, match="ConnectionError: dns failure"):
        ad2.query_traces(scope())


def test_appinsights_requires_resource_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("I2F_APPINSIGHTS_RESOURCE_ID", raising=False)
    ad = AppInsightsTelemetryAdapter(CFG, logs_client=FakeLogsClient({}))
    with pytest.raises(AdapterError, match="not configured"):
        ad.query_logs(scope())


# =========================================================================== Service Bus


class FakeMessage(SimpleNamespace):
    pass


class FakeReceiver:
    """Records every method call; only ``peek_messages`` is legitimate."""

    def __init__(self, messages: list[FakeMessage], log: list[str]) -> None:
        self.messages = messages
        self.log = log

    def peek_messages(self, max_message_count: int = 1, *, sequence_number: int = 0) -> list[FakeMessage]:
        self.log.append(f"peek:{sequence_number}:{max_message_count}")
        return [m for m in self.messages if m.sequence_number >= sequence_number][:max_message_count]

    def __getattr__(self, item: str) -> Any:  # receive/complete/abandon/... would land here
        self.log.append(f"FORBIDDEN:{item}")
        raise AssertionError(f"forbidden receiver call {item}")

    def close(self) -> None:
        self.log.append("close")


class FakeSbClient:
    def __init__(self, messages: list[FakeMessage]) -> None:
        self.messages = messages
        self.log: list[str] = []
        self.opened: list[dict[str, Any]] = []

    def get_queue_receiver(self, queue_name: str, **kw: Any) -> FakeReceiver:
        self.opened.append({"queue": queue_name, **kw})
        return FakeReceiver(self.messages, self.log)

    def get_subscription_receiver(self, topic_name: str, subscription_name: str, **kw: Any) -> FakeReceiver:
        self.opened.append({"topic": topic_name, "subscription": subscription_name, **kw})
        return FakeReceiver(self.messages, self.log)


def _sb_messages(n: int) -> list[FakeMessage]:
    return [
        FakeMessage(
            sequence_number=i + 1,
            message_id=f"msg-{i:04d}",
            enqueued_time_utc=T0 + timedelta(minutes=i),
            delivery_count=10,
            dead_letter_reason="DeserializationFailed",
            dead_letter_error_description="customerRef could not be mapped",
            application_properties={b"traceparent": b"00-" + TRACE.encode() + b"-4db7416d88053446-01"},
            correlation_id="ord-1",
            body=iter([b'{"orderId":', b'"ord-1"}']),
        )
        for i in range(n)
    ]


def test_servicebus_peeks_dead_letter_subqueue_only() -> None:
    fake = FakeSbClient(_sb_messages(3))
    ad = ServiceBusDeadLetterAdapter(CFG, servicebus_client=fake)
    msgs = ad.peek_dead_letters(scope())
    assert [m.message_id for m in msgs] == ["msg-0000", "msg-0001", "msg-0002"]
    m = msgs[0]
    assert m.entity == "orders" and m.delivery_count == 10
    assert m.body == '{"orderId":"ord-1"}'
    assert m.application_properties["traceparent"].startswith("00-" + TRACE)
    assert m.application_properties["correlationId"] == "ord-1"
    assert str(getattr(fake.opened[0]["sub_queue"], "value", fake.opened[0]["sub_queue"])) == "deadletter"
    assert not any(c.startswith("FORBIDDEN") for c in fake.log)
    assert all(c.startswith("peek:") or c == "close" for c in fake.log)


def test_servicebus_pages_by_sequence_number_and_caps_and_filters_window() -> None:
    fake = FakeSbClient(_sb_messages(150))
    ad = ServiceBusDeadLetterAdapter(CFG, servicebus_client=fake, servicebus_max_messages=120)
    msgs = ad.peek_dead_letters(scope(window_end=T0 + timedelta(minutes=59)))
    assert len(msgs) == 60  # 120 peeked, window keeps minutes 0..59
    peeks = [c for c in fake.log if c.startswith("peek")]
    assert peeks == ["peek:0:100", "peek:101:20"]


def test_servicebus_topic_subscription_entities() -> None:
    fake = FakeSbClient([])
    ad = ServiceBusDeadLetterAdapter(CFG, servicebus_client=fake)
    assert ad.peek_dead_letters(scope(queues=["orders-topic/Subscriptions/fulfilment/$DeadLetterQueue"])) == []
    assert fake.opened[0]["topic"] == "orders-topic" and fake.opened[0]["subscription"] == "fulfilment"


def test_servicebus_errors_become_adapter_errors() -> None:
    class Boom:
        def get_queue_receiver(self, *a: Any, **k: Any) -> Any:
            raise TimeoutError("amqp link timeout")

    ad = ServiceBusDeadLetterAdapter(CFG, servicebus_client=Boom())
    with pytest.raises(AdapterError, match="TimeoutError: amqp link timeout"):
        ad.peek_dead_letters(scope())
    with pytest.raises(AdapterError, match="invalid Service Bus entity"):
        ServiceBusDeadLetterAdapter(CFG, servicebus_client=FakeSbClient([])).peek_dead_letters(
            scope(queues=["a/b"])
        )
    with pytest.raises(AdapterError, match="no Service Bus entities"):
        ServiceBusDeadLetterAdapter(CFG, servicebus_client=FakeSbClient([])).peek_dead_letters(scope(queues=[]))


def test_servicebus_without_namespace_fails_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("I2F_SERVICEBUS_NAMESPACE", raising=False)
    with pytest.raises(AdapterError, match="namespace not configured"):
        ServiceBusDeadLetterAdapter(CFG).peek_dead_letters(scope())


# =========================================================================== patch helpers

BASE_FILE = "line1\nline2\nline3\nline4\n"
PATCH = """diff --git a/src/A.cs b/src/A.cs
index 111..222 100644
--- a/src/A.cs
+++ b/src/A.cs
@@ -1,3 +1,3 @@
 line1
-line2
+line2 fixed
 line3
diff --git a/src/New.cs b/src/New.cs
new file mode 100644
--- /dev/null
+++ b/src/New.cs
@@ -0,0 +1,2 @@
+public class New {}
+// end
diff --git a/src/Old.cs b/src/Old.cs
deleted file mode 100644
--- a/src/Old.cs
+++ /dev/null
@@ -1 +0,0 @@
-gone
"""


def test_parse_and_apply_unified_diff() -> None:
    fps = parse_unified_diff(PATCH)
    assert [(f.old_path, f.new_path) for f in fps] == [
        ("src/A.cs", "src/A.cs"),
        (None, "src/New.cs"),
        ("src/Old.cs", None),
    ]
    assert apply_file_patch(BASE_FILE, fps[0]) == "line1\nline2 fixed\nline3\nline4\n"
    assert apply_file_patch(None, fps[1]) == "public class New {}\n// end\n"
    assert apply_file_patch("gone\n", fps[2]) is None
    # CRLF files keep their line endings
    assert apply_file_patch(BASE_FILE.replace("\n", "\r\n"), fps[0]) == "line1\r\nline2 fixed\r\nline3\r\nline4\r\n"


def test_patch_that_does_not_apply_raises() -> None:
    from incident_to_fix.adapters.github import PatchError

    with pytest.raises(PatchError):
        apply_file_patch("something else\n", parse_unified_diff(PATCH)[0])


# =========================================================================== GitHub


class Recorder:
    """httpx.MockTransport handler routing by (method, path)."""

    def __init__(self, routes: dict[tuple[str, str], Any]) -> None:
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.routes.get((request.method, request.url.path))
        if handler is None:
            return httpx.Response(404, json={"message": "Not Found"})
        if callable(handler):
            return handler(request)
        status, body = handler
        if isinstance(body, str):
            return httpx.Response(status, text=body)
        return httpx.Response(status, json=body)

    def bodies(self, method: str, path: str) -> list[Any]:
        return [json.loads(r.content) for r in self.requests if r.method == method and r.url.path == path]


@pytest.fixture
def gh_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", GH_TOKEN)


def _gh(cls: type, rec: Recorder, **kw: Any) -> Any:
    return cls(CFG, github_repo="contoso/shop", http_transport=httpx.MockTransport(rec), **kw)


SHA1 = "9c1e2b4" + "0" * 33
SHA_BASE = "a" * 40


def test_github_lists_commits_with_files_and_symbols(gh_env: None) -> None:
    rec = Recorder({
        ("GET", "/repos/contoso/shop/commits"): (200, [{"sha": SHA1}]),
        ("GET", f"/repos/contoso/shop/commits/{SHA1}"): (200, {
            "sha": SHA1,
            "author": {"login": "dev-alias"},
            "commit": {"message": "Rename customerId\n\nbody", "committer": {"date": "2026-01-14T10:00:00Z"}},
            "files": [{"filename": "src/Shared.Contracts/OrderPlaced.cs",
                       "patch": "@@ -1,3 +1,3 @@ public record OrderPlaced\n-  string CustomerId\n+  string CustomerRef"}],
        }),
    })
    sc = _gh(GitHubSourceControlAdapter, rec)
    assert isinstance(sc, SourceControlAdapter)
    commits = sc.list_commits(["FulfilmentWorker"], T0 - timedelta(days=7), T0)
    assert len(commits) == 1
    c = commits[0]
    assert c.commit_id == SHA1 and c.author_alias == "dev-alias" and c.message == "Rename customerId"
    assert c.changed_files == ["src/Shared.Contracts/OrderPlaced.cs"]
    assert "OrderPlaced" in c.changed_symbols
    first = rec.requests[0]
    assert first.headers["Authorization"] == f"Bearer {GH_TOKEN}"
    assert first.url.params["since"] == "2026-01-08T09:00:00Z" and first.url.params["until"] == "2026-01-15T09:00:00Z"


def test_github_diff_filters_paths(gh_env: None) -> None:
    diff_text = "diff --git a/x.cs b/x.cs\n+a\ndiff --git a/y/z.cs b/y/z.cs\n+b\n"
    rec = Recorder({("GET", f"/repos/contoso/shop/commits/{SHA1}"): (200, diff_text)})
    sc = _gh(GitHubSourceControlAdapter, rec)
    assert sc.diff(SHA1, ["y"]) == "diff --git a/y/z.cs b/y/z.cs\n+b\n"
    assert rec.requests[0].headers["Accept"] == "application/vnd.github.diff"
    with pytest.raises(AdapterError, match="invalid commit"):
        sc.diff("not-a-sha;rm")


def _gh_pr_routes(rec_files: dict[str, str]) -> dict[tuple[str, str], Any]:
    repo = "/repos/contoso/shop"
    routes: dict[tuple[str, str], Any] = {
        ("GET", f"{repo}/git/ref/heads/main"): (200, {"object": {"sha": SHA_BASE}}),
        ("GET", f"{repo}/git/commits/{SHA_BASE}"): (200, {"tree": {"sha": "t" * 40}}),
        ("POST", f"{repo}/git/trees"): (201, {"sha": "n" * 40}),
        ("POST", f"{repo}/git/commits"): (201, {"sha": "c" * 40}),
        ("POST", f"{repo}/git/refs"): (201, {"ref": "refs/heads/i2f/run_1"}),
        ("POST", f"{repo}/pulls"): (201, {"number": 7, "html_url": "https://github.com/contoso/shop/pull/7", "draft": True}),
    }
    for path, text in rec_files.items():
        routes[("GET", f"{repo}/contents/{path}")] = (200, text)
    return routes


def test_github_create_branch_and_open_draft_pr(gh_env: None) -> None:
    rec = Recorder(_gh_pr_routes({"src/A.cs": BASE_FILE, "src/Old.cs": "gone\n"}))
    pr = _gh(GitHubPullRequestAdapter, rec)
    assert isinstance(pr, PullRequestAdapter)
    assert not any(hasattr(pr, m) for m in ("merge", "merge_pr", "mark_ready", "ready_for_review", "update_pr"))
    branch = pr.create_branch("run_1", "main", PATCH)
    assert branch == "i2f/run_1"
    tree = rec.bodies("POST", "/repos/contoso/shop/git/trees")[0]
    assert tree["base_tree"] == "t" * 40
    entries = {(e["path"], e.get("content"), "sha" in e) for e in tree["tree"]}
    assert ("src/A.cs", "line1\nline2 fixed\nline3\nline4\n", False) in entries
    assert ("src/New.cs", "public class New {}\n// end\n", False) in entries
    assert ("src/Old.cs", None, True) in entries
    assert rec.bodies("POST", "/repos/contoso/shop/git/commits")[0]["parents"] == [SHA_BASE]
    assert rec.bodies("POST", "/repos/contoso/shop/git/refs")[0] == {"ref": "refs/heads/i2f/run_1", "sha": "c" * 40}

    ref = pr.open_draft_pr(DraftPrRequest(run_id="run_1", branch=branch, base="main", title="Fix", description="AI-generated"))
    assert ref.draft is True and ref.id == "7" and ref.url.endswith("/pull/7")
    assert rec.bodies("POST", "/repos/contoso/shop/pulls")[0]["draft"] is True


def test_github_refuses_existing_branch(gh_env: None) -> None:
    routes = _gh_pr_routes({"src/A.cs": BASE_FILE})
    routes[("GET", "/repos/contoso/shop/git/ref/heads/i2f/run_1")] = (200, {"object": {"sha": SHA_BASE}})
    rec = Recorder(routes)
    with pytest.raises(AdapterError, match="already exists"):
        _gh(GitHubPullRequestAdapter, rec).create_branch("run_1", "main", PATCH)
    assert not rec.bodies("POST", "/repos/contoso/shop/git/refs")


def test_github_missing_token_and_no_leaks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    sc = _gh(GitHubSourceControlAdapter, Recorder({}))
    with pytest.raises(AdapterError) as ei:
        sc.list_commits([], T0, T0)
    assert ei.value.reason == "environment variable GITHUB_TOKEN is not set"

    monkeypatch.setenv("GITHUB_TOKEN", GH_TOKEN)

    def echo_token(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": f"Bad credentials {request.headers['Authorization']}"})

    rec = Recorder({("GET", "/repos/contoso/shop/commits"): echo_token})
    sc = _gh(GitHubSourceControlAdapter, rec)
    with pytest.raises(AdapterError) as ei:
        sc.list_commits([], T0, T0)
    assert "HTTP 401" in ei.value.reason
    for text in (str(ei.value), repr(ei.value), repr(sc), str(vars(sc)), str(ei.value.to_dict())):
        assert GH_TOKEN not in text


def test_github_connection_error_normalised(gh_env: None) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    sc = GitHubSourceControlAdapter(CFG, github_repo="contoso/shop", http_transport=httpx.MockTransport(fail))
    with pytest.raises(AdapterError) as ei:
        sc.diff(SHA1)
    assert ei.value.adapter_name == "github-source-control" and "ConnectError" in ei.value.reason


def test_github_requires_repo(gh_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("I2F_GITHUB_REPO", raising=False)
    sc = GitHubSourceControlAdapter(CFG, http_transport=httpx.MockTransport(Recorder({})))
    with pytest.raises(AdapterError, match="repository not configured"):
        sc.diff(SHA1)


# =========================================================================== Azure DevOps

ADO_REPO = "/contoso/Shop/_apis/git/repositories/shop"


@pytest.fixture
def ado_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AZURE_DEVOPS_PAT", ADO_PAT)


def _ado(cls: type, rec: Recorder) -> Any:
    return cls(
        CFG,
        azure_devops_org_url="https://dev.azure.com/contoso",
        azure_devops_project="Shop",
        azure_devops_repo="shop",
        http_transport=httpx.MockTransport(rec),
    )


def _items_handler(contents: dict[tuple[str, str], str]) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        key = (request.url.params["path"], request.url.params["versionDescriptor.version"])
        if key not in contents:
            return httpx.Response(404, json={"message": "item not found"})
        return httpx.Response(200, json={"path": key[0], "content": contents[key]})

    return handler


def test_ado_lists_commits_and_builds_diff(ado_env: None) -> None:
    parent = "b" * 40
    rec = Recorder({
        ("GET", f"{ADO_REPO}/commits"): (200, {"count": 1, "value": [{
            "commitId": SHA1, "author": {"name": "dev-alias", "date": "2026-01-14T10:00:00Z"},
            "committer": {"date": "2026-01-14T10:00:00Z"}, "comment": "Rename customerId",
        }]}),
        ("GET", f"{ADO_REPO}/commits/{SHA1}/changes"): (200, {"changes": [
            {"item": {"path": "/src/Contracts/OrderPlaced.cs", "gitObjectType": "blob"}, "changeType": "edit"},
        ]}),
        ("GET", f"{ADO_REPO}/commits/{SHA1}"): (200, {"commitId": SHA1, "parents": [parent]}),
        ("GET", f"{ADO_REPO}/items"): _items_handler({
            ("/src/Contracts/OrderPlaced.cs", parent): "public record OrderPlaced(string CustomerId);\n",
            ("/src/Contracts/OrderPlaced.cs", SHA1): "public record OrderPlaced(string CustomerRef);\n",
        }),
    })
    sc = _ado(AzureDevOpsSourceControlAdapter, rec)
    assert isinstance(sc, SourceControlAdapter)
    commits = sc.list_commits([], T0 - timedelta(days=7), T0)
    assert commits[0].changed_files == ["src/Contracts/OrderPlaced.cs"]
    assert "OrderPlaced" in commits[0].changed_symbols
    assert commits[0].author_alias == "dev-alias"
    expected_auth = "Basic " + base64.b64encode(f":{ADO_PAT}".encode()).decode()
    assert rec.requests[0].headers["Authorization"] == expected_auth
    assert rec.requests[0].url.params["api-version"] == "7.1"

    d = sc.diff(SHA1)
    assert d.startswith("diff --git a/src/Contracts/OrderPlaced.cs b/src/Contracts/OrderPlaced.cs\n")
    assert "-public record OrderPlaced(string CustomerId);" in d
    assert "+public record OrderPlaced(string CustomerRef);" in d
    assert sc.diff(SHA1, ["other/dir"]) == ""


def test_ado_create_branch_push_and_draft_pr(ado_env: None) -> None:
    rec = Recorder({
        ("GET", f"{ADO_REPO}/refs"): (200, {"value": [{"name": "refs/heads/main", "objectId": SHA_BASE}]}),
        ("GET", f"{ADO_REPO}/items"): _items_handler({
            ("/src/A.cs", SHA_BASE): BASE_FILE, ("/src/Old.cs", SHA_BASE): "gone\n",
        }),
        ("POST", f"{ADO_REPO}/pushes"): (201, {"pushId": 1}),
        ("POST", f"{ADO_REPO}/pullrequests"): (201, {"pullRequestId": 42, "isDraft": True}),
    })
    pr = _ado(AzureDevOpsPullRequestAdapter, rec)
    assert isinstance(pr, PullRequestAdapter)
    assert not any(hasattr(pr, m) for m in ("merge", "complete", "publish", "mark_ready", "set_auto_complete"))
    branch = pr.create_branch("run_1", "main", PATCH)
    assert branch == "i2f/run_1"
    push = rec.bodies("POST", f"{ADO_REPO}/pushes")[0]
    assert push["refUpdates"] == [{"name": "refs/heads/i2f/run_1", "oldObjectId": "0" * 40}]
    commit = push["commits"][0]
    assert commit["parents"] == [SHA_BASE]
    changes = {(c["changeType"], c["item"]["path"]): c.get("newContent", {}).get("content") for c in commit["changes"]}
    assert changes[("edit", "/src/A.cs")] == "line1\nline2 fixed\nline3\nline4\n"
    assert changes[("add", "/src/New.cs")] == "public class New {}\n// end\n"
    assert ("delete", "/src/Old.cs") in changes

    ref = pr.open_draft_pr(DraftPrRequest(run_id="run_1", branch=branch, base="main", title="Fix", description="x" * 5000))
    body = rec.bodies("POST", f"{ADO_REPO}/pullrequests")[0]
    assert body["isDraft"] is True
    assert body["sourceRefName"] == "refs/heads/i2f/run_1" and body["targetRefName"] == "refs/heads/main"
    assert len(body["description"]) <= 4000
    assert ref.draft is True and ref.id == "42"
    assert ref.url == "https://dev.azure.com/contoso/Shop/_git/shop/pullrequest/42"


def test_ado_errors_redact_pat(ado_env: None) -> None:
    def leak(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"message": f"server echoed {ADO_PAT}"})

    sc = _ado(AzureDevOpsSourceControlAdapter, Recorder({("GET", f"{ADO_REPO}/commits"): leak}))
    with pytest.raises(AdapterError) as ei:
        sc.list_commits([], T0, T0)
    assert "HTTP 500" in ei.value.reason
    for text in (str(ei.value), repr(sc), str(vars(sc))):
        assert ADO_PAT not in text


def test_ado_missing_pat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AZURE_DEVOPS_PAT", raising=False)
    with pytest.raises(AdapterError, match="AZURE_DEVOPS_PAT is not set"):
        _ado(AzureDevOpsSourceControlAdapter, Recorder({})).diff(SHA1)


# =========================================================================== registry / config (18.3)


def test_config_accepts_real_adapter_names() -> None:
    cfg = parse_config({"adapters": {
        "telemetry": "appinsights", "dead_letter": "servicebus",
        "source_control": "github", "pull_request": "azure_devops",
    }})
    assert cfg.adapters.telemetry == "appinsights"


@pytest.mark.parametrize(
    ("kind", "name", "cls", "proto"),
    [
        ("telemetry", "appinsights", AppInsightsTelemetryAdapter, TelemetryAdapter),
        ("dead_letter", "servicebus", ServiceBusDeadLetterAdapter, DeadLetterAdapter),
        ("source_control", "github", GitHubSourceControlAdapter, SourceControlAdapter),
        ("pull_request", "github", GitHubPullRequestAdapter, PullRequestAdapter),
        ("source_control", "azure_devops", AzureDevOpsSourceControlAdapter, SourceControlAdapter),
        ("pull_request", "azure_devops", AzureDevOpsPullRequestAdapter, PullRequestAdapter),
    ],
)
def test_registry_resolves_real_adapters_without_network(kind: str, name: str, cls: type, proto: type) -> None:
    adapter = AdapterRegistry().create(kind, name, CFG)  # construction is lazy: no creds, no I/O
    assert isinstance(adapter, cls) and isinstance(adapter, proto)


def test_registry_from_config_builds_real_set() -> None:
    cfg = parse_config({"adapters": {
        "telemetry": "appinsights", "dead_letter": "servicebus",
        "source_control": "azure_devops", "pull_request": "github",
    }})
    s = AdapterRegistry().from_config(cfg)
    assert isinstance(s.telemetry, AppInsightsTelemetryAdapter)
    assert isinstance(s.dead_letter, ServiceBusDeadLetterAdapter)
    assert isinstance(s.source_control, AzureDevOpsSourceControlAdapter)
    assert isinstance(s.pull_request, GitHubPullRequestAdapter)
