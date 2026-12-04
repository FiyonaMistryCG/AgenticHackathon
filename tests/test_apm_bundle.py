"""Catalog-install simulation for the self-contained APM bundles (wave A1).

`apm install` deploys only `.apm/`. These tests copy `.apm/` (or `.apm/hooks/` alone) to
a temp dir, clear PYTHONPATH/I2F_HOME, and run the shipped launcher and hook from there,
so nothing under `src/` can be used:

* the skill launcher puts its own `scripts/` first on sys.path (asserted via `version`);
* the hook runs under `python -I -S` (no site-packages), so the full core is not
  importable and the bundled stdlib-only `i2f_core` must do the masking.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INCIDENT = REPO / "dataset" / "incidents" / "INC-002"
LABELS = REPO / "dataset" / "labels" / "sensitive.jsonl"
REPO_BUNDLE = REPO / "dataset" / "repo.bundle"
ENGINE_REL = Path(".apm") / "skills" / "rca-triage" / "scripts" / "i2f_engine.py"
EXAMPLES_REL = Path(".apm") / "skills" / "rca-triage" / "references" / "examples"


def _env() -> dict[str, str]:
    drop = {"PYTHONPATH", "I2F_HOME", "I2F_CONFIG", "PYTHONHOME"}
    return {k: v for k, v in os.environ.items() if k not in drop}


def _labelled_values(incident: str = "INC-002") -> set[str]:
    values = set()
    for line in LABELS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            if rec["incident_id"] == incident:
                values.add(rec["value"])
    assert values, "expected sensitive labels for the incident"
    return values


@pytest.fixture(scope="module")
def install(tmp_path_factory) -> Path:
    """A temp workspace holding only a copy of `.apm/` (no src/, no pyproject)."""
    root = tmp_path_factory.mktemp("catalog-install")
    shutil.copytree(REPO / ".apm", root / ".apm",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return root


def run_engine(install: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(install / ENGINE_REL), *args],
        cwd=str(install), env=_env(), input=stdin, capture_output=True, timeout=120,
    )


def _out(proc: subprocess.CompletedProcess) -> str:
    return proc.stdout.decode("utf-8") + proc.stderr.decode("utf-8")


def _json(proc: subprocess.CompletedProcess):
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    return json.loads(proc.stdout.decode("utf-8"))


# --------------------------------------------------------------------------- sync


def test_sync_check_passes():
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "sync_apm.py"), "--check"],
                          capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("utf-8")


def test_bundles_contain_no_bytecode_or_excluded_modules():
    skill = REPO / ".apm" / "skills" / "rca-triage" / "scripts" / "incident_to_fix"
    for name in ("cli.py", "headless.py", "mcp_server.py", "run", "fix", "eval", "packaging",
                 "adapters/azure.py", "adapters/github.py", "adapters/azure_devops.py",
                 "adapters/registry.py"):
        assert not (skill / name).exists(), name
    hook = REPO / ".apm" / "hooks" / "scripts" / "i2f_core"
    assert (hook / "masking" / "masker.py").is_file()
    assert not (hook / "config.py").exists()  # hook path stays pydantic-free


# --------------------------------------------------------------------------- launcher


def test_version_runs_the_bundled_engine(install):
    doc = _json(run_engine(install, "version"))
    assert Path(doc["engine_path"]).resolve().is_relative_to(install.resolve())
    assert doc["version"]


@pytest.mark.parametrize("name", ["logs.jsonl", "traces.jsonl", "dlq.jsonl"])
def test_mask_removes_every_labelled_value(install, name):
    proc = run_engine(install, "mask", str(INCIDENT / name))
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    out = proc.stdout.decode("utf-8")
    leaked = [v for v in _labelled_values() if v in out]
    assert not leaked, f"{len(leaked)} labelled value(s) leaked"
    counts = json.loads(proc.stderr.decode("utf-8").strip().splitlines()[-1])
    assert set(counts) == {"counts", "total"}
    # every output line is still a JSON record
    assert all(json.loads(line) for line in out.splitlines() if line.strip())


def test_mask_stdin_text_and_counts(install):
    proc = run_engine(install, "mask", "-", stdin=b"contact jane.doe@example.com now")
    assert proc.returncode == 0
    assert proc.stdout.decode("utf-8") == "contact <EMAIL_1> now"
    assert json.loads(proc.stderr.decode("utf-8"))["counts"] == {"EMAIL": 1}


def test_mask_fails_closed_on_invalid_rules(install, tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: [{category: X, pattern: '([unclosed'}]\n", encoding="utf-8")
    secret = b"jane.doe@example.com"
    proc = run_engine(install, "mask", "-", "--rules", str(rules), stdin=secret)
    assert proc.returncode == 2
    assert proc.stdout == b""
    assert "jane.doe" not in _out(proc)


def test_telemetry_findings_are_masked(install):
    proc = run_engine(install, "telemetry", "--logs", str(INCIDENT / "logs.jsonl"),
                      "--traces", str(INCIDENT / "traces.jsonl"))
    doc = _json(proc)
    assert doc["category"] == "telemetry" and doc["findings"]
    kinds = {f["data"].get("kind") for f in doc["findings"]}
    assert "error_signature" in kinds
    assert not [v for v in _labelled_values() if v in proc.stdout.decode("utf-8")]


def test_dlq_findings_with_contract_and_read_only(install, tmp_path):
    dlq = tmp_path / "dlq.jsonl"
    shutil.copy2(INCIDENT / "dlq.jsonl", dlq)
    before = dlq.read_bytes()
    contract = tmp_path / "orderplaced.v1.schema.json"
    contract.write_text(json.dumps({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "OrderPlaced v1", "type": "object", "additionalProperties": False,
        "properties": {k: {} for k in ("orderId", "customerId", "items", "couponCode",
                                       "totalAmount", "currency", "placedAt")},
    }), encoding="utf-8")
    proc = run_engine(install, "dlq", "--messages", str(dlq), "--traces",
                      str(INCIDENT / "traces.jsonl"), "--contract", str(contract))
    doc = _json(proc)
    assert doc["category"] == "dead_letter"
    kinds = {f["data"]["kind"] for f in doc["findings"]}
    assert {"dlq_group", "contract_violation", "trace_correlation"} <= kinds
    assert dlq.read_bytes() == before
    assert not [v for v in _labelled_values() if v in proc.stdout.decode("utf-8")]


def test_invalid_input_error_does_not_echo_content(install, tmp_path):
    bad = tmp_path / "logs.jsonl"
    bad.write_text('{"id": "x", "message": "jane.doe@example.com"}\n', encoding="utf-8")
    proc = run_engine(install, "telemetry", "--logs", str(bad))
    assert proc.returncode == 1
    assert "jane.doe@example.com" not in _out(proc)
    assert "invalid LogEntry" in proc.stderr.decode("utf-8")


@pytest.fixture(scope="module")
def git_repo(tmp_path_factory) -> Path:
    if shutil.which("git") is None:
        pytest.skip("git not available")
    target = tmp_path_factory.mktemp("repo") / "sample"
    subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "--quiet", str(REPO_BUNDLE),
                    str(target)], check=True, capture_output=True, timeout=120)
    return target


def _incident_ts() -> datetime:
    doc = json.loads((INCIDENT / "incident.json").read_text(encoding="utf-8"))
    return datetime.fromisoformat(doc["timestamp"]).astimezone(UTC)


def test_git_commits_and_rank_commits(install, git_repo, tmp_path):
    until = _incident_ts()
    since = until - timedelta(days=7)
    proc = run_engine(install, "git-commits", "--repo", str(git_repo),
                      "--since", since.isoformat(), "--until", until.isoformat())
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    lines = [json.loads(x) for x in proc.stdout.decode("utf-8").splitlines() if x.strip()]
    assert lines, "expected commits in the look-back window"
    for c in lines:
        assert set(c) == {"commit_id", "author_alias", "timestamp", "message",
                          "changed_files", "changed_symbols"}
        assert len(c["commit_id"]) == 40
    assert any(s for c in lines for s in c["changed_symbols"])
    commits = tmp_path / "commits.jsonl"
    commits.write_bytes(proc.stdout)

    findings = []
    for name, args in (("tel.json", ["telemetry", "--logs", str(INCIDENT / "logs.jsonl"),
                                     "--traces", str(INCIDENT / "traces.jsonl")]),
                       ("dlq.json", ["dlq", "--messages", str(INCIDENT / "dlq.jsonl")])):
        out = run_engine(install, *args)
        assert out.returncode == 0
        (tmp_path / name).write_bytes(out.stdout)
        findings.append(str(tmp_path / name))

    # INC-002's analyzer findings name only the consumer side (FulfilmentWorker), which no
    # commit in the window touches: the core reports an empty, reasoned ranking.
    analyzers_only = _json(run_engine(install, "rank-commits", "--findings", *findings,
                                      "--commits", str(commits)))
    assert analyzers_only["candidates"] == []
    assert analyzers_only["empty_reason"] == "no changes in look-back window"

    # A specialist finding that names the contract type and file ranks the culprit first.
    contract_finding = tmp_path / "contract.json"
    contract_finding.write_text(json.dumps({
        "category": "dead_letter", "summary": "OrderPlaced v1 contract mismatch",
        "evidence": [{"id": "E1", "source_type": "dlq_message", "source_id": "msg-0042",
                      "excerpt": "DeserializationFailed"}],
        "data": {"symbols": ["SampleShop.Contracts.OrderPlaced"],
                 "files": ["src/Shared.Contracts/OrderPlaced.cs"]},
    }), encoding="utf-8")
    ranking = _json(run_engine(install, "rank-commits", "--findings", *findings,
                               str(contract_finding), "--commits", str(commits), "--limit", "3"))
    assert 1 <= len(ranking["candidates"]) <= 3
    assert ranking["candidates"][0]["commit_id"].startswith("0058e06")
    assert [c["rank"] for c in ranking["candidates"]] == list(range(1, len(ranking["candidates"]) + 1))
    assert all(c["score"] > 0 and c["matched_terms"] for c in ranking["candidates"])

    empty = tmp_path / "none.jsonl"
    empty.write_text("", encoding="utf-8")
    none = _json(run_engine(install, "rank-commits", "--findings", *findings, "--commits", str(empty)))
    assert none == {"candidates": [], "empty_reason": "no changes in look-back window"}


def _examples(install: Path) -> list[Path]:
    found = sorted((install / EXAMPLES_REL).glob("*.rca.json"))
    assert found
    return found


def test_validate_rca_accepts_examples_structurally(install):
    for example in _examples(install):
        doc = _json(run_engine(install, "validate-rca", str(example)))
        assert doc["valid"] is True, (example.name, doc["errors"])
        assert doc["evidence_resolution"] == "unchecked"
        assert doc["warnings"]


def test_validate_rca_checks_evidence_with_artefact_index(install, tmp_path):
    example = _examples(install)[0]
    report = json.loads(example.read_text(encoding="utf-8"))
    index: dict[str, list[str]] = {"log": [], "span": [], "dlq_message": [], "commit": []}
    for item in report["evidence"]:
        index[item["source_type"]].append(item["source_id"])
    good = tmp_path / "artefacts.json"
    good.write_text(json.dumps(index), encoding="utf-8")
    ok = _json(run_engine(install, "validate-rca", str(example), "--artefacts", str(good)))
    assert ok["valid"] is True and ok["evidence_resolution"] == "checked"

    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    proc = run_engine(install, "validate-rca", str(example), "--artefacts", str(empty))
    assert proc.returncode == 1
    doc = json.loads(proc.stdout.decode("utf-8"))
    assert doc["valid"] is False
    assert {e["rule"] for e in doc["errors"]} == {"evidence_resolution"}


def test_validate_rca_rejects_broken_report(install, tmp_path):
    report = json.loads(_examples(install)[0].read_text(encoding="utf-8"))
    report["confidence"] = 7
    report["failure_category"] = "not_a_category"
    path = tmp_path / "bad.rca.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    proc = run_engine(install, "validate-rca", str(path))
    assert proc.returncode == 1
    rules = {e["rule"] for e in json.loads(proc.stdout.decode("utf-8"))["errors"]}
    assert {"confidence", "failure_category"} <= rules


def test_validate_rca_with_playbook_extension(install):
    ext = install / ".apm" / "skills" / "rca-triage" / "assets" / "playbook-extension.example.yaml"
    for example in _examples(install):
        doc = _json(run_engine(install, "validate-rca", str(example), "--extension", str(ext)))
        assert doc["valid"] is True


def test_render_rca_has_ai_banner(install):
    proc = run_engine(install, "render-rca", str(_examples(install)[0]))
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    md = proc.stdout.decode("utf-8")
    assert md.startswith("# Root-cause analysis:")
    assert "AI-generated content" in md


def test_verify_audit_intact_and_tampered(install, tmp_path):
    from incident_to_fix.audit import AuditTrail

    trail = AuditTrail(tmp_path / "runs")
    for i in range(3):
        trail.append("run-1", "tool_call", "tester", {"step": i})
    path = trail.path_for("run-1")
    doc = _json(run_engine(install, "verify-audit", str(path)))
    assert doc["intact"] is True and doc["entries_checked"] == 3

    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["payload"] = {"step": 99}
    lines[1] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc = run_engine(install, "verify-audit", str(path))
    assert proc.returncode == 1
    assert json.loads(proc.stdout.decode("utf-8"))["intact"] is False


# --------------------------------------------------------------------------- hook


@pytest.fixture()
def hooks_only(tmp_path) -> Path:
    """Only `.apm/hooks/` copied, as APM deploys hooks separately from skills."""
    dest = tmp_path / "hooks"
    shutil.copytree(REPO / ".apm" / "hooks", dest,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return dest


def run_hook(hooks: Path, mode: str, event: dict, cwd: Path | None = None) -> subprocess.CompletedProcess:
    # -I -S: no site-packages, so the installed kit core cannot be imported.
    return subprocess.run(
        [sys.executable, "-I", "-S", str(hooks / "scripts" / "i2f_mask_hook.py"), mode],
        input=json.dumps(event).encode("utf-8"), capture_output=True,
        cwd=str(cwd or hooks), env=_env(), timeout=60,
    )


def test_bundled_core_is_stdlib_only(hooks_only):
    probe = ("import sys; sys.path.insert(0, sys.argv[1]); import i2f_core.hooks.masking_hook as m; "
             "assert m.load_config is None; "
             "bad = [n for n in ('pydantic', 'yaml', 'cryptography', 'incident_to_fix', 'jsonschema') "
             "if n in sys.modules]; print(bad)")
    proc = subprocess.run([sys.executable, "-I", "-S", "-c", probe, str(hooks_only / "scripts")],
                          capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("utf-8")
    assert proc.stdout.decode("utf-8").strip() == "[]"


def test_hook_allows_clean_prompt(hooks_only):
    proc = run_hook(hooks_only, "prompt", {"hook_event_name": "UserPromptSubmit",
                                           "prompt": "why is the orders DLQ growing?"})
    assert proc.returncode == 0, proc.stderr.decode("utf-8")


def test_hook_blocks_email_without_echo(hooks_only):
    secret = "jane.doe@example.com"
    proc = run_hook(hooks_only, "prompt", {"hook_event_name": "UserPromptSubmit",
                                           "prompt": f"mail {secret} bounced"})
    assert proc.returncode == 2
    out = _out(proc)
    assert secret not in out and "<EMAIL_1>" in out


def test_hook_tool_input_blocks_and_allows(hooks_only):
    blocked = run_hook(hooks_only, "tool-input", {"tool_name": "Bash",
                                                  "tool_input": {"command": "echo jane.doe@example.com"}})
    assert blocked.returncode == 2 and "jane.doe@example.com" not in _out(blocked)
    clean = run_hook(hooks_only, "tool-input", {"tool_name": "Read",
                                                "tool_input": {"file_path": "src/app.cs"}})
    assert clean.returncode == 0, clean.stderr.decode("utf-8")


def test_hook_fails_closed_when_config_needs_missing_yaml(hooks_only, tmp_path):
    # Under -S PyYAML is unavailable; a config file must then block, never allow.
    (tmp_path / "i2f.config.yaml").write_text("masking: {}\n", encoding="utf-8")
    proc = run_hook(hooks_only, "prompt", {"prompt": "hello"}, cwd=tmp_path)
    assert proc.returncode == 2
    assert "PyYAML" in proc.stderr.decode("utf-8")


def test_hook_blocks_with_install_hint_when_no_core(tmp_path):
    bare = tmp_path / "bare-hooks"
    shutil.copytree(REPO / ".apm" / "hooks", bare,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "i2f_core"))
    proc = run_hook(bare, "prompt", {"prompt": "hello"})
    assert proc.returncode == 2
    assert "masking engine unavailable" in proc.stderr.decode("utf-8")
