"""Harness-level approval gate and hash-chained audit hooks (.apm/hooks/i2f-approval-gate.json,
.apm/hooks/i2f-audit-log.json).

Each script runs as a subprocess from a temporary copy of ``.apm/hooks/`` with
PYTHONPATH cleared, simulating a catalog install without the ``incident_to_fix`` core.
Sample secrets/PII are assembled at runtime so the package scan stays clean.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
HOOKS_SRC = REPO / ".apm" / "hooks"
GATE_JSON = HOOKS_SRC / "i2f-approval-gate.json"
AUDIT_JSON = HOOKS_SRC / "i2f-audit-log.json"
GENESIS = "0" * 64

EMAIL = "jane.doe" + "@" + "example.com"
TOKEN = "gh" + "p_" + "A1b2C3d4" * 5


# ----------------------------------------------------------------------------- helpers


@pytest.fixture(scope="module")
def hooks(tmp_path_factory) -> Path:
    dst = tmp_path_factory.mktemp("catalog") / "hooks"
    shutil.copytree(HOOKS_SRC, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


@pytest.fixture()
def ws(tmp_path) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    return root


def _env(extra: dict | None = None) -> dict:
    drop = {"PYTHONPATH", "CLAUDE_PROJECT_DIR", "I2F_WORKSPACE", "I2F_HOME", "I2F_CONFIG"}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(extra or {})
    return env


def _run(hooks: Path, script: str, stdin: bytes, cwd: Path, args: tuple = (), env: dict | None = None):
    return subprocess.run(
        [sys.executable, str(hooks / "scripts" / script), *args],
        input=stdin, capture_output=True, cwd=str(cwd), env=_env(env), timeout=60,
    )


def gate(hooks: Path, ws: Path, event: dict | bytes):
    raw = event if isinstance(event, bytes) else json.dumps(event).encode("utf-8")
    return _run(hooks, "i2f_approval_gate.py", raw, ws)


def shell_event(cmd: str, ws: Path, tool: str = "Bash") -> dict:
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": cmd}, "cwd": str(ws)}


def _enc(cmd: str) -> str:
    return base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")


# ------------------------------------------------------------------- hook definitions


@pytest.mark.parametrize("hook_json", [GATE_JSON, AUDIT_JSON], ids=["gate", "audit"])
def test_hook_json_parses_and_points_at_existing_scripts(hook_json):
    doc = json.loads(hook_json.read_text(encoding="utf-8"))
    assert set(doc) == {"hooks"} and doc["hooks"]
    for event, groups in doc["hooks"].items():
        for group in groups:
            if "matcher" in group:
                re.compile(group["matcher"])
            for hook in group["hooks"]:
                assert hook["type"] == "command" and hook["timeout"] <= 10
                parts = hook["command"].split()
                assert parts[0] == "python" and parts[1].startswith("./scripts/")
                assert (HOOKS_SRC / parts[1]).is_file(), (event, parts[1])


def test_gate_registered_on_pretooluse_and_audit_on_post_prompt_stop():
    assert set(json.loads(GATE_JSON.read_text(encoding="utf-8"))["hooks"]) == {"PreToolUse"}
    audit_events = set(json.loads(AUDIT_JSON.read_text(encoding="utf-8"))["hooks"])
    assert {"PostToolUse", "UserPromptSubmit", "Stop", "SessionEnd"} <= audit_events


GATED_TOOLS = [
    # Claude Code
    "Bash", "Write", "Edit", "MultiEdit", "NotebookEdit",
    # VS Code Copilot
    "run_in_terminal", "create_file", "replace_string_in_file", "multi_replace_string_in_file",
    "insert_edit_into_file", "apply_patch", "edit_notebook_file", "create_directory", "editFiles",
    # Copilot CLI
    "bash", "powershell", "edit", "create", "write",
    # Kiro
    "execute_pwsh", "execute_bash", "shell", "fs_write", "fs_append", "str_replace", "delete_file",
    "smart_relocate", "semantic_rename",
]
UNGATED_TOOLS = ["Read", "Grep", "Glob", "read_file", "list_directory", "grep_search", "web_fetch", "WebSearch"]


def test_gate_matcher_covers_shell_and_write_tools_only():
    matcher = re.compile(json.loads(GATE_JSON.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["matcher"])
    assert [t for t in GATED_TOOLS if not matcher.fullmatch(t)] == []
    assert [t for t in UNGATED_TOOLS if matcher.fullmatch(t)] == []


def test_scripts_are_standard_library_only():
    allowed_local = {"_i2f_hook_common", "i2f_core"}
    stdlib = set(sys.stdlib_module_names)
    for name in ("_i2f_hook_common.py", "i2f_approval_gate.py", "i2f_audit_log.py"):
        text = (HOOKS_SRC / "scripts" / name).read_text(encoding="utf-8")
        for mod in re.findall(r"(?m)^\s*(?:import|from)\s+([A-Za-z_][\w]*)", text):
            assert mod in stdlib or mod in allowed_local or mod == "__future__", (name, mod)
        assert "incident_to_fix" not in re.findall(r"(?m)^\s*(?:import|from)\s+(\S+)", text)


# ------------------------------------------------------------------ approval gate: shell

DENY_COMMANDS = [
    "git push",
    "git push --force origin main",
    "git push --dry-run origin fix/inc-001",  # decided: blocked (still authenticates to the remote)
    "git -C sample-app push origin HEAD",
    "git status && git push",
    'git add -A; git commit -m "fix"; git push origin fix',
    "git commit -m \"don't push\" && git push",
    "FOO=1 git push",
    "sudo -u ci git push",
    "echo $(git push)",
    "& git push origin main",
    'pwsh -NoProfile -Command "git push origin main"',
    "powershell -NoProfile -EncodedCommand " + _enc("git push origin main"),
    "bash -lc 'git fetch && git push'",
    'cmd /c "git push"',
    'Invoke-Expression "git push"',
    "Start-Process git -ArgumentList 'push','origin'",
    "gh pr create --title t --body b",
    "gh pr merge 12 --squash",
    "gh pr ready 12",
    "gh api repos/o/r/pulls -f title=x",
    "az repos pr create --draft true --title x --source-branch fix",
    "az repos pr update --id 1 --status completed",
    "glab mr create --fill",
    "glab mr merge 3",
    "curl -X POST https://api.github.com/repos/o/r/pulls -d '{}'",
    "curl -d '{}' https://gitlab.example.invalid/api/v4/projects/1/merge_requests",
    "wget --post-data=x https://api.github.com/repos/o/r/issues",
    "Invoke-RestMethod -Method Patch -Uri https://dev.azure.com/org/p/_apis/git/pullrequests/1",
    "irm -Uri $u -Method Post -Body $b",
    "az rest --method post --url https://dev.azure.com/org/_apis/x",
    "git reset --hard HEAD~1",
    "git clean -fd",
    "git clean -xdf",
    "az servicebus queue delete --name q --namespace-name ns -g rg",
    "az servicebus topic subscription update --name s --status Disabled",
    "Remove-AzServiceBusQueue -Name q -NamespaceName ns",
    "echo x > dataset/ground_truth/INC-001/truth.json",
    "echo x >> runs/r1/audit.jsonl",
    "Set-Content -Path .env -Value x",
    "rm runs/r1/audit.jsonl",
    "Remove-Item .i2f/harness-audit.jsonl",
    "cp creds.txt .i2f-vault/key",
    "sed -i s/a/b/ .env.local",
    "git checkout -- dataset/ground_truth/INC-002/truth.json",
    "Get-ChildItem | Out-File local.vault.json",
]

ALLOW_COMMANDS = [
    "git status",
    "git log --grep push",
    "git log --oneline -n 5 --author=push",
    "git diff HEAD~1 -- src/",
    "git show HEAD",
    "git fetch origin",
    "git branch --list",
    "git worktree add ../wt -b fix/inc-001",
    "git commit -m \"do not push yet\"",
    "git reset --soft HEAD~1",
    "git clean -n",
    "git clean -nfd",
    "git merge --abort",
    'echo "git push"',
    "Write-Output 'gh pr create'",
    'grep -rn "git push" docs',
    "dotnet build sample-app",
    "dotnet test sample-app --no-restore",
    "dotnet restore",
    "gh pr view 12",
    "gh pr list --state open",
    "az repos pr list --status active",
    "az repos pr show --id 1",
    "az servicebus queue show --name q --namespace-name ns -g rg",
    "az servicebus topic subscription list --topic-name t --namespace-name ns -g rg",
    "curl -fsSL https://api.github.com/repos/o/r",
    "Invoke-RestMethod -Uri https://dev.azure.com/org/_apis/projects",
    "cat .env",
    "Get-Content dataset/ground_truth/INC-001/truth.json",
    "echo x > out.txt 2>&1",
    "git log --format=%H | Select-Object -First 1",
    "python -m pytest -q",
]


@pytest.mark.parametrize("cmd", DENY_COMMANDS)
def test_gate_denies(hooks, ws, cmd):
    proc = gate(hooks, ws, shell_event(cmd, ws))
    assert proc.returncode == 2, proc.stderr.decode()
    err = proc.stderr.decode("utf-8")
    assert "i2f-approval-gate: blocked" in err and "i2f approve" in err


@pytest.mark.parametrize("cmd", ALLOW_COMMANDS)
def test_gate_allows(hooks, ws, cmd):
    proc = gate(hooks, ws, shell_event(cmd, ws))
    assert proc.returncode == 0, proc.stderr.decode()


@pytest.mark.parametrize("tool", ["execute_pwsh", "run_in_terminal", "shell"])
def test_gate_denies_across_harness_shell_tools(hooks, ws, tool):
    assert gate(hooks, ws, shell_event("git push", ws, tool)).returncode == 2
    assert gate(hooks, ws, shell_event("git status", ws, tool)).returncode == 0


def test_gate_handles_copilot_cli_tool_args_string(hooks, ws):
    ev = {"toolName": "powershell", "toolArgs": json.dumps({"command": "gh pr merge 1"}), "cwd": str(ws)}
    assert gate(hooks, ws, ev).returncode == 2
    ev["toolArgs"] = json.dumps({"command": "gh pr view 1"})
    assert gate(hooks, ws, ev).returncode == 0


def test_gate_blocked_attempt_is_audited_without_raw_content(hooks, ws):
    proc = gate(hooks, ws, shell_event(f"git push https://{EMAIL}:{TOKEN}@github.com/o/r", ws))
    assert proc.returncode == 2
    text = (ws / ".i2f" / "harness-audit.jsonl").read_text(encoding="utf-8")
    entry = json.loads(text.splitlines()[-1])
    assert entry["kind"] == "tool_blocked" and entry["actor"] == "i2f-approval-gate"
    assert EMAIL not in text and TOKEN not in text
    assert EMAIL not in proc.stderr.decode() and TOKEN not in proc.stderr.decode()


# ----------------------------------------------------------------- approval gate: merge


def _repo(path: Path, branch: str) -> Path:
    path.mkdir()
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "symbolic-ref", "HEAD", f"refs/heads/{branch}"],
                   check=True, capture_output=True)
    return path


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_gate_merge_into_main_blocked_but_merge_into_feature_allowed(hooks, tmp_path):
    main_repo = _repo(tmp_path / "on-main", "main")
    feat_repo = _repo(tmp_path / "on-feature", "fix/inc-001")
    assert gate(hooks, main_repo, shell_event("git merge fix/inc-001", main_repo)).returncode == 2
    assert gate(hooks, feat_repo, shell_event("git merge main", feat_repo)).returncode == 0
    chained = shell_event("git checkout master && git merge fix/inc-001", feat_repo)
    assert gate(hooks, feat_repo, chained).returncode == 2
    # outside a repository the target cannot be determined: fail closed
    plain = tmp_path / "plain"
    plain.mkdir()
    assert gate(hooks, plain, shell_event("git merge x", plain)).returncode == 2


# ------------------------------------------------------- approval gate: file-write tools

DENY_WRITES = [
    ("Write", {"file_path": "dataset/ground_truth/INC-001/truth.json", "content": "{}"}),
    ("Write", {"file_path": "Dataset\\Ground_Truth\\INC-001\\truth.json", "content": "{}"}),
    ("Write", {"file_path": "dataset/x/../ground_truth/INC-003/scenario.json", "content": "{}"}),
    ("Edit", {"file_path": "C:\\work\\repo\\runs\\run-1\\audit.jsonl", "old_string": "a", "new_string": "b"}),
    ("MultiEdit", {"file_path": "/srv/repo/.env", "edits": [{"old_string": "a", "new_string": "b"}]}),
    ("fs_write", {"path": ".i2f/harness-audit.jsonl", "text": "x"}),
    ("fs_append", {"path": "secrets/run.vault", "text": "x"}),
    ("delete_file", {"targetFile": "runs/r1/audit.jsonl", "explanation": "cleanup"}),
    ("smart_relocate", {"sourcePath": "a.txt", "destinationPath": ".i2f-vault/a.txt"}),
    ("create_file", {"filePath": "masking.vault.json", "content": "{}"}),
    ("multi_replace_string_in_file", {"replacements": [{"filePath": ".env.production", "oldString": "a"}]}),
    ("apply_patch", {"input": "*** Begin Patch\n*** Update File: dataset/ground_truth/INC-002/truth.json\n"
                              "@@\n-a\n+b\n*** End Patch\n"}),
]
ALLOW_WRITES = [
    ("Write", {"file_path": "sample-app/src/OrderService.cs", "content": "class A {}"}),
    ("Write", {"file_path": "dataset/ground_truth_notes.md", "content": "notes"}),
    ("Write", {"file_path": "dataset/ground_truth/../dataset.json", "content": "{}"}),
    ("Edit", {"file_path": "README.md", "old_string": "a", "new_string": "dataset/ground_truth is protected"}),
    ("fs_write", {"path": "docs/runbook.md", "text": "see runs/<id>/audit.jsonl and .env handling"}),
    ("create_file", {"filePath": "src/audit.jsonl.md", "content": "x"}),
    ("Read", {"file_path": ".env"}),
]


@pytest.mark.parametrize("tool,ti", DENY_WRITES, ids=[f"{t}-{i}" for i, (t, _) in enumerate(DENY_WRITES)])
def test_gate_denies_protected_writes(hooks, ws, tool, ti):
    proc = gate(hooks, ws, {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": ti, "cwd": str(ws)})
    assert proc.returncode == 2, proc.stderr.decode()


@pytest.mark.parametrize("tool,ti", ALLOW_WRITES, ids=[f"{t}-{i}" for i, (t, _) in enumerate(ALLOW_WRITES)])
def test_gate_allows_other_writes(hooks, ws, tool, ti):
    proc = gate(hooks, ws, {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": ti, "cwd": str(ws)})
    assert proc.returncode == 0, proc.stderr.decode()


def test_copilot_cli_edit_of_env_is_denied(hooks, ws):
    ev = {"toolName": "edit", "toolArgs": json.dumps({"path": ".env"}), "cwd": str(ws)}
    assert gate(hooks, ws, ev).returncode == 2


# ---------------------------------------------------------------- approval gate: fail closed


@pytest.mark.parametrize("raw", [b"{not json", b"[1, 2]", b"\xff\xfe\x00garbage",
                                 json.dumps({"tool_name": "Bash", "tool_input": "not-json"}).encode(),
                                 json.dumps({"tool_name": "Bash", "tool_input": [1]}).encode()])
def test_gate_fails_closed_on_malformed_event(hooks, ws, raw):
    proc = gate(hooks, ws, raw)
    assert proc.returncode == 2
    assert "fail closed" in proc.stderr.decode()


@pytest.mark.parametrize("raw", [b"", b"   ", b"{}", json.dumps({"hook_event_name": "PreToolUse"}).encode(),
                                 json.dumps({"tool_name": "Bash", "tool_input": {}}).encode()])
def test_gate_allows_events_without_tool_input(hooks, ws, raw):
    assert gate(hooks, ws, raw).returncode == 0


def test_gate_fails_closed_on_undecodable_encoded_command(hooks, ws):
    assert gate(hooks, ws, shell_event("pwsh -EncodedCommand !!notbase64!!", ws)).returncode == 2


# --------------------------------------------------------------------------- audit log


def _audit(hooks: Path, ws: Path, event: dict, name: str = "PostToolUse", env: dict | None = None):
    return _run(hooks, "i2f_audit_log.py", json.dumps(event).encode("utf-8"), ws, (name,), env)


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _verify(lines: list[str]) -> int | None:
    """Independent re-implementation: index of the first broken entry, else None."""
    prev = GENESIS
    for i, line in enumerate(lines):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return i
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        if entry.get("seq") != i or entry.get("prev_hash") != prev:
            return i
        if hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest() != entry.get("entry_hash"):
            return i
        prev = entry["entry_hash"]
    return None


def _five_events(ws: Path) -> list[tuple[dict, str]]:
    base = {"session_id": "sess-1", "cwd": str(ws)}
    return [
        ({**base, "hook_event_name": "UserPromptSubmit", "prompt": f"triage INC-001 for {EMAIL}"}, "UserPromptSubmit"),
        ({**base, "hook_event_name": "PostToolUse", "tool_name": "Bash",
          "tool_input": {"command": f"curl -H 'Authorization: Bearer {TOKEN}' https://x.invalid/?u={EMAIL}"},
          "tool_response": {"stdout": EMAIL}}, "PostToolUse"),
        ({**base, "hook_event_name": "PostToolUse", "tool_name": "Write",
          "tool_input": {"file_path": "notes.md", "content": f"contact {EMAIL}"}}, "PostToolUse"),
        ({**base, "hook_event_name": "PostToolUse", "tool_name": "fs_write",
          "tool_input": {"path": f"out/{EMAIL}.txt", "text": "x"}}, "PostToolUse"),
        ({**base, "hook_event_name": "Stop"}, "Stop"),
    ]


def test_audit_chain_links_and_never_stores_raw_content(hooks, ws):
    for event, name in _five_events(ws):
        proc = _audit(hooks, ws, event, name)
        assert proc.returncode == 0, proc.stderr.decode()
    path = ws / ".i2f" / "harness-audit.jsonl"
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == 5
    entries = [json.loads(ln) for ln in lines]
    assert [e["seq"] for e in entries] == [0, 1, 2, 3, 4]
    assert entries[0]["prev_hash"] == GENESIS
    for prev, cur in zip(entries, entries[1:]):
        assert cur["prev_hash"] == prev["entry_hash"]
    assert _verify(lines) is None
    assert [e["kind"] for e in entries] == ["model_input", "tool_call", "tool_call", "tool_call", "run_closed"]
    assert all(e["run_id"] == "harness" and len(e["payload"]["summary"]) <= 200 for e in entries)
    assert entries[1]["payload"]["input_sha256"] == hashlib.sha256(
        _canonical(_five_events(ws)[1][0]["tool_input"]).encode()).hexdigest()
    assert "response_sha256" in entries[1]["payload"]
    assert entries[1]["ts"].endswith("Z")
    assert EMAIL not in text and TOKEN not in text and "contact" not in text  # Write content never logged
    assert "notes.md" in entries[2]["payload"]["summary"]
    # The stdlib --verify mode agrees
    ok = _run(hooks, "i2f_audit_log.py", b"", ws, ("--verify", str(path)))
    assert ok.returncode == 0 and "intact: 5" in ok.stdout.decode()


def test_audit_chain_is_verifiable_by_core_verifier(hooks, ws):
    verify_file = pytest.importorskip("incident_to_fix.audit.verify").verify_file
    for event, name in _five_events(ws):
        assert _audit(hooks, ws, event, name).returncode == 0
    report = verify_file(ws / ".i2f" / "harness-audit.jsonl", "harness")
    assert report.intact and report.entries_checked == 5


def test_tampering_one_line_breaks_verification(hooks, ws):
    for event, name in _five_events(ws):
        assert _audit(hooks, ws, event, name).returncode == 0
    path = ws / ".i2f" / "harness-audit.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    doc = json.loads(lines[2])
    doc["payload"]["summary"] = "nothing to see here"
    lines[2] = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert _verify(lines) == 2
    proc = _run(hooks, "i2f_audit_log.py", b"", ws, ("--verify", str(path)))
    assert proc.returncode == 1 and "BROKEN at entry 2" in proc.stdout.decode()
    core = pytest.importorskip("incident_to_fix.audit.verify")
    report = core.verify_file(path, "harness")
    assert not report.intact and report.first_broken_seq == 2


def test_audit_appends_are_serialised_under_concurrency(hooks, ws):
    def one(i: int):
        ev = {"hook_event_name": "PostToolUse", "tool_name": "Bash",
              "tool_input": {"command": f"echo {i}"}, "cwd": str(ws)}
        return _audit(hooks, ws, ev).returncode

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(one, range(8))) == [0] * 8
    lines = (ws / ".i2f" / "harness-audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8 and _verify(lines) is None


def test_audit_never_blocks_on_failure_or_bad_input(hooks, ws):
    (ws / ".i2f").write_text("not a directory", encoding="utf-8")  # makes the append fail
    proc = _audit(hooks, ws, {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                              "tool_input": {"command": "ls"}, "cwd": str(ws)})
    assert proc.returncode == 0 and "audit append failed" in proc.stderr.decode()
    proc = _run(hooks, "i2f_audit_log.py", b"{broken", ws, ("PostToolUse",))
    assert proc.returncode == 0


def test_audit_uses_workspace_env_override(hooks, ws, tmp_path):
    other = tmp_path / "elsewhere"
    other.mkdir()
    proc = _audit(hooks, other, {"hook_event_name": "Stop"}, "Stop", env={"I2F_WORKSPACE": str(ws)})
    assert proc.returncode == 0
    assert (ws / ".i2f" / "harness-audit.jsonl").is_file()
    assert not (other / ".i2f").exists()
