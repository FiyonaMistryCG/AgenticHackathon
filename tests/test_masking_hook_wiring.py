"""Wiring/smoke checks for the APM masking hook (task 15.4, Req 1.3, 8.1, 8.7).

Behavioural exit-code unit tests belong to task 15.9; this module only checks that the
hook definition is well-formed and that the shipped script shim runs the core and
never echoes unmasked content.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HOOKS_DIR = REPO / ".apm" / "hooks"
HOOK_JSON = HOOKS_DIR / "i2f-masking.json"
SCRIPT = HOOKS_DIR / "scripts" / "i2f_mask_hook.py"


def _run_script(mode: str, event: dict, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("I2F_CONFIG", "PYTHONPATH")}
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, str(SCRIPT), mode],
        input=json.dumps(event).encode("utf-8"),
        capture_output=True,
        cwd=str(HOOKS_DIR),
        env=env,
        timeout=60,
    )


def test_hook_json_registers_both_events_with_existing_script():
    doc = json.loads(HOOK_JSON.read_text(encoding="utf-8"))
    hooks = doc["hooks"]
    expected = {"UserPromptSubmit": "prompt", "PreToolUse": "tool-input"}
    assert set(hooks) == set(expected)
    for event, mode in expected.items():
        commands = [h["command"] for group in hooks[event] for h in group["hooks"]]
        assert commands == [f"python ./scripts/i2f_mask_hook.py {mode}"]
        script = (HOOKS_DIR / commands[0].split()[1]).resolve()
        assert script == SCRIPT.resolve() and script.is_file()
    # Narrowed from ".*" to content-carrying tools (see i2f_mask_hook.py docstring).
    import re

    matcher = re.compile(hooks["PreToolUse"][0]["matcher"])
    for tool in ("Read", "Write", "Edit", "MultiEdit", "Bash", "WebFetch", "bash", "edit",
                 "fs_write", "execute_bash", "mcp__i2f-tools__get_logs"):
        assert matcher.fullmatch(tool), tool
    for tool in ("Glob", "TodoWrite", "LS"):
        assert not matcher.fullmatch(tool), tool


def test_script_blocks_sensitive_prompt_without_echoing_it():
    secret = "jane.doe@example.com"
    proc = _run_script("prompt", {"hook_event_name": "UserPromptSubmit", "prompt": f"mail {secret} failed"})
    out = proc.stdout.decode("utf-8") + proc.stderr.decode("utf-8")
    assert proc.returncode == 2
    assert secret not in out
    assert "<EMAIL_1>" in out


def test_script_fails_closed_on_invalid_custom_rules_without_echo(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: [{category: X, pattern: '([unclosed'}]\n", encoding="utf-8")
    cfg = tmp_path / "i2f.config.yaml"
    cfg.write_text(f"masking: {{custom_rules: '{rules.as_posix()}'}}\n", encoding="utf-8")
    secret = "jane.doe@example.com"
    proc = _run_script("tool-input", {"tool_input": {"to": secret}}, {"I2F_CONFIG": str(cfg)})
    out = proc.stdout.decode("utf-8") + proc.stderr.decode("utf-8")
    assert proc.returncode == 2
    assert "fail closed" in out
    assert secret not in out
