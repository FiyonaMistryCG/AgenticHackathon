#!/usr/bin/env python3
"""i2f harness audit log (PostToolUse, UserPromptSubmit, Stop, SessionEnd).

STANDARD LIBRARY ONLY. Appends one hash-chained JSON Lines entry per event to
``<workspace>/.i2f/harness-audit.jsonl`` (workspace = $I2F_WORKSPACE,
$CLAUDE_PROJECT_DIR, the event ``cwd``, else the process cwd).

Usage:
    python i2f_audit_log.py [event-name]      # hook mode, event JSON on stdin
    python i2f_audit_log.py --verify [file]   # check the chain; exit 0 intact, 1 broken

Entry format is ``incident_to_fix.models.AuditEntry`` so ``i2f audit verify``-style
verification applies unchanged: ``seq`` (from 0), ``ts`` (UTC), ``run_id`` ("harness"),
``kind`` (tool_call | model_input | run_closed | agent_invoked; the gate writes
tool_blocked), ``actor``, ``payload`` {event, tool, input_sha256, response_sha256?,
summary, session?}, ``prev_hash`` (genesis = 64 zeros), ``entry_hash`` =
SHA-256(canonical JSON, sorted keys, without entry_hash). Appends hold an exclusive
lock (msvcrt on Windows, fcntl elsewhere).

Raw content is never written: tool input/response are stored only as SHA-256
digests; ``summary`` is the tool name plus command or target path(s) (or the prompt),
masked by the bundled ``i2f_core`` masker when present (regex fallback always applied
on top) and truncated to 200 characters. File contents being written are never
summarised.

This hook NEVER blocks: on any failure it exits 0 with a message on stderr. The
approval gate (i2f_approval_gate.py) is the blocking control.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _i2f_hook_common as common  # noqa: E402

_KIND = {
    "posttooluse": "tool_call",
    "posttoolusefailure": "tool_call",
    "userpromptsubmit": "model_input",
    "stop": "run_closed",
    "subagentstop": "run_closed",
    "sessionend": "run_closed",
}
_PATH_KEYS = ("file_path", "filePath", "path", "targetFile", "sourcePath", "destinationPath",
              "notebook_path", "dirPath", "paths")
_SESSION = re.compile(r"^[\w.:-]{1,128}$")


def _normalise_event(name: str) -> str:
    return re.sub(r"[^a-z]", "", name.lower())


def _summary(event: dict[str, Any], tool: str, ti: dict[str, Any] | None, name: str) -> str:
    if _normalise_event(name) == "userpromptsubmit":
        prompt = event.get("prompt") or event.get("user_prompt") or ""
        return common.mask_summary(f"prompt: {prompt}")
    if not tool:
        return common.mask_summary(name or "event")
    parts = [tool]
    if ti:
        cmd = ti.get("command")
        if isinstance(cmd, list):
            cmd = " ".join(str(c) for c in cmd)
        if isinstance(cmd, str) and cmd:
            parts.append(cmd)
        for key in _PATH_KEYS:
            value = ti.get(key)
            if isinstance(value, str) and value:
                parts.append(value)
            elif isinstance(value, list):
                parts.extend(str(v) for v in value[:5])
    return common.mask_summary(" ".join(parts))


def record(event: dict[str, Any], default_event: str) -> dict[str, Any]:
    name = common.event_name(event, default_event) or "unknown"
    tool = common.tool_name(event)
    try:
        ti = common.tool_input(event)
    except common.EventError:
        ti, raw = None, event.get("tool_input", event.get("toolArgs"))
        ti_digest = common.digest_value(raw)
    else:
        ti_digest = common.digest_value(ti if ti is not None else {})
    payload: dict[str, Any] = {
        "event": common.mask_summary(name, 64),
        "tool": common.mask_summary(tool, 80),
        "input_sha256": ti_digest,
        "summary": _summary(event, tool, ti, name),
    }
    if _normalise_event(name) == "userpromptsubmit":
        payload["input_sha256"] = common.digest_value(event.get("prompt") or "")
    for key in ("tool_response", "toolResult", "tool_result"):
        if key in event:
            payload["response_sha256"] = common.digest_value(event[key])
            break
    session = event.get("session_id") or event.get("sessionId")
    if isinstance(session, str) and _SESSION.match(session):
        payload["session"] = session
    kind = _KIND.get(_normalise_event(name), "agent_invoked")
    return common.append_entry(common.workspace_root(event), kind, "harness-agent", payload)


def _verify(argv: list[str]) -> int:
    path = Path(argv[0]) if argv else common.audit_path(Path.cwd())
    ok, checked, idx, reason = common.verify_file(path)
    if ok:
        print(f"intact: {checked} entr{'y' if checked == 1 else 'ies'} in {path}")
        return 0
    print(f"BROKEN at entry {idx}: {reason}")
    return 1


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--verify":
        return _verify(argv[1:])
    default_event = argv[0] if argv else "PostToolUse"
    try:
        event = common.read_event()
    except common.EventError as exc:
        event = {"hook_event_name": default_event, "_unparseable": True}
        sys.stderr.write(f"i2f-audit-log: {exc}; recording an unparseable-event entry.\n")
    try:
        record(event, default_event)
    except Exception as exc:  # noqa: BLE001 - never block the agent on audit failure
        sys.stderr.write(f"i2f-audit-log: audit append failed ({type(exc).__name__}); continuing.\n")
    return 0


if __name__ == "__main__":
    try:
        code = main(sys.argv[1:])
    except BaseException as exc:  # noqa: BLE001 - never block (except explicit --verify result)
        sys.stderr.write(f"i2f-audit-log: unexpected error ({type(exc).__name__}); continuing.\n")
        code = 0
    sys.exit(code)
