#!/usr/bin/env python3
"""i2f masking hook (UserPromptSubmit / PreToolUse).

Usage: python i2f_mask_hook.py prompt|tool-input   (hook event JSON on stdin)

Thin shim over the core hook module; detection is never reimplemented here.
Exit codes: 0 = allow, 2 = block (Sensitive_Data found, or any masking/config
failure: fail closed, Req 8.7). Unmasked content is never printed.

Core resolution, in order:

1. an importable full ``incident_to_fix`` package (kit installed in this Python);
2. the bundled ``i2f_core`` next to this script (masking engine + hook module,
   copied by ``scripts/sync_apm.py``; Python 3.11+ standard library only, PyYAML
   needed only when ``i2f.config.yaml`` or a custom rules file exists).

Only when both are unavailable does the hook block, with an install hint.

PreToolUse matcher (``i2f-masking.json``): only tools whose arguments carry content
that leaves the machine or lands in files/commands are scanned, instead of ``.*``:
Claude Code / VS Code Copilot (Claude-style names) ``Read Write Edit MultiEdit
NotebookEdit Bash Grep WebFetch WebSearch Task``; Copilot CLI ``bash powershell
view create edit``; Kiro CLI ``fs_read fs_write execute_bash``; any MCP tool
(``mcp__server__tool`` and other ``*mcp*`` names). Copilot CLI is known to ignore
matchers and run the hook on every tool; that is safe, just slower.
"""

from __future__ import annotations

import sys
from pathlib import Path

EXIT_BLOCK = 2
INSTALL_HINT = (
    "i2f-masking: blocked (fail closed): masking engine unavailable. The bundled "
    "i2f_core next to this hook needs Python 3.11+; re-run 'apm install' to restore it, "
    "or install the incident-to-fix kit into the Python that runs this hook.\n"
)


def _load_main():
    try:
        from incident_to_fix.hooks.masking_hook import main  # type: ignore[import-not-found]

        return main
    except ImportError:
        pass
    here = str(Path(__file__).resolve().parent)
    sys.dont_write_bytecode = True  # keep the deployed hooks folder free of __pycache__
    if here not in sys.path:
        sys.path.insert(0, here)
    from i2f_core.hooks.masking_hook import main  # type: ignore[import-not-found]

    return main


def _run() -> int:
    try:
        main = _load_main()
    except Exception:  # noqa: BLE001 - neither core importable (or Python too old)
        sys.stderr.write(INSTALL_HINT)
        return EXIT_BLOCK
    try:
        return int(main(sys.argv[1:]))
    except BaseException as exc:  # noqa: BLE001 - fail closed on anything, incl. SystemExit
        if isinstance(exc, SystemExit) and exc.code == 0:
            return 0
        sys.stderr.write(f"i2f-masking: blocked (fail closed): {type(exc).__name__}\n")
        return EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(_run())
