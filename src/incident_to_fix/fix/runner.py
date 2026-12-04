"""Command execution for the fix verifier.

Commands are always argument arrays executed with ``shell=False`` and a wall-clock
timeout, so patch content, paths, and filters can never be interpreted by a shell.
The :class:`CommandRunner` protocol lets tests substitute a scripted runner.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol

from ..models import CommandResult

__all__ = ["CommandRunner", "SubprocessRunner", "format_command", "MAX_OUTPUT_CHARS"]

#: Captured stdout/stderr are truncated to this many characters (tail kept).
MAX_OUTPUT_CHARS = 20_000


def format_command(args: Sequence[str]) -> str:
    """Display form of an argument array (never executed)."""
    return subprocess.list2cmdline([str(a) for a in args])


def _tail(text: str | bytes | None, limit: int = MAX_OUTPUT_CHARS) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    if len(text) <= limit:
        return text
    return "...[truncated]...\n" + text[-limit:]


class CommandRunner(Protocol):
    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout_s: float,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult: ...


class SubprocessRunner:
    """Runs commands with :func:`subprocess.run` (``shell=False``)."""

    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout_s: float,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        argv = [str(a) for a in args]
        if not argv:
            raise ValueError("command must not be empty")
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        full_env = dict(os.environ)
        if env:
            full_env.update(env)
        started = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, shell=False
                argv,
                cwd=str(cwd),
                env=full_env,
                capture_output=True,
                timeout=timeout_s,
                shell=False,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                command=format_command(argv),
                exit_code=None,
                stdout=_tail(exc.stdout),
                stderr=_tail(exc.stderr) + f"\n[timed out after {timeout_s:g}s]",
                duration_s=time.monotonic() - started,
                timed_out=True,
            )
        except OSError as exc:
            # Executable missing or not runnable: report as a failed command.
            return CommandResult(
                command=format_command(argv),
                exit_code=None,
                stderr=f"failed to start command: {exc.strerror or exc}",
                duration_s=time.monotonic() - started,
            )
        return CommandResult(
            command=format_command(argv),
            exit_code=proc.returncode,
            stdout=_tail(proc.stdout),
            stderr=_tail(proc.stderr),
            duration_s=time.monotonic() - started,
        )
