"""incident_to_fix.hooks: harness hook entry points (defense-in-depth masking, Req 8)."""

from .masking_hook import EXIT_ALLOW, EXIT_BLOCK, MODES, HookOutcome, evaluate_event, main

__all__ = ["EXIT_ALLOW", "EXIT_BLOCK", "MODES", "HookOutcome", "evaluate_event", "main"]
