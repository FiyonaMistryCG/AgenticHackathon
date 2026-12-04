"""Authoritative per-agent ``i2f-tools`` allow-list (Req 17.4, 17.5).

This mapping, not the agent Markdown, decides which MCP tools each agent may call.
Agent definitions under ``.apm/agents/`` carry only ``name`` and ``description`` in
their frontmatter (APM harnesses expect harness-specific tool selectors in a ``tools``
field, so the kit does not put its own policy there). The agent bodies describe these
same lists in prose for the model; ``ToolPolicy`` enforces them server-side.

Kept free of imports from the rest of the package so both ``policy`` and
``mcp_server`` can import it without a cycle. ``mcp_server`` asserts at import time
that every tool named here is one it actually exposes.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

__all__ = ["AGENT_TOOL_ALLOWLIST"]

AGENT_TOOL_ALLOWLIST: Mapping[str, frozenset[str]] = MappingProxyType({
    "i2f-orchestrator": frozenset({
        "start_run", "determine_scope", "get_run", "submit_findings", "submit_rca",
        "render_rca", "request_approval", "get_decision",
    }),
    "i2f-log-trace-analyst": frozenset({
        "get_logs", "get_traces", "group_error_signatures", "first_failing_span",
        "correlate_logs_traces", "submit_findings",
    }),
    "i2f-dlq-inspector": frozenset({
        "get_dlq_messages", "group_dlq", "validate_message_contract", "correlate_dlq_traces",
        "submit_findings",
    }),
    "i2f-change-correlator": frozenset({
        "get_commits", "get_diff_excerpt", "rank_commits", "submit_findings",
    }),
    "i2f-fix-drafter": frozenset({
        "read_source_file", "propose_patch", "verify_fix", "submit_fix",
    }),
})
