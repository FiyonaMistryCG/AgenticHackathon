"""Per-agent tool allow-lists (Req 17.4, 17.5).

The authoritative allow-list is :data:`~incident_to_fix.policy.allowlist.AGENT_TOOL_ALLOWLIST`
(code, not agent Markdown). ``ToolPolicy.load`` reads only the agent *names* from the
frontmatter of ``.apm/agents/*.agent.md`` and requires a one-to-one match between the
agent files and the allow-list entries. ``ToolPolicy.check`` allows a call if and only
if the tool is granted to that agent; every denial is recorded as a ``tool_blocked``
audit entry when an audit trail is attached.

Write tools (``create_branch``, ``open_draft_pr``, ``update_ticket``) are reserved
for ``RunController`` during ``PUBLISHING``; a grant (in the allow-list, or a legacy
``tools`` frontmatter field) that names one is rejected at load time, so no agent can
ever be granted external write access.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import yaml

from ..models import AuditKind
from .allowlist import AGENT_TOOL_ALLOWLIST

if TYPE_CHECKING:  # pragma: no cover
    from ..audit import AuditTrail

__all__ = [
    "AGENT_FILE_SUFFIX",
    "POLICY_ACTOR",
    "WRITE_TOOLS",
    "PolicyDecision",
    "PolicyError",
    "ToolNotPermitted",
    "ToolPolicy",
    "parse_agent_definition",
]

AGENT_FILE_SUFFIX = ".agent.md"
POLICY_ACTOR = "tool-policy"
WRITE_TOOLS: frozenset[str] = frozenset({"create_branch", "open_draft_pr", "update_ticket"})

_FRONTMATTER_RE = re.compile(r"\A\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


class PolicyError(Exception):
    """An agent definition is missing, malformed, or declares a forbidden tool."""


class ToolNotPermitted(PermissionError):
    """Raised by :meth:`ToolPolicy.enforce` when a tool call is denied."""

    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    agent: str
    tool: str
    reason: str | None = None

    @property
    def error(self) -> dict[str, str] | None:
        """Error payload suitable for returning to the caller of a denied tool."""
        if self.allowed:
            return None
        return {"error": "tool_blocked", "agent": self.agent, "tool": self.tool,
                "reason": self.reason or "tool not permitted"}


def _as_tool_list(raw: object, source: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if isinstance(raw, str):
        items: Iterable[object] = [t for t in (p.strip() for p in raw.split(",")) if t]
    elif isinstance(raw, list):
        items = raw
    else:
        raise PolicyError(f"{source}: 'tools' must be a list or comma-separated string")
    tools: set[str] = set()
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(f"{source}: every tool name must be a non-empty string")
        tools.add(item.strip())
    forbidden = sorted(tools & WRITE_TOOLS)
    if forbidden:
        raise PolicyError(f"{source}: write tools cannot be granted to agents: {', '.join(forbidden)}")
    return frozenset(tools)


def parse_agent_definition(text: str, source: str = "<agent>") -> tuple[str | None, frozenset[str]]:
    """Return ``(name, legacy_tools)`` from an agent definition's YAML frontmatter.

    ``legacy_tools`` is the optional ``tools`` frontmatter field. It is *not* used for
    enforcement (the code allow-list is authoritative) but it is still validated, so a
    definition that tries to grant a write tool is rejected.
    """
    match = _FRONTMATTER_RE.match(text)
    if match is None:
        raise PolicyError(f"{source}: missing YAML frontmatter")
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError:
        raise PolicyError(f"{source}: invalid YAML frontmatter") from None
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        raise PolicyError(f"{source}: frontmatter must be a mapping")
    name = meta.get("name")
    if name is not None and (not isinstance(name, str) or not _NAME_RE.match(name.strip())):
        raise PolicyError(f"{source}: invalid agent name")
    return (name.strip() if isinstance(name, str) else None), _as_tool_list(meta.get("tools"), source)


class ToolPolicy:
    """Allow-list policy: ``agent -> frozenset(tool names)``. Unknown agents get nothing."""

    def __init__(self, allowed: Mapping[str, Iterable[str]], audit: AuditTrail | None = None) -> None:
        table: dict[str, frozenset[str]] = {}
        for agent, tools in allowed.items():
            table[agent] = _as_tool_list(list(tools), f"agent {agent!r}")
        self._allowed = table
        self._audit = audit

    @classmethod
    def load(
        cls,
        agents_dir: str | Path,
        audit: AuditTrail | None = None,
        allowlist: Mapping[str, Iterable[str]] | None = None,
    ) -> ToolPolicy:
        """Bind the code allow-list to the agent definitions under ``agents_dir``.

        Agent names come from frontmatter ``name`` (default: the file stem). Every agent
        file must have an allow-list entry and every entry must have an agent file;
        otherwise :class:`PolicyError` is raised. ``allowlist`` defaults to
        :data:`AGENT_TOOL_ALLOWLIST` and exists for tests.
        """
        grants = AGENT_TOOL_ALLOWLIST if allowlist is None else allowlist
        root = Path(agents_dir)
        if not root.is_dir():
            raise PolicyError(f"agents directory not found: {root}")
        names: dict[str, str] = {}
        for path in sorted(root.glob(f"*{AGENT_FILE_SUFFIX}")):
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                raise PolicyError(f"{path.name}: cannot read agent definition") from None
            name, _legacy = parse_agent_definition(text, path.name)
            agent = name or path.name[: -len(AGENT_FILE_SUFFIX)]
            if agent in names:
                raise PolicyError(f"{path.name}: duplicate agent name {agent!r}")
            names[agent] = path.name
        no_policy = sorted(set(names) - set(grants))
        if no_policy:
            raise PolicyError(
                "agent definition(s) without a tool policy entry: "
                + ", ".join(f"{a} ({names[a]})" for a in no_policy))
        no_file = sorted(set(grants) - set(names))
        if no_file:
            raise PolicyError(
                f"tool policy entries without an agent definition in {root}: "
                + ", ".join(no_file))
        return cls({agent: grants[agent] for agent in names}, audit)

    @property
    def agents(self) -> frozenset[str]:
        return frozenset(self._allowed)

    def tools_for(self, agent: str) -> frozenset[str]:
        return self._allowed.get(agent, frozenset())

    def check(self, agent: str, tool: str, run_id: str | None = None) -> PolicyDecision:
        """Allow iff ``tool`` is declared for ``agent``. Denials are audited when possible.

        The audit entry is written only when an audit trail is attached and a
        ``run_id`` is known; audit write errors propagate (the call stays blocked).
        """
        agent_s = agent if isinstance(agent, str) else ""
        tool_s = tool if isinstance(tool, str) else ""
        if not agent_s:
            decision = PolicyDecision(False, agent_s, tool_s, "missing agent identity")
        elif agent_s not in self._allowed:
            decision = PolicyDecision(False, agent_s, tool_s, f"unknown agent {agent_s!r}")
        elif tool_s in self._allowed[agent_s]:
            return PolicyDecision(True, agent_s, tool_s)
        else:
            decision = PolicyDecision(
                False, agent_s, tool_s, f"tool {tool_s!r} is not declared for agent {agent_s!r}"
            )
        if self._audit is not None and run_id is not None:
            self._audit.append(
                run_id,
                AuditKind.TOOL_BLOCKED,
                POLICY_ACTOR,
                {"agent": decision.agent, "tool": decision.tool, "reason": decision.reason},
            )
        return decision

    def enforce(self, agent: str, tool: str, run_id: str | None = None) -> None:
        """Like :meth:`check` but raises :class:`ToolNotPermitted` on denial."""
        decision = self.check(agent, tool, run_id)
        if not decision.allowed:
            raise ToolNotPermitted(decision)
