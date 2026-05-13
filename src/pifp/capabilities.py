from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from pifp.taint import TaintState


@dataclass
class ToolPolicy:
    """§7.2 capability policy for a named tool."""

    tool: str
    allowed_roles: list[str] = field(default_factory=lambda: ["system", "developer", "user"])
    requires_human_approval: bool = False
    max_transaction_limit: float | None = None
    allowed_domains: list[str] | None = None
    allow_tainted_invocation: bool = True
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolInvocationRequest:
    """Outbound tool call proposed by the model/runtime."""

    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    caller_role: str = "user"


class CapabilityValidator:
    """§7.1 — validate tool invocation against policy and taint (§5.4)."""

    def __init__(self, tools: Mapping[str, ToolPolicy] | None = None) -> None:
        self._tools = dict(tools or {})

    def validate(
        self,
        req: ToolInvocationRequest,
        taint: TaintState,
        *,
        human_approved: bool = False,
    ) -> tuple[bool, list[str], list[str]]:
        blocked: list[str] = []
        reasons: list[str] = []
        pol = self._tools.get(req.tool)
        if pol is None:
            return True, blocked, reasons

        if req.caller_role not in pol.allowed_roles:
            blocked.append("tool_invocation")
            reasons.append("caller_role_not_allowed")

        if pol.requires_human_approval and not human_approved:
            blocked.append("tool_pending_approval")
            reasons.append("requires_human_approval")

        if taint.tool_request_tainted() and not pol.allow_tainted_invocation and not human_approved:
            blocked.append("tool_pending_approval")
            reasons.append("tainted_context_requires_human_approval")

        if pol.max_transaction_limit is not None:
            amt = float(req.arguments.get("amount", 0) or 0)
            if amt > pol.max_transaction_limit:
                blocked.append("payment_cap")
                reasons.append("exceeds_max_transaction_limit")

        if pol.allowed_domains is not None:
            url = str(req.arguments.get("url", "") or "")
            host_ok = any(d in url for d in pol.allowed_domains)
            if url and not host_ok:
                blocked.append("external_request")
                reasons.append("domain_not_in_allowlist")

        allowed = len(blocked) == 0
        return allowed, blocked, reasons
