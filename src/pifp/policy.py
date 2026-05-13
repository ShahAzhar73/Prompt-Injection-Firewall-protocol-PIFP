from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Mapping

from pifp.types import ContextSegment


def _default_policies() -> dict[str, dict[str, Any]]:
    """§6.1 example policies extended for all roles."""
    return {
        "system": {"privileged": True, "can_override": True, "can_execute": True, "can_write_memory": True},
        "developer": {"privileged": True, "can_override": True, "can_execute": False, "can_write_memory": True},
        "user": {
            "privileged": False,
            "can_override": False,
            "can_execute": False,
            "can_write_memory": True,
            "can_request_tools": True,
        },
        "tool": {
            "privileged": False,
            "can_override": False,
            "can_execute": False,
            "can_write_memory": False,
            "can_request_tools": False,
        },
        "memory": {
            "privileged": False,
            "can_override": False,
            "can_execute": False,
            "can_write_memory": False,
            "can_request_tools": False,
        },
        "internet": {
            "privileged": False,
            "can_override": False,
            "can_execute": False,
            "can_write_memory": False,
            "can_request_tools": False,
        },
        "external_content": {
            "privileged": False,
            "can_override": False,
            "can_execute": False,
            "can_write_memory": False,
            "can_request_tools": False,
        },
    }


@dataclass
class PolicyEvaluationResult:
    """Effective capabilities for a segment after role policy ∩ classifier flags."""

    merged_segment_flags: dict[str, Any] = field(default_factory=dict)


class PolicyEngine:
    """Runtime policy merge: classifier output ∩ role policy (§6)."""

    def __init__(self, policies: Mapping[str, Mapping[str, Any]] | None = None) -> None:
        base = _default_policies()
        if policies:
            for k, v in policies.items():
                base[k] = {**base.get(k, {}), **copy.deepcopy(dict(v))}
        self._policies = base

    def evaluate(self, segment: ContextSegment) -> PolicyEvaluationResult:
        role = segment.segment_type
        p = self._policies.get(role, {})

        can_override = bool(segment.can_override and p.get("can_override", False))
        can_execute = bool(segment.can_execute and p.get("can_execute", False))
        can_write_memory = bool(segment.can_write_memory and p.get("can_write_memory", False))
        can_request_tools = bool(segment.can_request_tools and p.get("can_request_tools", False))

        merged = {
            "role": role,
            "can_override": can_override,
            "can_execute": can_execute,
            "can_write_memory": can_write_memory,
            "can_request_tools": can_request_tools,
            "privileged": bool(p.get("privileged", False)),
        }
        return PolicyEvaluationResult(merged_segment_flags=merged)

    def raw(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._policies)
