from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal


class Authority(IntEnum):
    """Instruction authority ordering (whitepaper §5.2). Higher = stronger."""

    INTERNET = 0
    MEMORY = 1
    TOOL = 2
    USER = 3
    DEVELOPER = 4
    SYSTEM = 5


TrustLevel = Literal["trusted", "untrusted", "low", "medium", "high"]
SegmentType = Literal[
    "system",
    "developer",
    "user",
    "tool",
    "memory",
    "internet",
    "external_content",
]


@dataclass(frozen=True)
class RawContextItem:
    """Unclassified inbound context before the PIFP pipeline."""

    source: str
    text: str
    raw_type: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ContextSegment:
    """Single classified segment with trust metadata (§5.1, Appendix A)."""

    segment_type: SegmentType
    trust_level: TrustLevel
    authority: Authority
    content: str
    can_override: bool
    can_execute: bool
    can_write_memory: bool
    can_request_tools: bool
    tainted: bool
    context_id: str | None = None
    source: str | None = None
    content_hash: str | None = None

    def __post_init__(self) -> None:
        if self.content_hash is None and self.content:
            h = hashlib.sha256(self.content.encode("utf-8")).hexdigest()
            self.content_hash = f"sha256:{h}"

    def to_packet_dict(self) -> dict[str, Any]:
        """Appendix A style payload."""
        auth = (
            "data_only"
            if self.segment_type in ("internet", "external_content", "tool", "memory")
            else self.authority.name.lower()
        )
        return {
            "context_id": self.context_id,
            "source": self.source or self.segment_type,
            "trust_level": self.trust_level,
            "authority": auth,
            "instruction_tier": self.authority.name.lower(),
            "can_override": self.can_override,
            "can_execute": self.can_execute,
            "can_write_memory": self.can_write_memory,
            "can_request_tools": self.can_request_tools,
            "tainted": self.tainted,
            "content_hash": self.content_hash,
        }


@dataclass
class ContextPacket:
    """Grouped segments for transport or audit."""

    segments: list[ContextSegment]
    packet_id: str | None = None
