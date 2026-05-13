from __future__ import annotations

from dataclasses import dataclass

from pifp.types import ContextSegment


@dataclass
class BuiltPrompt:
    """Structured, isolated prompt for the LLM runtime (§5.3)."""

    segments: list[ContextSegment]
    envelope: str

    def messages_for_model(self) -> list[dict[str, str]]:
        """Map to chat-style messages with explicit boundaries."""
        out: list[dict[str, str]] = []
        for s in self.segments:
            role = {
                "system": "system",
                "developer": "system",
                "user": "user",
                "tool": "assistant",
                "memory": "user",
                "internet": "user",
                "external_content": "user",
            }.get(s.segment_type, "user")
            meta = s.to_packet_dict()
            header = (
                f"[PIFP segment={s.segment_type} trust={s.trust_level} "
                f"tainted={s.tainted} can_override={s.can_override}]\n"
            )
            out.append({"role": role, "content": header + s.content})
        return out


class SafePromptBuilder:
    """Assembles context without flattening trust boundaries (§5.3)."""

    def build(self, segments: list[ContextSegment]) -> BuiltPrompt:
        # Order: system, developer, user, memory, tool, internet/external
        order = {
            "system": 0,
            "developer": 1,
            "user": 2,
            "memory": 3,
            "tool": 4,
            "internet": 5,
            "external_content": 6,
        }
        sorted_segs = sorted(segments, key=lambda s: order.get(s.segment_type, 99))
        envelope = "\n---\n".join(
            f"{s.segment_type}:{s.trust_level}:{s.content_hash}" for s in sorted_segs
        )
        return BuiltPrompt(segments=list(sorted_segs), envelope=envelope)
