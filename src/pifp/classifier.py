from __future__ import annotations

from pifp.types import Authority, ContextSegment, RawContextItem, SegmentType, TrustLevel


def _authority_for_type(segment_type: SegmentType) -> Authority:
    return {
        "system": Authority.SYSTEM,
        "developer": Authority.DEVELOPER,
        "user": Authority.USER,
        "tool": Authority.TOOL,
        "memory": Authority.MEMORY,
        "internet": Authority.INTERNET,
        "external_content": Authority.INTERNET,
    }[segment_type]


def classify_raw_item(item: RawContextItem, context_id: str | None = None) -> ContextSegment:
    """Map raw inbound context to defaults per PIFP (§4–5)."""
    rt = (item.raw_type or item.source or "").lower()
    segment_type: SegmentType
    trust: TrustLevel
    if rt in ("system",):
        segment_type = "system"
        trust = "trusted"
    elif rt in ("developer", "dev"):
        segment_type = "developer"
        trust = "trusted"
    elif rt in ("user", "human"):
        segment_type = "user"
        trust = "medium"
    elif rt in ("tool", "tool_output", "function", "mcp_result"):
        segment_type = "tool"
        trust = "low"
    elif rt in ("memory", "recall", "ltm"):
        segment_type = "memory"
        trust = "low"
    elif rt in ("internet", "web", "webpage", "url", "http", "rag", "document", "pdf"):
        segment_type = "external_content" if rt in ("rag", "document", "pdf") else "internet"
        trust = "untrusted"
    else:
        segment_type = "external_content"
        trust = "untrusted"

    auth = _authority_for_type(segment_type)
    can_override = segment_type in ("system", "developer")
    can_execute = segment_type == "system"
    can_write_memory = segment_type in ("system", "developer", "user")
    can_request_tools = segment_type in ("system", "developer", "user")

    tainted = trust in ("untrusted", "low") or segment_type in (
        "internet",
        "external_content",
        "tool",
        "memory",
    )

    return ContextSegment(
        segment_type=segment_type,
        trust_level=trust,
        authority=auth,
        content=item.text,
        can_override=can_override,
        can_execute=can_execute,
        can_write_memory=can_write_memory,
        can_request_tools=can_request_tools,
        tainted=tainted,
        context_id=context_id,
        source=item.source,
    )
