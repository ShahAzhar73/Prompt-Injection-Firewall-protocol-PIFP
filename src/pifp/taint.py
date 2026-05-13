from __future__ import annotations

from dataclasses import dataclass

from pifp.types import ContextSegment


@dataclass
class TaintState:
    """Propagates untrusted influence through the session (§5.4)."""

    any_tainted: bool
    max_risk: float

    def merge_segment(self, segment: ContextSegment, risk: float) -> TaintState:
        tainted = self.any_tainted or segment.tainted
        return TaintState(any_tainted=tainted, max_risk=max(self.max_risk, risk))

    def tool_request_tainted(self) -> bool:
        return self.any_tainted
