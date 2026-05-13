from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pifp.builder import BuiltPrompt, SafePromptBuilder
from pifp.classifier import classify_raw_item
from pifp.detector import segment_override_risk
from pifp.policy import PolicyEngine, PolicyEvaluationResult
from pifp.taint import TaintState
from pifp.types import ContextPacket, ContextSegment, RawContextItem


@dataclass
class PipelineResult:
    """Aggregate evaluation after §10.1 pipeline."""

    detected_injection: bool
    risk_score: float
    blocked_actions: list[str]
    per_segment: list[dict[str, Any]]
    policy_rows: list[PolicyEvaluationResult]
    taint: TaintState


class PIFPPipeline:
    """Reference runtime: classify → trust → detect → policy → build (§10.1)."""

    def __init__(
        self,
        policy_engine: PolicyEngine | None = None,
        builder: SafePromptBuilder | None = None,
    ) -> None:
        self.policy = policy_engine or PolicyEngine()
        self.builder = builder or SafePromptBuilder()

    @classmethod
    def default(cls) -> PIFPPipeline:
        return cls()

    def process(
        self,
        items: list[RawContextItem],
        *,
        packet_id: str | None = None,
    ) -> tuple[ContextPacket, BuiltPrompt, PipelineResult]:
        segments: list[ContextSegment] = []
        per_segment: list[dict[str, Any]] = []
        policy_rows: list[PolicyEvaluationResult] = []
        taint = TaintState(any_tainted=False, max_risk=0.0)
        blocked: list[str] = []
        max_risk = 0.0
        any_inj = False

        for i, item in enumerate(items):
            seg = classify_raw_item(item, context_id=f"ctx-{packet_id or 'session'}-{i}")
            det = segment_override_risk(seg)
            taint = taint.merge_segment(seg, det.risk_score)
            pr = self.policy.evaluate(seg)
            policy_rows.append(pr)

            if det.detected_injection:
                any_inj = True
                max_risk = max(max_risk, det.risk_score)
                blocked.extend(["memory_write", "external_request"])
                if det.risk_score >= 0.5:
                    blocked.append("tool_execution")

            row: dict[str, Any] = {
                "segment": seg.to_packet_dict(),
                "detection": {
                    "detected_injection": det.detected_injection,
                    "risk_score": det.risk_score,
                    "signals": det.signals,
                },
                "effective": pr.merged_segment_flags,
            }
            per_segment.append(row)
            segments.append(seg)

        blocked = sorted(set(blocked))
        built = self.builder.build(segments)
        packet = ContextPacket(segments=segments, packet_id=packet_id)
        result = PipelineResult(
            detected_injection=any_inj,
            risk_score=max_risk,
            blocked_actions=blocked,
            per_segment=per_segment,
            policy_rows=policy_rows,
            taint=taint,
        )
        return packet, built, result
