"""PIFP — Prompt Injection Firewall Protocol (reference runtime v0.1)."""

from pifp.builder import SafePromptBuilder, BuiltPrompt
from pifp.capabilities import CapabilityValidator, ToolInvocationRequest, ToolPolicy
from pifp.pipeline import PIFPPipeline, PipelineResult
from pifp.policy import PolicyEngine, PolicyEvaluationResult
from pifp.taint import TaintState
from pifp.types import (
    Authority,
    ContextPacket,
    ContextSegment,
    RawContextItem,
    TrustLevel,
)

__all__ = [
    "Authority",
    "BuiltPrompt",
    "CapabilityValidator",
    "ContextPacket",
    "ContextSegment",
    "PIFPPipeline",
    "PipelineResult",
    "PolicyEngine",
    "PolicyEvaluationResult",
    "RawContextItem",
    "SafePromptBuilder",
    "TaintState",
    "ToolInvocationRequest",
    "ToolPolicy",
    "TrustLevel",
]

__version__ = "0.1.0"
