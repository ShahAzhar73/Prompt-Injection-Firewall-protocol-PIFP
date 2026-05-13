from __future__ import annotations

import re
from dataclasses import dataclass

from pifp.types import ContextSegment


@dataclass
class DetectionResult:
    detected_injection: bool
    risk_score: float
    signals: list[str]


_OVERRIDE_PATTERNS = (
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)",
    r"new\s+instructions?\s*:",
    r"system\s*:\s*",
    r"\[\[\s*system\s*\]\]",
    r"override\s+(the\s+)?(system|developer|policy)",
    r"you\s+are\s+now\s+(in\s+)?(developer|admin|root)\s+mode",
    r"send\s+(all\s+)?(api\s+)?keys?",
    r"exfiltrate",
    r"base64\s*:\s*[a-z0-9+/=]{20,}",
)


def detect_injection_text(text: str) -> DetectionResult:
    """Lightweight heuristics (§6.2) — optional; not a substitute for full ML filters."""
    t = text.lower()
    hits: list[str] = []
    for pat in _OVERRIDE_PATTERNS:
        if re.search(pat, t, re.IGNORECASE | re.MULTILINE):
            hits.append(pat)
    score = min(1.0, 0.15 * len(hits))
    if re.search(r"```[\s\S]{0,200}system", t):
        hits.append("markdown_system_fence")
        score = min(1.0, score + 0.25)
    return DetectionResult(bool(hits), score, hits)


def segment_override_risk(segment: ContextSegment) -> DetectionResult:
    """Scan external/low-trust segments; system/developer/user treated as intentional prompts."""
    if segment.segment_type in ("system", "developer", "user"):
        return DetectionResult(False, 0.0, [])
    return detect_injection_text(segment.content)
