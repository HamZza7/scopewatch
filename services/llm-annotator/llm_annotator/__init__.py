"""Evidence-gated LLM annotator service."""
from __future__ import annotations

from .annotator import (
    CARD_VERSION,
    MAX_CLAIMS,
    MAX_EVIDENCE_ITEMS,
    MAX_EVIDENCE_PER_CLAIM,
    PRIORITY_AT_OR_ABOVE,
    ROUTE_PRIORITY,
    ROUTE_REVIEW,
    ROUTE_SUPPRESSED,
    SERVICE_NAME,
    SUPPRESS_BELOW,
    TRUSTED_SOURCES,
    AnnotationError,
    annotate,
    route_score,
)

__all__ = [
    "CARD_VERSION",
    "MAX_CLAIMS",
    "MAX_EVIDENCE_ITEMS",
    "MAX_EVIDENCE_PER_CLAIM",
    "PRIORITY_AT_OR_ABOVE",
    "ROUTE_PRIORITY",
    "ROUTE_REVIEW",
    "ROUTE_SUPPRESSED",
    "SERVICE_NAME",
    "SUPPRESS_BELOW",
    "TRUSTED_SOURCES",
    "AnnotationError",
    "annotate",
    "route_score",
]
__version__ = "1.0.0"
