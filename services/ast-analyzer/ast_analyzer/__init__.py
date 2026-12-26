"""AST/SourceMap analyzer for Python sources.

The analyzer is deliberately passive: it only parses source text supplied by
the caller and never performs I/O or imports the analyzed code.
"""
from __future__ import annotations

from .analyzer import (
    ANALYSIS_VERSION,
    MAX_SOURCE_BYTES,
    SERVICE_NAME,
    AnalysisError,
    analyze_source,
)

__all__ = [
    "ANALYSIS_VERSION",
    "MAX_SOURCE_BYTES",
    "SERVICE_NAME",
    "AnalysisError",
    "analyze_source",
]
__version__ = "1.0.0"
