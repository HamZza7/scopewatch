"""Evidence-gated finding-card annotator for the ASM framework.

The LLM annotator is intentionally *not* trusted to confirm findings. It
accepts proposed claims and a pool of evidence, keeps only claims that are
fully backed by evidence from trusted collector/prober sources, computes a
deterministic confidence score from supported evidence, and routes the card
to a human analyst (or suppresses it). It never auto-confirms a finding and
ignores model-supplied confidence/verified/trusted flags.

Scoring (deterministic, version 1):

    score = 0.45 * coverage
          + 0.30 * min(distinct_trusted_sources, 3) / 3
          + 0.25 * min(distinct_trusted_evidence, 4) / 4

Routing:

    score <  0.40  -> suppressed
    0.40 <= score < 0.75 -> analyst_review
    score >= 0.75  -> analyst_review_priority

``auto_confirmed`` is always false and ``human_review_required`` is true for
every non-suppressed card.
"""
from __future__ import annotations

import math
from typing import Any

SERVICE_NAME = "llm-annotator"
CARD_VERSION = 1

WEIGHT_COVERAGE = 0.45
WEIGHT_SOURCE = 0.30
WEIGHT_EVIDENCE = 0.25

SUPPRESS_BELOW = 0.40
PRIORITY_AT_OR_ABOVE = 0.75

ROUTE_SUPPRESSED = "suppressed"
ROUTE_REVIEW = "analyst_review"
ROUTE_PRIORITY = "analyst_review_priority"

MAX_CLAIMS = 200
MAX_EVIDENCE_ITEMS = 1000
MAX_EVIDENCE_PER_CLAIM = 64
MAX_ID_CHARS = 256
MAX_SOURCE_CHARS = 128
MAX_TEXT_CHARS = 4096

# Only evidence emitted by these server-side collector/prober/analysis
# components is admissible. Request payloads cannot expand this allowlist.
TRUSTED_SOURCES = frozenset(
    {
        "dns_probe",
        "tcp_probe",
        "tls_probe",
        "http_probe",
        "banner_grab",
        "ast_analyzer",
        "source_map",
        "snapshot_diff",
    }
)


class AnnotationError(Exception):
    """A structured, client-safe request validation failure."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def to_error(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        payload.update(self.details)
        return payload


def route_score(score: float) -> str:
    """Route a numeric score using the fixed thresholds."""
    if score < SUPPRESS_BELOW:
        return ROUTE_SUPPRESSED
    if score >= PRIORITY_AT_OR_ABOVE:
        return ROUTE_PRIORITY
    return ROUTE_REVIEW


def _validate_id(value: Any, field: str, *, required: bool = True) -> str | None:
    if value is None:
        if required:
            raise AnnotationError("invalid_request", f"{field} is required")
        return None
    if not isinstance(value, str):
        raise AnnotationError("invalid_request", f"{field} must be a string")
    cleaned = value.strip()
    if not cleaned:
        if required:
            raise AnnotationError("invalid_request", f"{field} must not be empty")
        return None
    if len(cleaned) > MAX_ID_CHARS:
        raise AnnotationError(
            "invalid_request", f"{field} must be at most {MAX_ID_CHARS} characters"
        )
    return cleaned


def _validate_text(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise AnnotationError("invalid_request", f"{field} must be a string")
    if len(value) > MAX_TEXT_CHARS:
        raise AnnotationError(
            "invalid_request", f"{field} must be at most {MAX_TEXT_CHARS} characters"
        )
    cleaned = value.strip()
    if not cleaned:
        raise AnnotationError("invalid_request", f"{field} must not be empty")
    return cleaned


def _parse_evidence(raw: Any) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, list):
        raise AnnotationError("invalid_request", "evidence must be a list")
    if len(raw) > MAX_EVIDENCE_ITEMS:
        raise AnnotationError(
            "invalid_request", f"evidence must contain at most {MAX_EVIDENCE_ITEMS} items"
        )
    by_id: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise AnnotationError("invalid_request", f"evidence[{index}] must be an object")
        evidence_id = _validate_id(item.get("id"), f"evidence[{index}].id")
        source = item.get("source")
        if not isinstance(source, str) or not source.strip():
            raise AnnotationError(
                "invalid_request", f"evidence[{index}].source must be a non-empty string"
            )
        source = source.strip().lower()
        if len(source) > MAX_SOURCE_CHARS:
            raise AnnotationError(
                "invalid_request",
                f"evidence[{index}].source must be at most {MAX_SOURCE_CHARS} characters",
            )
        asset_id = item.get("asset_id")
        if asset_id is not None:
            if not isinstance(asset_id, str) or not asset_id.strip():
                raise AnnotationError(
                    "invalid_request",
                    f"evidence[{index}].asset_id must be a non-empty string or null",
                )
            asset_id = asset_id.strip()
            if len(asset_id) > MAX_ID_CHARS:
                raise AnnotationError(
                    "invalid_request",
                    f"evidence[{index}].asset_id must be at most {MAX_ID_CHARS} characters",
                )
        summary = item.get("summary")
        if summary is not None:
            summary = _validate_text(summary, f"evidence[{index}].summary")
        trusted_flag = item.get("trusted")
        # Explicit trusted=false is honored as a veto; trusted=true never
        # promotes an untrusted source.
        normalized = {
            "id": evidence_id,
            "source": source,
            "asset_id": asset_id,
            "summary": summary,
            "vetoed": trusted_flag is False,
        }
        existing = by_id.get(evidence_id)
        if existing is not None:
            if existing != normalized:
                raise AnnotationError(
                    "invalid_request",
                    f"evidence id {evidence_id!r} is duplicated with conflicting content",
                )
            continue
        by_id[evidence_id] = normalized
    return by_id


def _parse_claims(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise AnnotationError("invalid_request", "claims must be a list")
    if len(raw) > MAX_CLAIMS:
        raise AnnotationError(
            "invalid_request", f"claims must contain at most {MAX_CLAIMS} items"
        )
    claims: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise AnnotationError("invalid_request", f"claims[{index}] must be an object")
        claim_id = _validate_id(
            item.get("id"), f"claims[{index}].id", required=False
        ) or f"claim-{index + 1}"
        if claim_id in seen_ids:
            raise AnnotationError("invalid_request", f"duplicate claim id {claim_id!r}")
        seen_ids.add(claim_id)
        text = _validate_text(item.get("text"), f"claims[{index}].text")
        refs_raw = item.get("evidence", [])
        if not isinstance(refs_raw, list):
            raise AnnotationError(
                "invalid_request", f"claims[{index}].evidence must be a list"
            )
        if len(refs_raw) > MAX_EVIDENCE_PER_CLAIM:
            raise AnnotationError(
                "invalid_request",
                f"claims[{index}].evidence must contain at most {MAX_EVIDENCE_PER_CLAIM} ids",
            )
        refs: list[str] = []
        seen_refs: set[str] = set()
        for ref_index, ref in enumerate(refs_raw):
            if not isinstance(ref, str) or not ref.strip():
                raise AnnotationError(
                    "invalid_request",
                    f"claims[{index}].evidence[{ref_index}] must be a non-empty string",
                )
            ref = ref.strip()
            if len(ref) > MAX_ID_CHARS:
                raise AnnotationError(
                    "invalid_request",
                    f"claims[{index}].evidence[{ref_index}] must be at most {MAX_ID_CHARS} characters",
                )
            if ref not in seen_refs:
                seen_refs.add(ref)
                refs.append(ref)
        claims.append({"id": claim_id, "text": text, "evidence": refs})
    return claims


def _evaluate_claim(
    claim: dict[str, Any], evidence_by_id: dict[str, dict[str, Any]], asset_id: str
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    refs: list[str] = claim["evidence"]
    base: dict[str, Any] = {"id": claim["id"], "text": claim["text"], "evidence_ids": list(refs)}
    if not refs:
        return None, {**base, "reason": "no_evidence"}
    if any(ref not in evidence_by_id for ref in refs):
        return None, {**base, "reason": "unknown_evidence"}
    items = [evidence_by_id[ref] for ref in refs]
    if any(item["vetoed"] or item["source"] not in TRUSTED_SOURCES for item in items):
        return None, {**base, "reason": "untrusted_source"}
    if any(item["asset_id"] is not None and item["asset_id"] != asset_id for item in items):
        return None, {**base, "reason": "asset_mismatch"}
    sources = sorted({item["source"] for item in items})
    return {**base, "sources": sources}, None


def annotate(params: Any) -> dict[str, Any]:
    """Build an evidence-gated finding card from proposed claims + evidence."""
    if not isinstance(params, dict):
        raise AnnotationError("invalid_request", "params must be a JSON object")
    asset_id = _validate_id(params.get("asset_id"), "asset_id")
    assert asset_id is not None
    finding_id = _validate_id(params.get("finding_id"), "finding_id", required=False)
    evidence_by_id = _parse_evidence(params.get("evidence"))
    claims = _parse_claims(params.get("claims"))

    supported: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    for claim in claims:
        kept, rejected = _evaluate_claim(claim, evidence_by_id, asset_id)
        if kept is not None:
            supported.append(kept)
        else:
            assert rejected is not None
            dropped.append(rejected)

    total_claims = len(claims)
    supported_count = len(supported)
    coverage = supported_count / total_claims if total_claims else 0.0
    used_evidence = sorted(
        {ref for claim in supported for ref in claim["evidence_ids"]}
    )
    used_sources = sorted({source for claim in supported for source in claim["sources"]})
    source_component = min(len(used_sources), 3) / 3.0
    evidence_component = min(len(used_evidence), 4) / 4.0
    raw_score = (
        WEIGHT_COVERAGE * coverage
        + WEIGHT_SOURCE * source_component
        + WEIGHT_EVIDENCE * evidence_component
    )
    # Deterministic half-up rounding to four decimal places.
    score = math.floor(raw_score * 10000.0 + 0.5) / 10000.0
    routing = route_score(score)

    return {
        "card_version": CARD_VERSION,
        "asset_id": asset_id,
        "finding_id": finding_id,
        "supported_claims": supported,
        "dropped_claims": dropped,
        "score": score,
        "score_breakdown": {
            "coverage": round(coverage, 4),
            "source_diversity": round(source_component, 4),
            "evidence_strength": round(evidence_component, 4),
            "weights": {
                "coverage": WEIGHT_COVERAGE,
                "source_diversity": WEIGHT_SOURCE,
                "evidence_strength": WEIGHT_EVIDENCE,
            },
            "supported_claims": supported_count,
            "total_claims": total_claims,
            "distinct_sources": len(used_sources),
            "distinct_evidence": len(used_evidence),
        },
        "routing": routing,
        "human_review_required": routing != ROUTE_SUPPRESSED,
        # Hard invariant: no combination of claims/evidence/model flags can
        # mark a finding as confirmed without a human analyst.
        "auto_confirmed": False,
    }
