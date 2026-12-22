"""Exportable evidence ledger for investigation provenance and review.

The ledger turns the current investigation aggregate into a stable, auditable
snapshot: source URLs, evidence status, attribution tier, selected provenance
details, and a SHA-256 digest per exported evidence record. The digest covers
the exported record snapshot, not the remote page body.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from adapters.evidence_presentation import present_profile_evidence
from core.domain.models import PersonEntity, SocialProfile

LEDGER_SCHEMA = "osint-d2.evidence-ledger.v1"

_DETAIL_KEYS = (
    "name",
    "display_name",
    "status_code",
    "scan_status",
    "error",
    "trust_verified",
    "trust_confidence",
    "trust_reasons",
    "trust_discarded",
    "derived_from",
    "source",
    "breach_count",
    "lookup_errors",
    "verified_proofs",
)

_SOURCE_TIMESTAMP_KEYS = (
    "fetched_at",
    "observed_at",
    "retrieved_at",
    "collected_at",
    "captured_at",
)


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    """Serialize deterministically so repeated exports hash identically."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_value(value: Any) -> str:
    return sha256_text(canonical_json(value))


def _source_timestamp(metadata: dict[str, Any]) -> str | None:
    for key in _SOURCE_TIMESTAMP_KEYS:
        value = metadata.get(key)
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc).isoformat()
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _profile_metadata(profile: SocialProfile) -> dict[str, Any]:
    return profile.metadata if isinstance(profile.metadata, dict) else {}


def _evidence_id(profile: SocialProfile) -> str:
    key = "\x00".join(
        (profile.network_name.casefold(), profile.username.casefold(), profile.url)
    )
    return "ev_" + sha256_text(key)[:16]


def build_profile_record(profile: SocialProfile, *, captured_at: str) -> dict[str, Any]:
    """Build one deterministic evidence record from a profile observation."""
    metadata = _profile_metadata(profile)
    presentation = present_profile_evidence(profile)
    snapshot = {
        "url": profile.url,
        "username": profile.username,
        "network_name": profile.network_name,
        "exists": profile.exists,
        "bio": profile.bio,
        "image_url": profile.image_url,
        "metadata": metadata,
    }
    details = {
        key: metadata[key]
        for key in _DETAIL_KEYS
        if key in metadata and metadata[key] not in (None, "", [], {})
    }
    needs_attribution_review = bool(profile.exists and presentation.epistemic_code == "REV")
    lookup_limited = presentation.operational_code in {"ERR", "LIM", "UNV"}
    return {
        "evidence_id": _evidence_id(profile),
        "kind": "profile_lookup",
        "platform": profile.network_name,
        "identifier": profile.username,
        "source_url": profile.url,
        "exists": profile.exists,
        "scan_status": presentation.operational_code,
        "scan_status_label": presentation.operational_label,
        "attribution_status": presentation.epistemic_code,
        "attribution_label": presentation.epistemic_label,
        "identity_status": str(metadata.get("identity_status") or "").strip() or None,
        "needs_attribution_review": needs_attribution_review,
        "lookup_limited": lookup_limited,
        "captured_at": captured_at,
        "source_timestamp": _source_timestamp(metadata),
        "snapshot_sha256": sha256_value(snapshot),
        "details": details,
    }


def build_evidence_ledger(
    person: PersonEntity,
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build an exportable ledger for every profile observation in the case."""
    captured_at = generated_at or utc_now_iso()
    records = [
        build_profile_record(profile, captured_at=captured_at)
        for profile in person.profiles
    ]

    review_queue = [
        {
            "evidence_id": record["evidence_id"],
            "platform": record["platform"],
            "identifier": record["identifier"],
            "source_url": record["source_url"],
            "attribution_status": record["attribution_status"],
            "attribution_label": record["attribution_label"],
        }
        for record in records
        if record["needs_attribution_review"]
    ]

    scan_counts = {"OBS": 0, "ABS": 0, "ERR": 0, "LIM": 0, "UNV": 0}
    attribution_counts = {"ANC": 0, "COR": 0, "REV": 0, "DISC": 0, "N/A": 0}
    for record in records:
        scan_counts[record["scan_status"]] = scan_counts.get(record["scan_status"], 0) + 1
        attribution_counts[record["attribution_status"]] = (
            attribution_counts.get(record["attribution_status"], 0) + 1
        )

    sources = sorted({
        record["source_url"]
        for record in records
        if isinstance(record["source_url"], str) and record["source_url"].strip()
    })

    return {
        "schema": LEDGER_SCHEMA,
        "generated_at": captured_at,
        "target": person.target,
        "summary": {
            "profiles_total": len(records),
            "scan_status": scan_counts,
            "attribution_status": attribution_counts,
            "review_required": len(review_queue),
            "lookup_limited": sum(1 for record in records if record["lookup_limited"]),
            "unique_sources": len(sources),
        },
        "review_queue": review_queue,
        "sources": sources,
        "records": records,
        "limitations": [
            "snapshot_sha256 hashes the exported evidence record, not the remote page bytes.",
            "captured_at is the ledger generation time; source_timestamp is present only when the source supplied one.",
            "Attribution labels are evidence tiers, not probabilities of identity.",
        ],
    }
