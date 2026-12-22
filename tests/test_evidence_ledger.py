"""Evidence ledger provenance, review queue, and snapshot hashing."""

from __future__ import annotations

from adapters.evidence_ledger import (
    LEDGER_SCHEMA,
    build_evidence_ledger,
    build_profile_record,
)
from core.domain.models import PersonEntity, SocialProfile

AT = "2026-12-22T01:02:03+00:00"


def _profile(**kwargs) -> SocialProfile:
    base = {
        "url": "https://example.com/demo",
        "username": "demo",
        "network_name": "github",
        "exists": True,
        "bio": "Demo bio",
        "metadata": {},
    }
    base.update(kwargs)
    return SocialProfile(**base)


def test_ledger_builds_review_queue_and_preserves_provenance() -> None:
    person = PersonEntity(
        target="demo",
        profiles=[
            _profile(
                url="https://github.com/demo",
                metadata={
                    "identity_status": "anchored",
                    "trust_verified": True,
                    "trust_confidence": 1.0,
                    "trust_reasons": ["Trust anchor"],
                    "fetched_at": "2026-12-21T10:00:00+00:00",
                },
            ),
            _profile(
                url="https://example.com/demo",
                metadata={"identity_status": "unconfirmed"},
            ),
            _profile(
                url="https://example.com/absent",
                exists=False,
                metadata={"scan_status": "unverified"},
            ),
            _profile(
                url="https://example.com/error",
                exists=False,
                metadata={"error": "timeout", "scan_status": "error"},
            ),
            _profile(
                url="https://example.com/discarded",
                exists=False,
                metadata={"trust_discarded": True},
            ),
        ],
    )
    ledger = build_evidence_ledger(person, generated_at=AT)

    assert ledger["schema"] == LEDGER_SCHEMA
    assert ledger["generated_at"] == AT
    assert ledger["target"] == "demo"
    assert ledger["summary"]["profiles_total"] == 5
    assert ledger["summary"]["review_required"] == 1
    assert ledger["summary"]["lookup_limited"] == 2  # unverified + error
    assert len(ledger["review_queue"]) == 1
    assert ledger["review_queue"][0]["identifier"] == "demo"
    assert ledger["review_queue"][0]["source_url"] == "https://example.com/demo"
    assert len(ledger["sources"]) == 5

    anchored, candidate, absent, error, discarded = ledger["records"]
    assert anchored["attribution_status"] == "ANC"
    assert anchored["identity_status"] == "anchored"
    assert anchored["source_timestamp"] == "2026-12-21T10:00:00+00:00"
    assert anchored["details"]["trust_reasons"] == ["Trust anchor"]
    assert not anchored["needs_attribution_review"]

    assert candidate["attribution_status"] == "REV"
    assert candidate["needs_attribution_review"]
    assert candidate["source_timestamp"] is None

    assert absent["scan_status"] == "UNV"
    assert absent["attribution_status"] == "N/A"
    assert absent["lookup_limited"]

    assert error["scan_status"] == "ERR"
    assert error["details"]["error"] == "timeout"
    assert error["lookup_limited"]

    assert discarded["attribution_status"] == "DISC"
    assert not discarded["needs_attribution_review"]
    assert len(ledger["limitations"]) == 3


def test_ledger_is_deterministic_and_snapshot_hash_tracks_changes() -> None:
    person = PersonEntity(target="demo", profiles=[_profile()])
    first = build_evidence_ledger(person, generated_at=AT)
    second = build_evidence_ledger(person, generated_at=AT)
    assert first == second

    record = first["records"][0]
    assert record["snapshot_sha256"] == build_profile_record(person.profiles[0], captured_at=AT)["snapshot_sha256"]

    person.profiles[0].bio = "Changed bio"
    changed = build_evidence_ledger(person, generated_at=AT)["records"][0]
    assert changed["evidence_id"] == record["evidence_id"]
    assert changed["snapshot_sha256"] != record["snapshot_sha256"]


def test_ledger_marks_corroborated_profiles_without_review() -> None:
    person = PersonEntity(
        target="demo",
        profiles=[
            _profile(
                url="https://example.com/corroborated",
                metadata={"identity_status": "corroborated", "trust_reasons": ["Full name match", "Location match"]},
            )
        ],
    )
    ledger = build_evidence_ledger(person, generated_at=AT)
    record = ledger["records"][0]
    assert record["attribution_status"] == "COR"
    assert record["attribution_label"] == "Corroborated"
    assert not record["needs_attribution_review"]
    assert ledger["summary"]["review_required"] == 0
