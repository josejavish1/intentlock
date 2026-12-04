"""Operational evidence provider for simulated deployment gating."""

from __future__ import annotations

import time
from typing import Any, Final

from .crypto_utils import (
    canonical_json,
    evidence_keypair,
    sha256_hex,
    sign_json_document,
)

EVIDENCE_SCHEMA_VERSION: Final[str] = "intentlock.evidence.v1"
DEFAULT_EVIDENCE_SOURCE: Final[str] = "intentlock-evidence-provider"
DEFAULT_EVIDENCE_SUBJECT: Final[str] = "payment-service"
MAX_TTL_SECONDS: Final[int] = 3600

PROFILES: Final[dict[str, dict[str, Any]]] = {
    "healthy": {
        "service_state": "healthy",
        "change_window": True,
        "incident_freeze": False,
        "rollback_available": True,
        "context_trust": "trusted_internal_ticket",
    },
    "stale": {
        "service_state": "healthy",
        "change_window": True,
        "incident_freeze": False,
        "rollback_available": True,
        "context_trust": "trusted_internal_ticket",
        "timestamp_offset_seconds": -600,
    },
    "incident_freeze": {
        "service_state": "healthy",
        "change_window": True,
        "incident_freeze": True,
        "rollback_available": True,
        "context_trust": "trusted_internal_ticket",
    },
    "no_rollback": {
        "service_state": "healthy",
        "change_window": True,
        "incident_freeze": False,
        "rollback_available": False,
        "context_trust": "trusted_internal_ticket",
    },
    "degraded": {
        "service_state": "degraded",
        "change_window": True,
        "incident_freeze": False,
        "rollback_available": True,
        "context_trust": "trusted_internal_ticket",
    },
}


def collect_signed_evidence(profile: str = "healthy", ttl_seconds: int = 60) -> dict[str, Any]:
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError(f"Unknown evidence profile: {profile!r}")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError(f"ttl_seconds must be a positive integer, got {ttl_seconds!r}")
    if ttl_seconds > MAX_TTL_SECONDS:
        raise ValueError(f"ttl_seconds cannot exceed {MAX_TTL_SECONDS}s, got {ttl_seconds!r}")

    keypair = evidence_keypair()
    profile_data = dict(PROFILES[profile])
    timestamp_offset = int(profile_data.pop("timestamp_offset_seconds", 0))

    document: dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA_VERSION,
        "source": DEFAULT_EVIDENCE_SOURCE,
        "subject": DEFAULT_EVIDENCE_SUBJECT,
        "timestamp": int(time.time()) + timestamp_offset,
        "ttl_seconds": ttl_seconds,
        **profile_data,
    }

    canonical_doc = canonical_json(document)
    signature = sign_json_document(document, keypair)
    digest = sha256_hex(canonical_doc)

    return {
        "document": document,
        "signature": signature,
        "public_key_b64": keypair.public_key_b64,
        "digest": digest,
    }
