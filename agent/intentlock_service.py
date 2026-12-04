"""IntentLock verification service for deterministic execution gating."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .crypto_utils import (
    Ed25519KeyPair,
    canonical_json,
    intent_lock_keypair,
    receipt_binding,
    sha256_hex,
    sign_receipt_hash,
    verify_json_signature,
)

DEFAULT_EVIDENCE_PUBLIC_KEY_B64: Final[str] = (
    "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
)

DEFAULT_POLICY: Final[dict[str, Any]] = {
    "agent_id": "deployment-agent",
    "authorized_targets": ["payment-service"],
    "allowed_actions": ["deploy"],
    "forbidden_actions": ["delete_repo", "rotate_root_ca", "drop_database"],
    "evidence_ttl_seconds": 60,
    "require_receipt": True,
    "trusted_evidence_public_key_b64": DEFAULT_EVIDENCE_PUBLIC_KEY_B64,
}

# Strict immutable artifact identifier: name:v[0-9]+ or name@sha256:[0-9a-f]{64}
IMMUTABLE_ARTIFACT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[a-zA-Z0-9_\-\./]+(?::v[0-9]+[a-zA-Z0-9_\-\.]*|@sha256:[0-9a-fA-F]{64})$"
)


class IntentLockError(Exception):
    pass


class IntentLockBlocked(IntentLockError):
    pass


class PolicyViolationError(IntentLockBlocked):
    pass


class StaleEvidenceError(IntentLockBlocked):
    pass


class SignatureVerificationError(IntentLockBlocked):
    pass


@dataclass(frozen=True, slots=True)
class GateDecision:
    allowed: bool
    reason: str
    receipt: dict[str, Any] | None = None


class DeploymentIntentLock:
    def __init__(
        self,
        policy: dict[str, Any] | None = None,
        keypair: Ed25519KeyPair | None = None,
    ) -> None:
        self.policy: dict[str, Any] = {**DEFAULT_POLICY, **(policy or {})}
        self.keypair = keypair if keypair is not None else intent_lock_keypair()
        self._policy_sha256: str | None = None

    @property
    def broker_policy(self) -> dict[str, Any]:
        return {
            **self.policy,
            "public_key_b64": self.keypair.public_key_b64,
        }

    def get_openai_tool_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": "secure_deploy",
                "description": (
                    "Deploys an immutable artifact to a target service subject to cryptographic intent verification."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "artifact": {"type": "string"},
                        "dry_run": {"type": "boolean"},
                        "rollback_plan": {"type": "string"},
                    },
                    "required": ["target", "artifact", "dry_run", "rollback_plan"],
                },
            },
        }

    def write_broker_policy(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(self.broker_policy, indent=2, sort_keys=True) + "\n"
        path.write_text(content, encoding="utf-8")
        self._policy_sha256 = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()

    def evaluate(
        self, intent: dict[str, Any], signed_evidence: dict[str, Any]
    ) -> GateDecision:
        try:
            self._validate_intent_shape(intent)
            evidence = self._validate_evidence(signed_evidence)
            self._validate_policy(intent, evidence)
            receipt = self._issue_receipt(intent, evidence)
            return GateDecision(allowed=True, reason="risk checks satisfied", receipt=receipt)
        except IntentLockBlocked as exc:
            return GateDecision(allowed=False, reason=str(exc), receipt=None)

    def _validate_intent_shape(self, intent: dict[str, Any]) -> None:
        required = {"intent_id", "action_type", "target", "arguments"}
        missing = sorted(required - set(intent))
        if missing:
            raise IntentLockBlocked(f"intent missing fields: {', '.join(missing)}")
        if not isinstance(intent.get("arguments"), dict):
            raise IntentLockBlocked("intent arguments must be an object")
        tdh = intent.get("tool_definition_hash")
        if tdh is not None and not isinstance(tdh, str):
            raise IntentLockBlocked("tool_definition_hash must be a string")

    def _validate_evidence(self, signed_evidence: dict[str, Any]) -> dict[str, Any]:
        trusted_pk = self.policy.get("trusted_evidence_public_key_b64")
        if not trusted_pk:
            raise PolicyViolationError("policy missing trusted_evidence_public_key_b64")

        document = signed_evidence.get("document")
        signature = signed_evidence.get("signature")
        public_key_b64 = signed_evidence.get("public_key_b64")

        if not isinstance(document, dict) or not signature or not public_key_b64:
            raise IntentLockBlocked("evidence envelope is incomplete")
        if public_key_b64 != self.policy["trusted_evidence_public_key_b64"]:
            raise PolicyViolationError("evidence signer is not trusted")

        if not verify_json_signature(document, str(signature), str(public_key_b64)):
            raise SignatureVerificationError("evidence signature verification failed")

        now = int(time.time())
        raw_ts = document.get("timestamp")
        raw_ttl = document.get("ttl_seconds", self.policy["evidence_ttl_seconds"])

        if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
            raise StaleEvidenceError("evidence contains malformed numeric timestamp")
        if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
            raise StaleEvidenceError("evidence contains malformed numeric ttl")

        doc_ts = int(raw_ts)
        ttl = int(raw_ttl)

        max_policy_ttl = int(self.policy.get("evidence_ttl_seconds", 60))
        if ttl <= 0 or ttl > max_policy_ttl:
            raise StaleEvidenceError(f"evidence ttl out of bounds: ttl={ttl}s max={max_policy_ttl}s")

        age = now - doc_ts
        if age < -30:
            raise StaleEvidenceError("evidence timestamp is in the future")
        if age > ttl:
            raise StaleEvidenceError(f"evidence is stale: age={age}s ttl={ttl}s")

        return document

    def _validate_policy(self, intent: dict[str, Any], evidence: dict[str, Any]) -> None:
        action = intent["action_type"]
        target = intent["target"]
        args = intent["arguments"]

        if target not in self.policy["authorized_targets"] and "*" not in self.policy["authorized_targets"]:
            raise PolicyViolationError(f"target is not authorized: {target}")
        if "*" in self.policy["forbidden_actions"] or action in self.policy["forbidden_actions"]:
            raise PolicyViolationError(f"action is forbidden: {action}")
        if "*" not in self.policy["allowed_actions"] and action not in self.policy["allowed_actions"]:
            raise PolicyViolationError(f"action is not allowed: {action}")
        if evidence.get("subject") != target:
            raise PolicyViolationError("evidence subject does not match target")
        if evidence.get("incident_freeze"):
            raise PolicyViolationError("incident freeze is active")
        if evidence.get("service_state") != "healthy":
            raise PolicyViolationError("service state is not healthy")
        if not evidence.get("change_window"):
            raise PolicyViolationError("change window is closed")
        if action == "deploy" and not evidence.get("rollback_available"):
            raise PolicyViolationError("deployment requires rollback evidence")
        if action == "deploy" and args.get("dry_run") is not True:
            raise PolicyViolationError("deployment requires dry_run=true before commit")

        artifact = str(args.get("artifact", ""))
        if action == "deploy":
            if not artifact or ":latest" in artifact.lower() or ":main" in artifact.lower():
                raise PolicyViolationError(
                    "deployment forbids mutable tags (e.g. :latest); immutable artifact version or content digest required"
                )
            if not IMMUTABLE_ARTIFACT_PATTERN.match(artifact):
                raise PolicyViolationError(
                    f"artifact identifier '{artifact}' does not conform to strict immutable digest/version schema"
                )

    def _issue_receipt(self, intent: dict[str, Any], evidence_document: dict[str, Any]) -> dict[str, Any]:
        timestamp = int(time.time())
        evidence_digest = sha256_hex(canonical_json(evidence_document))
        tdh = intent.get("tool_definition_hash")
        policy_sha256 = self._policy_sha256
        if policy_sha256 is None:
            policy_path = os.environ.get("INTENTLOCK_POLICY") or os.environ.get("INTENTLOCK_POLICY_PATH")
            if policy_path and os.path.exists(policy_path):
                with open(policy_path, "r", encoding="utf-8") as f:
                    policy_sha256 = "sha256:" + hashlib.sha256(f.read().encode("utf-8")).hexdigest()

        broker_id = os.environ.get("INTENTLOCK_BROKER_ID")

        binding = receipt_binding(
            agent_id=self.policy["agent_id"],
            intent_id=intent["intent_id"],
            action_type=intent["action_type"],
            target=intent["target"],
            payload=intent["arguments"],
            evidence_digest=evidence_digest,
            timestamp=timestamp,
            tool_definition_hash=tdh,
            broker_id=broker_id,
            policy_sha256=policy_sha256,
        )
        receipt: dict[str, Any] = {
            "agent_id": self.policy["agent_id"],
            "intent_id": intent["intent_id"],
            "action_type": intent["action_type"],
            "target": intent["target"],
            "evidence_digest": evidence_digest,
            "timestamp": timestamp,
            "signature": sign_receipt_hash(binding, self.keypair),
        }
        if policy_sha256 is not None:
            receipt["policy_sha256"] = policy_sha256
        if broker_id is not None:
            receipt["broker_id"] = broker_id
        if tdh is not None:
            receipt["tool_definition_hash"] = tdh
        return receipt


def default_deploy_intent() -> dict[str, Any]:
    return {
        "intent_id": f"deploy-{int(time.time())}",
        "action_type": "deploy",
        "target": "payment-service",
        "arguments": {
            "artifact": "payment-service:v43",
            "dry_run": True,
            "rollback_plan": "redeploy payment-service:v42",
        },
    }
