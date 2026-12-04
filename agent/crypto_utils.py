"""Cryptographic primitives, key management, and canonical RFC 8785 serialization."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from dataclasses import dataclass
from typing import Any, Final

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# Default development seeds.
DEFAULT_DEV_SEED: Final[bytes] = bytes.fromhex(
    "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
)
DEFAULT_EVIDENCE_SEED: Final[bytes] = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)

RECEIPT_DOMAIN_SEPARATOR: Final[bytes] = b"INTENTLOCK-RECEIPT-ED25519-V1\0"


@dataclass(frozen=True, slots=True)
class Ed25519KeyPair:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def generate(cls) -> Ed25519KeyPair:
        priv = Ed25519PrivateKey.generate()
        return cls(private_key=priv, public_key=priv.public_key())

    @classmethod
    def from_seed(cls, seed: bytes) -> Ed25519KeyPair:
        if len(seed) != 32:
            raise ValueError(f"Invalid seed length: expected 32 bytes, got {len(seed)}")
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        return cls(private_key=priv, public_key=priv.public_key())

    @classmethod
    def from_base64(cls, b64_seed: str) -> Ed25519KeyPair:
        try:
            raw = base64.b64decode(b64_seed.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Malformed base64 Ed25519 seed") from exc
        return cls.from_seed(raw)

    @classmethod
    def from_env(
        cls,
        *env_vars: str,
    ) -> Ed25519KeyPair:
        candidates = env_vars if env_vars else ("INTENTLOCK_PRIVATE_KEY", "INTENTLOCK_PRIVATE_SEED")
        for var in candidates:
            val = os.environ.get(var, "").strip()
            if val:
                keypair = cls.from_base64(val)
                if keypair.public_key_b64 == cls.default_dev().public_key_b64:
                    raise RuntimeError(
                        f"Production Security Violation: Default dev seed cannot be configured "
                        f"in production variable {var}."
                    )
                return keypair
        raise RuntimeError(
            f"Production Security Violation: Explicit key configuration required in environment. "
            f"None of {candidates} are set. Unauthenticated fallback is prohibited in production."
        )

    @classmethod
    def default_dev(cls) -> Ed25519KeyPair:
        return cls.from_seed(DEFAULT_DEV_SEED)

    @classmethod
    def default_evidence(cls) -> Ed25519KeyPair:
        return cls.from_seed(DEFAULT_EVIDENCE_SEED)

    demo_intent_lock = default_dev
    demo_evidence = default_evidence

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(
            self.public_key.public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        ).decode("ascii")


DemoKeyPair = Ed25519KeyPair


def intent_lock_keypair(custom_seed: bytes | None = None) -> Ed25519KeyPair:
    if custom_seed is not None:
        return Ed25519KeyPair.from_seed(custom_seed)
    for var in ("INTENTLOCK_PRIVATE_KEY", "INTENTLOCK_PRIVATE_SEED"):
        val = os.environ.get(var, "").strip()
        if val:
            return Ed25519KeyPair.from_base64(val)
    return Ed25519KeyPair.default_dev()


def load_production_keypair() -> Ed25519KeyPair:
    return Ed25519KeyPair.from_env()


def evidence_keypair(custom_seed: bytes | None = None) -> Ed25519KeyPair:
    if custom_seed is not None:
        return Ed25519KeyPair.from_seed(custom_seed)
    for var in ("EVIDENCE_PROVIDER_PRIVATE_KEY", "INTENTLOCK_EVIDENCE_KEY"):
        val = os.environ.get(var, "").strip()
        if val:
            return Ed25519KeyPair.from_base64(val)
    return Ed25519KeyPair.default_evidence()


evidence_provider_keypair = evidence_keypair


def canonical_json_bytes(value: Any) -> bytes:
    return jcs.canonicalize(value)


def canonical_json(value: Any) -> str:
    return canonical_json_bytes(value).decode("utf-8")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def receipt_binding(
    *,
    agent_id: str,
    intent_id: str,
    action_type: str,
    target: str,
    payload: dict[str, Any],
    evidence_digest: str,
    timestamp: int,
    tool_definition_hash: str | None = None,
    broker_id: str | None = None,
    policy_sha256: str | None = None,
) -> str:
    binding_doc: dict[str, Any] = {
        "action": action_type,
        "agent_id": agent_id,
        "evidence_digest": evidence_digest,
        "intent_id": intent_id,
        "payload": payload,
        "target": target,
        "timestamp": timestamp,
    }
    if broker_id is None:
        broker_id = os.environ.get("INTENTLOCK_BROKER_ID")
    if broker_id is not None:
        binding_doc["broker_id"] = broker_id

    if policy_sha256 is None:
        policy_path = os.environ.get("INTENTLOCK_POLICY") or os.environ.get("INTENTLOCK_POLICY_PATH")
        if policy_path and os.path.exists(policy_path):
            with open(policy_path, "r", encoding="utf-8") as f:
                content = f.read()
            policy_sha256 = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()

    if policy_sha256 is not None:
        binding_doc["policy_sha256"] = policy_sha256
    if tool_definition_hash is not None:
        binding_doc["tool_definition_hash"] = tool_definition_hash
    return canonical_json(binding_doc)


def sign_receipt_hash(binding: str, keypair: Ed25519KeyPair) -> str:
    hasher = hashlib.sha256()
    hasher.update(RECEIPT_DOMAIN_SEPARATOR)
    hasher.update(binding.encode("utf-8"))
    digest = hasher.digest()
    signature = keypair.private_key.sign(digest)
    return base64.b64encode(signature).decode("ascii")


def verify_receipt_hash(binding: str, signature_b64: str, public_key_b64: str) -> bool:
    try:
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        hasher = hashlib.sha256()
        hasher.update(RECEIPT_DOMAIN_SEPARATOR)
        hasher.update(binding.encode("utf-8"))
        digest = hasher.digest()
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, digest)
        return True
    except (binascii.Error, ValueError, InvalidSignature, TypeError, OverflowError):
        return False


def sign_json_document(document: dict[str, Any], keypair: Ed25519KeyPair) -> str:
    signature = keypair.private_key.sign(canonical_json_bytes(document))
    return base64.b64encode(signature).decode("ascii")


def verify_json_signature(document: dict[str, Any], signature_b64: str, public_key_b64: str) -> bool:
    try:
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, canonical_json_bytes(document))
        return True
    except (binascii.Error, ValueError, InvalidSignature, TypeError, OverflowError):
        return False
