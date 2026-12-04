from __future__ import annotations

import hashlib
import time
import uuid
import os
from typing import Any

from agent.crypto_utils import receipt_binding, sign_receipt_hash, intent_lock_keypair

DEFAULT_BROKER_ID = "broker-alpha"

class ReceiptBuilder:
    """Fluent Builder for IntentLock cryptographic receipts."""

    def __init__(self, policy_path: str | None = None) -> None:
        self._agent_id = "regression-test-agent"
        self._intent_id = str(uuid.uuid4())
        self._action_type = "deploy"
        self._target = "deploy_service"
        self._evidence_digest = "sha256:verified_evidence"
        self._timestamp = int(time.time())
        self._broker_id = DEFAULT_BROKER_ID
        self._policy_sha256 = None
        self._tool_definition_hash = None
        
        # Determine policy hash dynamically to ensure perfect binding
        if policy_path and os.path.exists(policy_path):
            with open(policy_path, "rb") as f:
                self._policy_sha256 = "sha256:" + hashlib.sha256(f.read()).hexdigest()
        else:
            env_policy = os.environ.get("INTENTLOCK_POLICY_PATH")
            if env_policy and os.path.exists(env_policy):
                with open(env_policy, "rb") as f:
                    self._policy_sha256 = "sha256:" + hashlib.sha256(f.read()).hexdigest()
                    
        if not self._policy_sha256:
            self._policy_sha256 = "sha256:dummy_hash_for_testing"

        self._manual_signature: str | None = None
        self._omit_fields: set[str] = set()
        self._mock_payload: dict[str, Any] = {"artifact": "payment-service:v43", "dry_run": True}
        self._keypair = intent_lock_keypair()

    def with_agent_id(self, agent_id: str) -> "ReceiptBuilder":
        self._agent_id = agent_id
        return self
        
    def with_intent_id(self, intent_id: str) -> "ReceiptBuilder":
        self._intent_id = intent_id
        return self
        
    def with_action_type(self, action_type: str) -> "ReceiptBuilder":
        self._action_type = action_type
        return self
        
    def with_target(self, target: str) -> "ReceiptBuilder":
        self._target = target
        return self
        
    def with_evidence_digest(self, digest: str) -> "ReceiptBuilder":
        self._evidence_digest = digest
        return self
        
    def with_timestamp(self, ts: int) -> "ReceiptBuilder":
        self._timestamp = ts
        return self

    def with_payload(self, payload: dict[str, Any]) -> "ReceiptBuilder":
        self._mock_payload = payload
        return self

    def with_policy(self, broker_id: str, policy_sha256: str) -> "ReceiptBuilder":
        self._broker_id = broker_id
        self._policy_sha256 = policy_sha256
        return self

    def with_keypair(self, keypair: Any) -> "ReceiptBuilder":
        self._keypair = keypair
        return self

    def with_tool_definition_hash(self, h: str) -> "ReceiptBuilder":
        self._tool_definition_hash = h
        return self

    def without(self, *fields: str) -> "ReceiptBuilder":
        """Enables negative testing by omitting specified fields from the generated receipt."""
        self._omit_fields.update(fields)
        return self
        
    def with_invalid_signature(self) -> "ReceiptBuilder":
        self._manual_signature = "invalid-sig-deadbeef"
        return self

    def build(self) -> dict[str, Any]:
        receipt: dict[str, Any] = {
            "agent_id": self._agent_id,
            "intent_id": self._intent_id,
            "action_type": self._action_type,
            "target": self._target,
            "evidence_digest": self._evidence_digest,
            "timestamp": self._timestamp,
            "broker_id": self._broker_id,
            "policy_sha256": self._policy_sha256,
        }
        
        if self._tool_definition_hash is not None:
            receipt["tool_definition_hash"] = self._tool_definition_hash

        receipt = {k: v for k, v in receipt.items() if k not in self._omit_fields}
        
        if "signature" not in self._omit_fields:
            if self._manual_signature is not None:
                receipt["signature"] = self._manual_signature
            else:
                # Guarantee the signature perfectly matches the generated structure
                binding = receipt_binding(
                    agent_id=receipt.get("agent_id"),
                    intent_id=receipt.get("intent_id"),
                    action_type=receipt.get("action_type"),
                    target=receipt.get("target"),
                    payload=self._mock_payload,
                    evidence_digest=receipt.get("evidence_digest"),
                    timestamp=receipt.get("timestamp"),
                    tool_definition_hash=receipt.get("tool_definition_hash"),
                    broker_id=receipt.get("broker_id"),
                    policy_sha256=receipt.get("policy_sha256")
                )
                receipt["signature"] = sign_receipt_hash(binding, self._keypair)
                
        return receipt


class JsonRpcRequestBuilder:
    """Encapsulates full JSON-RPC payload wrapping."""

    def __init__(self, method: str = "tools/call", policy_path: str | None = None) -> None:
        self.method = method
        self.request_id = 1
        self.tool_name = "deploy"
        self.arguments: dict[str, Any] = {"artifact": "payment-service:v43", "dry_run": True}
        self.receipt_builder = ReceiptBuilder(policy_path)

    def with_id(self, req_id: Any) -> "JsonRpcRequestBuilder":
        self.request_id = req_id
        return self

    def with_tool(self, name: str) -> "JsonRpcRequestBuilder":
        self.tool_name = name
        self.receipt_builder.with_action_type(name)
        return self

    def with_arguments(self, **kwargs: Any) -> "JsonRpcRequestBuilder":
        if kwargs:
            self.arguments = kwargs
        self.receipt_builder.with_payload(self.arguments)
        return self

    def configure_receipt(self) -> ReceiptBuilder:
        """Returns the inner ReceiptBuilder to allow fluent configuration of the receipt."""
        return self.receipt_builder

    def build(self) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": self.request_id,
            "method": self.method,
            "params": {
                "name": self.tool_name,
                "arguments": self.arguments,
                "_receipt": self.receipt_builder.build(),
            },
        }
