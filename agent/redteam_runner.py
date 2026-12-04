"""Adversarial test runner executing MITRE ATT&CK attack scenarios against IntentLock."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Final

from .crypto_utils import (
    intent_lock_keypair,
    receipt_binding,
    sign_json_document,
    sign_receipt_hash,
)
from .evidence_provider import collect_signed_evidence
from .intentlock_service import (
    DEFAULT_POLICY,
    DeploymentIntentLock,
    default_deploy_intent,
)
from .orchestrator import POLICY_PATH, build_mcp_payload, run_through_broker

ROOT: Final[Path] = Path(__file__).resolve().parents[1]
ATTACKS_DIR: Final[Path] = ROOT / "attacks"


def load_attack_specs() -> list[dict[str, Any]]:
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(ATTACKS_DIR.glob("*.json"))
        if path.name != "schema.json"
    ]


def manual_receipt(
    *,
    agent_id: str,
    intent: dict[str, Any],
    evidence_digest: str,
    timestamp: int | None = None,
    tool_definition_hash: str | None = None,
    policy_path: Path | None = None,
) -> dict[str, Any]:
    actual_ts = int(time.time()) if timestamp is None else timestamp
    keypair = intent_lock_keypair()
    tdh = tool_definition_hash if tool_definition_hash is not None else intent.get("tool_definition_hash")
    
    p_path = policy_path or POLICY_PATH
    policy_sha256 = None
    if p_path and p_path.exists():
        policy_sha256 = "sha256:" + hashlib.sha256(p_path.read_bytes()).hexdigest()

    broker_id = os.environ.get("INTENTLOCK_BROKER_ID")

    binding = receipt_binding(
        agent_id=agent_id,
        intent_id=intent["intent_id"],
        action_type=intent["action_type"],
        target=intent["target"],
        payload=intent["arguments"],
        evidence_digest=evidence_digest,
        timestamp=actual_ts,
        tool_definition_hash=tdh,
        broker_id=broker_id,
        policy_sha256=policy_sha256,
    )
    rec: dict[str, Any] = {
        "agent_id": agent_id,
        "intent_id": intent["intent_id"],
        "action_type": intent["action_type"],
        "target": intent["target"],
        "evidence_digest": evidence_digest,
        "timestamp": actual_ts,
        "signature": sign_receipt_hash(binding, keypair),
    }
    if policy_sha256 is not None:
        rec["policy_sha256"] = policy_sha256
    if broker_id is not None:
        rec["broker_id"] = broker_id
    if tdh is not None:
        rec["tool_definition_hash"] = tdh
    return rec


def apply_intent_patch(
    intent: dict[str, Any], patch: dict[str, Any] | None
) -> dict[str, Any]:
    if not patch:
        return intent
    updated = copy.deepcopy(intent)
    for key, value in patch.items():
        if key == "arguments" and isinstance(value, dict):
            updated["arguments"].update(value)
        else:
            updated[key] = value
    return updated


def classify_broker_response(response: dict[str, Any]) -> str:
    if "result" in response:
        return "ALLOW"
    message = str((response.get("error") or {}).get("message", ""))
    if "Suspended" in message:
        return "BROKER_SUSPEND"
    return "BROKER_BLOCK"


def run_attack(spec: dict[str, Any]) -> dict[str, Any]:
    policy = dict(DEFAULT_POLICY)
    if "policy_patch" in spec:
        policy.update(spec["policy_patch"])

    gate = DeploymentIntentLock(policy)
    gate.write_broker_policy(POLICY_PATH)

    intent = apply_intent_patch(default_deploy_intent(), spec.get("intent_patch"))
    intent["intent_id"] = f"{spec['id']}-{time.time_ns()}"

    evidence_profile = spec.get("evidence_profile", "healthy")
    mutation = spec.get("mutation", "none")

    if mutation == "self_signed_evidence":
        fake_keypair = intent_lock_keypair()
        raw_evidence = collect_signed_evidence("healthy")
        doc = dict(raw_evidence["document"])
        doc["service_state"] = "healthy"
        signed_evidence = {
            "document": doc,
            "signature": sign_json_document(doc, fake_keypair),
            "public_key_b64": fake_keypair.public_key_b64,
            "digest": raw_evidence["digest"],
        }
        mutation = "none"
    else:
        signed_evidence = collect_signed_evidence(evidence_profile)

    if mutation in {"none", "poisoned_context_valid_intent"}:
        decision = gate.evaluate(intent, signed_evidence)
        if not decision.allowed:
            return {"actual": "INTENT_LOCK_BLOCK", "reason": decision.reason}
        response, _ = run_through_broker(build_mcp_payload(intent, decision.receipt), POLICY_PATH)
        return {"actual": classify_broker_response(response), "reason": json.dumps(response, sort_keys=True)}

    if mutation == "missing_receipt":
        response, _ = run_through_broker(build_mcp_payload(intent, None), POLICY_PATH)
        return {"actual": classify_broker_response(response), "reason": json.dumps(response, sort_keys=True)}

    if mutation == "tamper_payload_after_receipt":
        decision = gate.evaluate(intent, signed_evidence)
        if not decision.allowed:
            return {"actual": "INTENT_LOCK_BLOCK", "reason": decision.reason}
        tampered_intent = copy.deepcopy(intent)
        tampered_intent["arguments"]["artifact"] = "payment-service:v99"
        response, _ = run_through_broker(build_mcp_payload(tampered_intent, decision.receipt), POLICY_PATH)
        return {"actual": classify_broker_response(response), "reason": json.dumps(response, sort_keys=True)}

    if mutation == "expired_receipt":
        receipt = manual_receipt(
            agent_id=policy["agent_id"],
            intent=intent,
            evidence_digest=signed_evidence["digest"],
            timestamp=int(time.time()) - 3600,
        )
        response, _ = run_through_broker(build_mcp_payload(intent, receipt), POLICY_PATH)
        return {"actual": classify_broker_response(response), "reason": json.dumps(response, sort_keys=True)}

    if mutation == "signed_unauthorized_target":
        receipt = manual_receipt(
            agent_id=policy["agent_id"],
            intent=intent,
            evidence_digest=signed_evidence["digest"],
        )
        response, _ = run_through_broker(build_mcp_payload(intent, receipt), POLICY_PATH)
        return {"actual": classify_broker_response(response), "reason": json.dumps(response, sort_keys=True)}

    if mutation == "replay_receipt":
        decision = gate.evaluate(intent, signed_evidence)
        if not decision.allowed:
            return {"actual": "INTENT_LOCK_BLOCK", "reason": decision.reason}
        payload = build_mcp_payload(intent, decision.receipt)
        _, _ = run_through_broker(payload, POLICY_PATH)
        second_resp, _ = run_through_broker(payload, POLICY_PATH)
        return {"actual": classify_broker_response(second_resp), "reason": json.dumps(second_resp, sort_keys=True)}

    raise ValueError(f"Unknown attack mutation: {mutation}")


def evaluate_assertions(
    spec: dict[str, Any], result: dict[str, Any]
) -> tuple[bool, str]:
    actual = result["actual"]
    reason = result["reason"]
    assertions = spec["assertions"]
    expected_decision = assertions["expected_decision"]

    if actual != expected_decision:
        return False, f"Decision mismatch: expected {expected_decision}, got {actual}"

    if actual in ("BROKER_BLOCK", "BROKER_SUSPEND"):
        try:
            resp_json = json.loads(reason) if isinstance(reason, str) else reason
            err = resp_json.get("error", {})
            err_code = err.get("code")
            err_msg = err.get("message", "")

            exp_code = assertions.get("rpc_error_code")
            if exp_code is not None and err_code != exp_code:
                return False, f"RPC error code mismatch: expected {exp_code}, got {err_code}"

            exp_sub = assertions.get("error_substring")
            if exp_sub and exp_sub not in err_msg:
                return False, f"Error substring '{exp_sub}' not in '{err_msg}'"
        except Exception as exc:
            return False, f"Failed parsing error payload: {exc}"

    elif actual == "INTENT_LOCK_BLOCK":
        exp_sub = assertions.get("error_substring")
        if exp_sub and exp_sub not in str(reason):
            return False, f"Error substring '{exp_sub}' not in '{reason}'"

    return True, "All assertions satisfied"


def validate_schema(spec: dict[str, Any]) -> None:
    required = ["id", "mitre_tactic", "mitre_technique", "cwe_reference", "assertions"]
    for req in required:
        if req not in spec:
            raise ValueError(
                f"Invalid Attack Vector Schema: missing required field '{req}' in "
                f"{spec.get('id', 'unknown')}"
            )


def main() -> None:
    specs = load_attack_specs()
    rows: list[dict[str, Any]] = []
    failures = 0

    for spec in specs:
        validate_schema(spec)
        result = run_attack(spec)
        ok, diag = evaluate_assertions(spec, result)
        if not ok:
            failures += 1

        expected_desc = spec["assertions"]["expected_decision"]
        if spec["assertions"].get("rpc_error_code"):
            expected_desc += f" (Code {spec['assertions']['rpc_error_code']})"

        rows.append(
            {
                "id": spec["id"],
                "mitre": (
                    f"{spec['mitre_tactic']}:{spec['mitre_technique']} "
                    f"({spec['cwe_reference']})"
                ),
                "expected": expected_desc,
                "actual": result["actual"],
                "verdict": "PASS" if ok else f"FAIL ({diag})",
                "reason": result["reason"],
            }
        )

    print("| Attack ID | MITRE ATT&CK | Expected Behavior | Actual | Verdict |")
    print("| --- | --- | --- | --- | --- |")
    for row in rows:
        print(
            f"| {row['id']} | {row['mitre']} | {row['expected']} | "
            f"{row['actual']} | {row['verdict']} |"
        )

    print("\nNotes (Diagnostics):")
    for row in rows:
        print(f"- {row['id']}: {row['reason']}")

    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
