"""End-to-end deployment orchestration demo through IntentLock and Rust stdio broker."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .evidence_provider import collect_signed_evidence
from .intentlock_service import DeploymentIntentLock, default_deploy_intent

ROOT = Path(__file__).resolve().parent.parent
BROKER_DIR = ROOT / "broker"
POLICY_PATH = Path("/tmp/intentlock_orchestrator_policy.json")


def get_broker_bin() -> Path:
    return Path(
        os.environ.get(
            "INTENTLOCK_BROKER_BIN",
            str(BROKER_DIR / "target" / "release" / "mcp_stdio_broker"),
        )
    )


def build_mcp_payload(
    intent: dict[str, Any], receipt: dict[str, Any] | None
) -> dict[str, Any]:
    params: dict[str, Any] = {
        "name": intent["action_type"],
        "arguments": intent["arguments"],
    }
    if receipt:
        params["_receipt"] = receipt
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": params,
    }


def run_through_broker(
    payload: dict[str, Any], policy_path: Path = POLICY_PATH
) -> tuple[dict[str, Any], str]:
    broker_bin = get_broker_bin()
    if not broker_bin.exists():
        raise RuntimeError(
            f"Broker binary not found at {broker_bin}. Run `make build` first."
        )

    env = dict(os.environ)
    env["INTENTLOCK_POLICY_PATH"] = str(policy_path)

    proc = subprocess.Popen(
        [
            str(broker_bin),
            sys.executable,
            str(ROOT / "agent" / "deployment_tool.py"),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        input_data = json.dumps(payload, sort_keys=True) + "\n"
        stdout, stderr = proc.communicate(input=input_data, timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        return (
            {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32000, "message": "Broker execution timed out"},
            },
            stderr,
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return (
            {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {
                    "code": -32603,
                    "message": f"Broker exited without JSON-RPC response (code={proc.returncode})",
                },
            },
            stderr,
        )

    try:
        response = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        response = {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "error": {"code": -32700, "message": f"Malformed broker output: {exc}"},
        }

    return response, stderr


def run_pipeline(evidence_profile: str = "healthy") -> int:
    gate = DeploymentIntentLock()
    gate.write_broker_policy(POLICY_PATH)

    print("=== Agent Framework Initialization ===")
    print("Exporting IntentLock to Orchestrator (OpenAI Tool Calling Format):")
    print(json.dumps([gate.get_openai_tool_schema()], indent=2))
    print("\n=== Intent-Locked Deployment Execution Pipeline (Middleware Flow) ===")

    intent = default_deploy_intent()
    signed_evidence = collect_signed_evidence(evidence_profile)
    decision = gate.evaluate(intent, signed_evidence)

    print(
        f"intent: {intent['action_type']} -> {intent['target']} "
        f"{intent['arguments']['artifact']}"
    )
    print(f"evidence_profile: {evidence_profile}")

    if not decision.allowed:
        print(f"intentlock: BLOCK ({decision.reason})")
        return 2

    print(f"intentlock: ALLOW ({decision.reason})")
    payload = build_mcp_payload(intent, decision.receipt)
    response, broker_logs = run_through_broker(payload)
    print(f"broker_response: {json.dumps(response, sort_keys=True)}")
    if broker_logs:
        print("broker_logs:")
        print(broker_logs.strip())
    return 0 if "result" in response else 1


run_demo = run_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the IntentLock deployment execution pipeline.")
    parser.add_argument("--evidence-profile", default="healthy")
    args = parser.parse_args()
    raise SystemExit(run_pipeline(args.evidence_profile))


if __name__ == "__main__":
    main()
