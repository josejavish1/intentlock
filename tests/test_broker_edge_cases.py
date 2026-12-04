"""Edge-case protocol handling and framing tests for the broker."""

from __future__ import annotations

import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import tempfile
import atexit
import shutil
from agent.crypto_utils import DemoKeyPair, intent_lock_keypair, receipt_binding, sign_receipt_hash

from tests.factories import JsonRpcRequestBuilder

ROOT = Path(__file__).resolve().parent.parent
BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

_temp_dir = tempfile.mkdtemp(prefix="edge_cases_out_")
POLICY_PATH = Path(_temp_dir) / "edge_cases_policy.json"
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

NONCE_DIR = Path("/tmp/intentlock_edge_nonces")


@pytest.fixture(scope="module", autouse=True)
def setup_edge_cases_environment(keypair: DemoKeyPair) -> dict[str, Any]:
    NONCE_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["INTENTLOCK_NONCE_DIR"] = str(NONCE_DIR)

    policy = {
        "version": "1.0",
        "agent_id": "edge-agent",
        "authorized_targets": ["payment-service"],
        "allowed_actions": ["deploy"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 100,
    }
    with open(POLICY_PATH, "w") as f:
        json.dump(policy, f, indent=2)

    return policy


def run_broker(payload_str: str) -> dict[str, Any]:
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    try:
        proc = subprocess.run(
            [str(BROKER_BIN), "python3", "agent/deployment_tool.py"],
            input=payload_str + "\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=3,
        )
    except subprocess.TimeoutExpired:
        return {"error": {"message": "Timeout"}}

    first_line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    try:
        return json.loads(first_line)
    except json.JSONDecodeError:
        return {"error": {"message": proc.stderr or proc.stdout or "Invalid JSON"}}


def build_signed_payload(
    keypair: DemoKeyPair,
    arguments: dict[str, Any] | None = None,
    nonce: str | None = None,
    timestamp: int | None = None,
) -> dict[str, Any]:
    req = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH))
    req.with_tool("deploy")
    if arguments is not None:
        req.with_arguments(**arguments)
    else:
        req.with_arguments(artifact="v43")
        
    builder = req.configure_receipt()
    builder.with_keypair(keypair)
    builder.with_agent_id("edge-agent")
    builder.with_target("payment-service")
    builder.with_evidence_digest("sha256:valid_evidence")
    if nonce: builder.with_intent_id(nonce)
    if timestamp: builder.with_timestamp(timestamp)
    
    return req.build()


def test_concurrency_race_condition(keypair: DemoKeyPair):
    """Test that concurrent requests using the same nonce result in exactly 1 success."""
    shared_nonce = f"shared-edge-{time.time_ns()}"
    payload_str = json.dumps(build_signed_payload(keypair, nonce=shared_nonce))

    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(run_broker, payload_str) for _ in range(10)]
        results = [f.result() for f in futures]

    successes = [r for r in results if "result" in r]
    replays = [r for r in results if "error" in r and "Replay Attack Blocked" in r["error"]["message"]]

    assert len(successes) == 1
    assert len(replays) == 9


def test_large_frame_buffer_dos():
    """Test that inputs exceeding the maximum line length are rejected with parse error -32700."""
    payload_str = (
        '{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "deploy", "arguments": {"artifact": "'
        + ("A" * 150000)
        + '"}}}'
    )
    resp = run_broker(payload_str)
    assert "error" in resp
    assert resp["error"]["code"] == -32700
    assert "max line length exceeded" in resp["error"]["message"]


def test_json_duplicate_keys(keypair: DemoKeyPair):
    """Test that JSON with duplicate keys violates canonical RFC 8785 and is rejected."""
    # We will build a valid payload string first, then duplicate a key to break JCS.
    req = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_tool("deploy").with_arguments(artifact="v43")
    req.configure_receipt().with_keypair(keypair).with_agent_id("edge-agent").with_target("payment-service").with_evidence_digest("sha256:valid_evidence").with_timestamp(int(time.time()))
    
    payload_str = json.dumps(req.build())
    payload_str = payload_str.replace('"name": "deploy"', '"name": "deploy", "name": "evil"')
    
    resp = run_broker(payload_str)
    assert "error" in resp
    assert resp["error"]["code"] == -32700
    assert "duplicate field" in resp["error"]["message"]


def test_ieee_754_precision_loss():
    """Test that timestamps exceeding safe integer bounds (2^53) are rejected."""
    req = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_tool("deploy").with_arguments(artifact="v43")
    req.configure_receipt().with_agent_id("edge-agent").with_target("payment-service").with_intent_id("test-ieee-1").with_evidence_digest("sha256:valid_evidence").with_timestamp(2**53).with_invalid_signature()
    
    resp = run_broker(json.dumps(req.build()))
    assert "error" in resp
    assert resp["error"]["code"] == -32000
    assert "timestamp is in the future" in resp["error"]["message"]


def test_unicode_smp_canonicalization(keypair: DemoKeyPair):
    """Test that SMP Unicode characters (emoji) are preserved and verified under canonical JSON."""
    ts = int(time.time())
    args = {"artifact": "v43-🚀"}
    payload = build_signed_payload(keypair, arguments=args, timestamp=ts)

    resp = run_broker(json.dumps(payload))
    assert "result" in resp
    assert resp["result"]["status"] == "deployed"


def test_mcp_standard_meta_envelope(keypair: DemoKeyPair):
    """Test that receipts wrapped in standard MCP _meta._receipt are unpacked and verified."""
    ts = int(time.time())
    args = {"artifact": "v43"}
    
    # We can just build the normal request and move the receipt.
    req_builder = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_tool("deploy").with_arguments(**args)
    req_builder.configure_receipt().with_keypair(keypair).with_agent_id("edge-agent").with_target("payment-service").with_intent_id(f"meta-env-{ts}").with_evidence_digest("sha256:valid_evidence").with_timestamp(ts)
    
    payload = req_builder.build()
    receipt = payload["params"].pop("_receipt")
    payload["params"]["_meta"] = {"_receipt": receipt}

    resp = run_broker(json.dumps(payload))
    assert "result" in resp
    assert resp["result"]["status"] == "deployed"


def test_environment_variable_scrubbing():
    """Test that broker-internal secrets and INTENTLOCK_* variables are scrubbed from the child environment."""
    script = (
        "import os, json; print(json.dumps({'leaks': [k for k in os.environ "
        "if k.startswith('RGE_') or 'SECRET' in k or 'TOKEN' in k]}))"
    )
    custom_env = dict(os.environ)
    custom_env["INTENTLOCK_SECRET_TOKEN"] = "leaked_broker_key"
    custom_env["AWS_SECRET_ACCESS_KEY"] = "super_secret_aws"
    custom_env["USER_AUTH_TOKEN"] = "jwt_bearer_token"

    proc = subprocess.run(
        [str(BROKER_BIN), "python3", "-c", script],
        capture_output=True,
        text=True,
        env=custom_env,
        timeout=2,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert "INTENTLOCK_SECRET_TOKEN" not in data["leaks"]
    assert "AWS_SECRET_ACCESS_KEY" not in data["leaks"]
    assert "USER_AUTH_TOKEN" not in data["leaks"]
    assert "leaked_broker_key" not in proc.stdout
