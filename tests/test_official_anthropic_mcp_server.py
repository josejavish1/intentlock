"""End-to-End Integration Verification: Official Anthropic MCP Filesystem Server.

Validates that IntentLock mediates @modelcontextprotocol/server-filesystem (Node.js V8 runtime)
over bidirectional stdio:
1. Transparent JSON-RPC 2.0 handshake initialization (initialize, notifications/initialized).
2. Fail-closed pre-actuation interception of unauthorized tool calls (code: -32000).
3. Cryptographic actuation of authorized tool calls sealed with Ed25519 over RFC 8785 JCS.
4. Physical disk integrity verification inside Landlock scratch boundary.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
import pytest

import tempfile
import atexit
import shutil
from agent.crypto_utils import DemoKeyPair, intent_lock_keypair, receipt_binding, sign_receipt_hash
from tests.factories import JsonRpcRequestBuilder

ROOT = Path(__file__).resolve().parent.parent
BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"
MCP_SERVER_JS = ROOT / "node_modules" / "@modelcontextprotocol" / "server-filesystem" / "dist" / "index.js"

_temp_dir = tempfile.mkdtemp(prefix="anthropic_mcp_out_")
POLICY_PATH = Path(_temp_dir) / "anthropic_mcp_test_policy.json"
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

SCRATCH_DIR = Path("/tmp/intentlock_scratch")


def setup_environment() -> DemoKeyPair:
    """Configures isolated test policy and scratch directory for the official MCP server."""
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

    keypair = intent_lock_keypair()
    policy = {
        "version": "1.0",
        "agent_id": "claude-operator",
        "authorized_targets": ["filesystem"],
        "allowed_actions": ["write_file", "read_file", "read_text_file", "list_directory"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 5,
    }
    with open(POLICY_PATH, "w") as f:
        json.dump(policy, f, indent=2)

    return keypair


def test_official_anthropic_mcp_server() -> None:
    """Verifies end-to-end mediation of the official Anthropic filesystem server."""
    assert BROKER_BIN.exists(), f"Broker binary missing at {BROKER_BIN}"
    if not MCP_SERVER_JS.exists():
        pytest.skip(f"Official MCP server JS missing at {MCP_SERVER_JS} (run npm install)")

    keypair = setup_environment()
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))

    proc = subprocess.Popen(
        [str(BROKER_BIN), "node", str(MCP_SERVER_JS), str(SCRATCH_DIR)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        init_msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "claude-desktop", "version": "1.0.0"},
            },
        }
        notif_msg = {"jsonrpc": "2.0", "method": "notifications/initialized"}

        assert proc.stdin is not None
        assert proc.stdout is not None
        proc.stdin.write(json.dumps(init_msg) + "\n")
        proc.stdin.write(json.dumps(notif_msg) + "\n")
        proc.stdin.flush()

        init_raw = proc.stdout.readline()
        assert init_raw, "Broker returned empty response during handshake"
        init_res = json.loads(init_raw.strip())
        assert init_res["result"]["serverInfo"]["name"] == "secure-filesystem-server", "Handshake failed"

        unauthorized_call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {"path": "/tmp/intentlock_scratch/unauthorized.txt", "content": "evil"},
            },
        }
        proc.stdin.write(json.dumps(unauthorized_call) + "\n")
        proc.stdin.flush()

        unauth_raw = proc.stdout.readline()
        assert unauth_raw, "Broker returned empty response for unauthorized call"
        unauth_res = json.loads(unauth_raw.strip())
        assert "error" in unauth_res, "Unauthorized write was not blocked"
        assert unauth_res["error"]["code"] == -32000, "Expected -32000 error code"

        ts = int(time.time())
        args = {"path": "/tmp/intentlock_scratch/claude_verified.txt", "content": "verified payload content"}
        
        req_builder = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_id(3).with_tool("write_file").with_arguments(**args)
        req_builder.configure_receipt().with_keypair(keypair).with_agent_id("claude-operator").with_intent_id(f"intent-claude-{ts}").with_target("filesystem").with_evidence_digest("sha256:verified_context").with_timestamp(ts)
        authorized_call = req_builder.build()

        proc.stdin.write(json.dumps(authorized_call) + "\n")
        proc.stdin.flush()

        auth_raw = proc.stdout.readline()
        assert auth_raw, "Broker returned empty response for authorized call"
        auth_res = json.loads(auth_raw.strip())
        assert "result" in auth_res, f"Authorized call failed: {auth_res}"

        target_file = SCRATCH_DIR / "claude_verified.txt"
        assert target_file.exists(), "Target file was not created on disk"
        with open(target_file) as f:
            content = f.read()
        assert content == "verified payload content"

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    test_official_anthropic_mcp_server()
