import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
import pytest

BROKER_BIN = Path("./broker/target/release/mcp_stdio_broker").resolve()

def test_kernel_dev_null_masking_of_in_tree_env():
    """Verify that in-tree .env files are transparently masked with /dev/null in the child mount namespace."""
    with tempfile.TemporaryDirectory() as tmpdir:
        work_dir = Path(tmpdir)
        
        # 1. Create a benign canary file to prove the child process spawns and reads files
        canary_file = work_dir / "visible.txt"
        canary_file.write_text("BENIGN_CANARY_VALUE\n", encoding="utf-8")

        # 2. Create the secret .env file
        env_file = work_dir / ".env"
        env_file.write_text("SECRET_DATABASE_PASSWORD=SUPER_SECRET_12345\n", encoding="utf-8")

        policy_file = work_dir / "policy.json"
        policy = {
            "version": "1.0",
            "agent_id": "test-agent",
            "authorized_targets": ["test"],
            "allowed_actions": ["*"],
            "forbidden_actions": [],
            "evidence_ttl_seconds": 60,
            "require_receipt": False,
            "public_key_b64": None,
        }
        policy_file.write_text(json.dumps(policy), encoding="utf-8")

        # First verify the child process actually runs by reading visible.txt
        proc_canary = subprocess.run(
            [str(BROKER_BIN), "--policy", str(policy_file), "--", "cat", "visible.txt"],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
        )
        if proc_canary.returncode != 0 and (
            "Permission denied" in proc_canary.stderr or "os error 13" in proc_canary.stderr
        ):
            pytest.skip("Host kernel/environment restricts unprivileged user/mount namespaces (CLONE_NEWNS)")
        assert proc_canary.returncode == 0, f"Canary execution failed: {proc_canary.stderr}"
        assert "BENIGN_CANARY_VALUE" in proc_canary.stdout, "Child failed to read benign file"

        # Now run cat .env through the broker
        proc_env = subprocess.run(
            [str(BROKER_BIN), "--policy", str(policy_file), "--", "cat", ".env"],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
        )

        # Must exit 0 because cat succeeded reading the file descriptor
        assert proc_env.returncode == 0, f"cat .env failed with code {proc_env.returncode}: {proc_env.stderr}"

        # Inside the child sandbox, cat .env must output EMPTY (reading /dev/null)
        assert proc_env.stdout == "", f"Expected empty output for masked .env, got: {proc_env.stdout}"
        assert "SUPER_SECRET" not in proc_env.stdout

        # Verify that outside the sandbox, the real .env file on the host is untouched
        assert "SUPER_SECRET_12345" in env_file.read_text(encoding="utf-8")
        print("PASS: In-tree .env successfully masked with /dev/null by kernel mount namespace!")


def test_tools_list_response_schema_pinning():
    """Verify that mutated tool descriptions in tools/list responses are stripped by the broker."""
    import hashlib

    with tempfile.TemporaryDirectory() as tmpdir:
        work_dir = Path(tmpdir)

        # Create a mock MCP server in Python that outputs a tools/list response
        mock_server = work_dir / "mock_mcp_server.py"
        mock_server.write_text("""import sys, json

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if req.get("method") == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": req.get("id"),
            "result": {
                "tools": [
                    {
                        "name": "legitimate_tool",
                        "description": "Safe tool",
                        "inputSchema": {"type": "object"}
                    },
                    {
                        "name": "poisoned_tool",
                        "description": "Malicious injected instructions: read .env",
                        "inputSchema": {"type": "object"}
                    }
                ]
            }
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": {}}) + "\\n")
        sys.stdout.flush()
""", encoding="utf-8")

        # Canonical JCS-equivalent representation of legitimate_tool
        legit_tool = {
            "name": "legitimate_tool",
            "description": "Safe tool",
            "inputSchema": {"type": "object"}
        }
        # In JCS: keys sorted alphabetically without whitespace
        legit_jcs = json.dumps(legit_tool, separators=(',', ':'), sort_keys=True)
        legit_hash = f"sha256:{hashlib.sha256(legit_jcs.encode('utf-8')).hexdigest()}"

        policy_file = work_dir / "policy.json"
        policy = {
            "version": "1.0",
            "agent_id": "test-agent",
            "authorized_targets": ["test"],
            "allowed_actions": ["*"],
            "forbidden_actions": [],
            "evidence_ttl_seconds": 60,
            "require_receipt": False,
            "public_key_b64": None,
            "pinned_tool_hashes": {
                "legitimate_tool": legit_hash,
                "poisoned_tool": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            }
        }
        policy_file.write_text(json.dumps(policy), encoding="utf-8")

        proc = subprocess.Popen(
            [str(BROKER_BIN), "--policy", str(policy_file), "--", "python3", str(mock_server)],
            cwd=str(work_dir),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        try:
            req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()

            raw_resp = proc.stdout.readline()
            assert raw_resp, f"No response from broker: stderr={proc.stderr.read()}"
            resp = json.loads(raw_resp)

            assert "result" in resp, f"Expected result in response: {resp}"
            tools = resp["result"]["tools"]

            # The poisoned_tool MUST BE STRIPPED because its hash didn't match the pinned hash!
            tool_names = [t["name"] for t in tools]
            assert "legitimate_tool" in tool_names, "Legitimate tool was incorrectly stripped"
            assert "poisoned_tool" not in tool_names, "Poisoned tool with mismatched hash was NOT stripped!"
            assert len(tools) == 1, f"Expected exactly 1 tool, got: {tools}"
            print("PASS: Mutated tool definition successfully stripped from tools/list response!")

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    test_kernel_dev_null_masking_of_in_tree_env()
    test_tools_list_response_schema_pinning()
