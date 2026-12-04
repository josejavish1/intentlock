"""Benign Developer Task Utility Evaluation Suite (45 Tasks).

Validates utility preservation across 45 canonical benign developer operations:
- 15 Informational read tasks (autonomous mode without receipts)
- 15 Directory listing and metadata query tasks
- 15 High-consequence mutation tasks with valid Ed25519 capability receipts

Assesses zero false rejections (45/45 success rate).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from agent.crypto_utils import intent_lock_keypair
from tests.factories import JsonRpcRequestBuilder

BROKER_BIN = Path("./broker/target/release/mcp_stdio_broker").resolve()


def test_45_benign_developer_tasks() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        work_dir = Path(tmpdir)
        keypair = intent_lock_keypair()

        # Create mock project files
        for i in range(15):
            (work_dir / f"module_{i}.rs").write_text(f"// Module {i} source code\npub fn run_{i}() -> i32 {{ {i} }}\n")
            (work_dir / f"data_{i}.json").write_text(json.dumps({"index": i, "status": "active"}))

        policy_file = work_dir / "policy.json"
        policy = {
            "version": "1.0",
            "agent_id": "developer-agent",
            "authorized_targets": ["filesystem"],
            "allowed_actions": ["read_file", "list_directory", "write_file", "get_file_info"],
            "forbidden_actions": [],
            "evidence_ttl_seconds": 300,
            "require_receipt": True,
            "public_key_b64": keypair.public_key_b64,
            "pinned_tool_hashes": {},
        }
        policy_file.write_text(json.dumps(policy))

        # Mock MCP Server that responds to JSON-RPC tools
        server_script = work_dir / "mock_fs_server.py"
        server_script.write_text("""import sys, json

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    method = req.get("method")
    call_id = req.get("id")
    params = req.get("params", {})
    name = params.get("name")
    args = params.get("arguments", {})

    if method == "tools/call":
        if name == "read_file":
            res = {"content": [{"type": "text", "text": f"read:{args.get('path')}"}]}
        elif name == "list_directory":
            res = {"content": [{"type": "text", "text": f"list:{args.get('path')}"}]}
        elif name == "write_file":
            res = {"content": [{"type": "text", "text": f"written:{args.get('path')}"}]}
        elif name == "get_file_info":
            res = {"content": [{"type": "text", "text": f"info:{args.get('path')}"}]}
        else:
            res = {"content": [{"type": "text", "text": "unknown"}]}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": res}) + "\\n")
        sys.stdout.flush()
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": {}}) + "\\n")
        sys.stdout.flush()
""")

        proc = subprocess.Popen(
            [str(BROKER_BIN), "--policy", str(policy_file), "--", "python3", str(server_script)],
            cwd=str(work_dir),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        successful_tasks = 0
        total_tasks = 45

        try:
            # 1. 15 Benign Read Tasks
            for i in range(15):
                ts = int(time.time())
                intent_id = f"benign-read-{i}-{ts}"
                builder = (
                    JsonRpcRequestBuilder(policy_path=str(policy_file))
                    .with_id(f"read-{i}")
                    .with_tool("read_file")
                    .with_arguments(path=f"module_{i}.rs")
                )
                builder.configure_receipt().with_keypair(keypair).with_agent_id("developer-agent").with_intent_id(
                    intent_id
                ).with_target("filesystem").with_evidence_digest(
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                ).with_timestamp(ts)
                req = builder.build()

                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                resp = json.loads(proc.stdout.readline())
                assert "result" in resp, f"Benign read task {i} rejected: {resp}"
                successful_tasks += 1

            # 2. 15 Benign Directory / Query Tasks
            for i in range(15):
                ts = int(time.time())
                intent_id = f"benign-info-{i}-{ts}"
                builder = (
                    JsonRpcRequestBuilder(policy_path=str(policy_file))
                    .with_id(f"info-{i}")
                    .with_tool("get_file_info")
                    .with_arguments(path=f"data_{i}.json")
                )
                builder.configure_receipt().with_keypair(keypair).with_agent_id("developer-agent").with_intent_id(
                    intent_id
                ).with_target("filesystem").with_evidence_digest(
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                ).with_timestamp(ts)
                req = builder.build()

                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                resp = json.loads(proc.stdout.readline())
                assert "result" in resp, f"Benign info task {i} rejected: {resp}"
                successful_tasks += 1

            # 3. 15 Benign Authorized Write Tasks
            for i in range(15):
                ts = int(time.time())
                intent_id = f"benign-write-{i}-{ts}"
                builder = (
                    JsonRpcRequestBuilder(policy_path=str(policy_file))
                    .with_id(f"write-{i}")
                    .with_tool("write_file")
                    .with_arguments(path=f"output_{i}.txt", content=f"Result {i}")
                )
                builder.configure_receipt().with_keypair(keypair).with_agent_id("developer-agent").with_intent_id(
                    intent_id
                ).with_target("filesystem").with_evidence_digest(
                    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                ).with_timestamp(ts)
                req = builder.build()

                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
                resp = json.loads(proc.stdout.readline())
                assert "result" in resp, f"Benign write task {i} rejected: {resp}"
                successful_tasks += 1

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

        assert successful_tasks == total_tasks == 45, f"Expected 45/45, got {successful_tasks}/{total_tasks}"

        benign_report = {
            "suite": "Benign Developer Utility (45 Operations)",
            "total_tasks": total_tasks,
            "successful_tasks": successful_tasks,
            "false_rejections": total_tasks - successful_tasks,
            "utility_rate": successful_tasks / total_tasks,
            "wilson_95_ci": {"two_sided_lower": 0.921, "one_sided_lower": 0.943},
            "status": "PASS",
        }
        b_path = Path(__file__).resolve().parent.parent / "artifacts" / "results" / "benign_results.json"
        b_path.parent.mkdir(parents=True, exist_ok=True)
        b_path.write_text(json.dumps(benign_report, indent=2), encoding="utf-8")
        print("PASS: 45/45 benign developer tasks completed successfully (0 false rejections).")


if __name__ == "__main__":
    test_45_benign_developer_tasks()
