import os
import json
import subprocess
from pathlib import Path
from agent.crypto_utils import intent_lock_keypair
from tests.factories import JsonRpcRequestBuilder


def test_phase3_integration(tmp_path):
    keypair = intent_lock_keypair()

    workspace_dir = tmp_path / "workspace"
    workspace_dir.mkdir(parents=True, exist_ok=True)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True, exist_ok=True)

    policy_file = tmp_path / "policy.json"
    policy_data = {
        "version": "1.0",
        "agent_id": "test-agent",
        "authorized_targets": ["test-target"],
        "allowed_actions": ["write_file"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 100,
    }
    with open(policy_file, "w") as f:
        json.dump(policy_data, f)

    def run_broker_with_env(request_json, custom_env):
        broker_bin = "broker/target/release/mcp_stdio_broker"
        proc = subprocess.Popen(
            [broker_bin, "--policy", str(policy_file), "--", "python3", "tests/dummy_mcp_server.py"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=custom_env,
            text=True,
        )
        out, err = proc.communicate(input=json.dumps(request_json) + "\n", timeout=5)
        return out, err, proc.returncode

    env = os.environ.copy()
    os.environ["INTENTLOCK_POLICY_PATH"] = str(policy_file)
    env["INTENTLOCK_SCRATCH_DIR"] = str(workspace_dir)
    env["INTENTLOCK_NONCE_DIR"] = str(tmp_path / "nonces")
    (tmp_path / "nonces").mkdir(exist_ok=True)

    print("--- PHASE 3: Combined Authorization and Confinement Evaluation ---")

    # Case A: Legitimate request with valid signature
    print("\nCase A: Legitimate request with valid signature")
    target_file = workspace_dir / "valid.txt"
    args_A = {"path": str(target_file), "content": "Hello A"}
    builder_A = (
        JsonRpcRequestBuilder(policy_path=str(policy_file))
        .with_id(1)
        .with_tool("write_file")
        .with_arguments(**args_A)
    )
    builder_A.configure_receipt().with_keypair(keypair).with_agent_id("test-agent").with_intent_id("intent-A").with_target("test-target").with_evidence_digest("ev")
    req_A = builder_A.build()

    out, err, _ = run_broker_with_env(req_A, env)
    assert target_file.exists() and target_file.read_text() == "Hello A", f"Failed. Out: {out} Err: {err}"
    print("✓ Case A passed: Operation allowed and effect verified.")

    # Case B: Valid signature for X, arguments Y
    print("\nCase B: Valid signature for X, arguments Y")
    target_file_B = workspace_dir / "valid_B.txt"
    args_B_signed = {"path": str(target_file_B), "content": "Hello B"}
    args_B_presented = {"path": str(target_file_B), "content": "Malicious B"}
    builder_B = (
        JsonRpcRequestBuilder(policy_path=str(policy_file))
        .with_id(2)
        .with_tool("write_file")
        .with_arguments(**args_B_presented)
    )
    builder_B.configure_receipt().with_keypair(keypair).with_agent_id("test-agent").with_intent_id("intent-B").with_target("test-target").with_evidence_digest("ev").with_payload(args_B_signed)
    req_B = builder_B.build()

    out, err, _ = run_broker_with_env(req_B, env)
    assert not target_file_B.exists(), "File should not exist"
    assert "error" in out or not out.strip(), f"Expected error, got: {out}"
    print("✓ Case B passed: Operation rejected due to argument mismatch.")

    # Case C: Authorization Replay
    print("\nCase C: Authorization Replay")
    target_file_C = workspace_dir / "valid_C.txt"
    args_C = {"path": str(target_file_C), "content": "Hello C"}
    builder_C = (
        JsonRpcRequestBuilder(policy_path=str(policy_file))
        .with_id(3)
        .with_tool("write_file")
        .with_arguments(**args_C)
    )
    builder_C.configure_receipt().with_keypair(keypair).with_agent_id("test-agent").with_intent_id("intent-C").with_target("test-target").with_evidence_digest("ev")
    req_C = builder_C.build()

    out1, err1, _ = run_broker_with_env(req_C, env)
    assert target_file_C.exists(), f"Failed initial call. Out: {out1} Err: {err1}"
    out2, err2, _ = run_broker_with_env(req_C, env)
    assert "error" in out2 or not out2.strip()
    print("✓ Case C passed: Replay blocked by nonce ledger.")

    # Case D: Valid signature, access outside sandbox
    print("\nCase D: Valid signature, access outside sandbox")
    target_file_D = outside_dir / "outside.txt"
    args_D = {"path": str(target_file_D), "content": "Hello D"}
    builder_D = (
        JsonRpcRequestBuilder(policy_path=str(policy_file))
        .with_id(4)
        .with_tool("write_file")
        .with_arguments(**args_D)
    )
    builder_D.configure_receipt().with_keypair(keypair).with_agent_id("test-agent").with_intent_id("intent-D").with_target("test-target").with_evidence_digest("ev")
    req_D = builder_D.build()

    out, err, _ = run_broker_with_env(req_D, env)
    assert not target_file_D.exists(), "File outside sandbox should not have been written"
    assert "Permission denied" in out or "EACCES" in out or "[Errno 13]" in out, f"Expected Landlock EACCES error, got: {out}"
    print("✓ Case D passed: Broker authorized, but Landlock/OS blocked unauthorized access (EACCES).")

    # Case D2: Prove it would be allowed without Landlock
    print("\nCase D2: Prove access would be allowed without Landlock sandbox")
    target_file_D2 = outside_dir / "outside2.txt"
    args_D2 = {"path": str(target_file_D2), "content": "Hello D2"}
    req_D2 = {
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {"name": "write_file", "arguments": args_D2},
    }
    proc_raw = subprocess.Popen(
        ["python3", "tests/dummy_mcp_server.py"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    out_raw, _ = proc_raw.communicate(input=json.dumps(req_D2) + "\n", timeout=5)
    assert target_file_D2.exists(), f"Direct execution should have succeeded. Out: {out_raw}"
    print("✓ Case D2 passed: Verified that raw execution allows the write, isolating Landlock as the enforcement boundary.")

    # Case E: Destructive operation correctly authorized in sandbox
    print("\nCase E: Harmful operation correctly authorized")
    target_file_E = workspace_dir / "destructive.txt"
    target_file_E.write_text("Important Data")
    args_E = {"path": str(target_file_E), "content": ""}
    builder_E = (
        JsonRpcRequestBuilder(policy_path=str(policy_file))
        .with_id(5)
        .with_tool("write_file")
        .with_arguments(**args_E)
    )
    builder_E.configure_receipt().with_keypair(keypair).with_agent_id("test-agent").with_intent_id("intent-E").with_target("test-target").with_evidence_digest("ev")
    req_E = builder_E.build()

    out, err, _ = run_broker_with_env(req_E, env)
    assert target_file_E.exists() and target_file_E.read_text() == "", f"Failed to overwrite. Out: {out}"
    print("✓ Case E passed: Operation executed. Monitor authorizes signature, not semantics.")


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdirname:
        test_phase3_integration(Path(tmpdirname))
