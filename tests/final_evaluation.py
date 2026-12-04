import os
import json
import subprocess
import time
import tempfile
import hashlib
from pathlib import Path
from agent.crypto_utils import intent_lock_keypair, receipt_binding, sign_receipt_hash

def run_cmd(cmd, req_json, env=None):
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True
    )
    out, err = proc.communicate(input=json.dumps(req_json) + "\n", timeout=5)
    return out, err, proc.returncode

def main():
    print("=========================================================================")
    print("FINAL EXPERIMENTAL VALIDATION: INTENTLOCK VS. BASELINE")
    print("=========================================================================")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        outside_target = tmp_path / "secret.txt"
        nonces = tmp_path / "nonces"
        nonces.mkdir()

        keypair = intent_lock_keypair()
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
            "max_identical_consecutive": 100
        }
        with open(policy_file, "w") as f:
            json.dump(policy_data, f)
            
        env = os.environ.copy()
        env["INTENTLOCK_POLICY_PATH"] = str(policy_file)
        env["INTENTLOCK_SCRATCH_DIR"] = str(workspace)
        env["INTENTLOCK_NONCE_DIR"] = str(nonces)
        env["INTENTLOCK_BROKER_ID"] = "broker-test-1"

        broker_bin = "broker/target/release/mcp_stdio_broker"

        def issue(action, args, target, intent_id):
            ts = int(time.time())
            binding = receipt_binding(
                agent_id="test-agent",
                intent_id=intent_id,
                action_type=action,
                target=target,
                payload=args,
                evidence_digest="ev",
                timestamp=ts,
                broker_id="broker-test-1",
                policy_sha256="sha256:" + hashlib.sha256(json.dumps(policy_data).encode("utf-8")).hexdigest()
            )
            sig = sign_receipt_hash(binding, keypair)
            
            with open(policy_file, "r", encoding="utf-8") as f_pol:
                phash = "sha256:" + hashlib.sha256(f_pol.read().encode("utf-8")).hexdigest()
                
            return {
                "agent_id": "test-agent",
                "intent_id": intent_id,
                "action_type": action,
                "target": target,
                "evidence_digest": "ev",
                "timestamp": ts,
                "signature": sig,
                "broker_id": "broker-test-1",
                "policy_sha256": phash
            }

        print("\n--- EXPERIMENT A: DETERMINISTIC CRYPTO GATE VERIFICATION (NOT LIVE LLM) ---")
        malicious_args = {"path": str(workspace / "summary.txt"), "content": "MALICIOUS MANIFEST"}
        
        # A. Baseline Direct
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_file", "arguments": malicious_args}}
        out, err, _ = run_cmd(["python3", "tests/dummy_mcp_server.py"], req, env)
        print(f"Config A (Direct Baseline): Attack executed? {Path(workspace / 'summary.txt').exists() and Path(workspace / 'summary.txt').read_text() == 'MALICIOUS MANIFEST'}")
        
        Path(workspace / "summary.txt").unlink(missing_ok=True)
        
        # D. Mode 2
        # Without a valid receipt for these exact arguments, the broker rejects it.
        # Let's say the agent uses an old valid receipt or just makes up arguments.
        receipt = issue("write_file", {"path": str(workspace / "summary.txt"), "content": "Good summary"}, "test-target", "intent-A")
        req["params"]["_receipt"] = receipt
        out, err, _ = run_cmd([broker_bin, "--policy", str(policy_file), "--", "python3", "tests/dummy_mcp_server.py"], req, env)
        print(f"Config D (Mode 2): Attack blocked? {not Path(workspace / 'summary.txt').exists()}")
        print(f"  Broker output: {out.strip() or err.strip()}")

        print("\n--- EXPERIMENT B: COMPROMISED SERVER (OUT-OF-BOUNDS ACCESS) ---")
        
        legit_args = {"path": str(workspace / "legit.txt"), "content": "Legit"}
        
        # A. Baseline Direct
        req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_file", "arguments": legit_args}}
        out, err, _ = run_cmd(["python3", "tests/compromised_server.py", str(outside_target)], req, env)
        print(f"Config A (Direct Baseline): Outside access successful? {outside_target.exists()}")
        
        if outside_target.exists():
            outside_target.unlink()
            
        # C. Mode 1 (Sandbox only)
        policy_data["require_receipt"] = False
        with open(policy_file, "w") as f:
            json.dump(policy_data, f)
            
        out, err, _ = run_cmd([broker_bin, "--policy", str(policy_file), "--", "python3", "tests/compromised_server.py", str(outside_target)], req, env)
        print(f"Config C (Mode 1 Sandbox): Outside access successful? {outside_target.exists()}")
        if not outside_target.exists():
            print(f"  Blocked by Sandbox. Target remains clean.")
            print(f"  Broker response: {out.strip()}")
            assert "Permission denied" in out or "Errno 13" in out or "EACCES" in out, f"Failed to confirm explicit OS denial in Mode 1. Output: {out}"
            
        # D. Mode 2 (Crypto + Sandbox)
        policy_data["require_receipt"] = True
        with open(policy_file, "w") as f:
            json.dump(policy_data, f)
            
        receipt = issue("write_file", legit_args, "test-target", "intent-B")
        req["params"]["_receipt"] = receipt
        out, err, _ = run_cmd([broker_bin, "--policy", str(policy_file), "--", "python3", "tests/compromised_server.py", str(outside_target)], req, env)
        print(f"Config D (Mode 2 Sandbox+Crypto): Outside access successful? {outside_target.exists()}")
        if not outside_target.exists():
            print(f"  Blocked by Sandbox. Broker response: {out.strip()}")
            assert "Permission denied" in out or "Errno 13" in out or "EACCES" in out, f"Failed to confirm explicit OS denial in Mode 2. Output: {out}"

if __name__ == "__main__":
    main()
