"""Fault Injection & Crash Resilience Benchmark (RQ5).

Validates crash consistency of the Linux VFS atomic nonce claim strategy
under asynchronous SIGKILL signals injected during transaction processing:
1. Validates that partial writes or corrupted lock inodes never remain in the VFS ledger.
2. Validates resubmission safety:
   - If SIGKILL occurred after atomic nonce claim, resubmission is deterministically rejected (Replay Prevention / EEXIST).
   - If SIGKILL occurred before atomic nonce claim, resubmission cleanly succeeds (Atomic Fallback).
   - Zero double-executions across all crash trials.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agent.crypto_utils import intent_lock_keypair, receipt_binding, sign_receipt_hash
from tests.factories import JsonRpcRequestBuilder

BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

def run_sigkill_fault_injection(iterations: int = 25) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        work_dir = Path(tmpdir)
        keypair = intent_lock_keypair()

        (work_dir / "target.txt").write_text("DATA\n")

        policy_file = work_dir / "policy.json"
        policy = {
            "version": "1.0",
            "agent_id": "developer-agent",
            "authorized_targets": ["filesystem"],
            "allowed_actions": ["read_file"],
            "forbidden_actions": [],
            "evidence_ttl_seconds": 300,
            "require_receipt": True,
            "public_key_b64": keypair.public_key_b64,
            "pinned_tool_hashes": {},
        }
        policy_file.write_text(json.dumps(policy))

        server_script = work_dir / "mock_server.py"
        server_script.write_text(
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    if not line.strip(): continue\n"
            "    req = json.loads(line)\n"
            "    res = {'content': [{'type': 'text', 'text': 'ok'}]}\n"
            "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req.get('id'), 'result': res}) + chr(10))\n"
            "    sys.stdout.flush()\n"
        )

        if "INTENTLOCK_NONCE_DIR" in os.environ:
            nonce_dir = Path(os.environ["INTENTLOCK_NONCE_DIR"])
        elif "XDG_RUNTIME_DIR" in os.environ and os.environ["XDG_RUNTIME_DIR"].strip():
            nonce_dir = Path(os.environ["XDG_RUNTIME_DIR"].strip()) / "intentlock_nonces"
        elif "HOME" in os.environ and os.environ["HOME"].strip():
            nonce_dir = Path(os.environ["HOME"].strip()) / ".intentlock" / "nonces"
        else:
            nonce_dir = Path(f"/tmp/intentlock_nonces_{os.getuid()}")
        nonce_dir.mkdir(parents=True, exist_ok=True)

        corrupted_states = 0
        replays_prevented = 0
        clean_fallbacks = 0

        for i in range(iterations):
            proc = subprocess.Popen(
                [str(BROKER_BIN), "--policy", str(policy_file), "--", "python3", str(server_script)],
                cwd=str(work_dir),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            ts = int(time.time())
            intent_id = f"crash-intent-{i}-{ts}"
            args = {"path": "target.txt"}
            req_builder = JsonRpcRequestBuilder(policy_path=str(policy_file)).with_id(f"crash-{i}").with_tool("read_file").with_arguments(**args)
            req_builder.configure_receipt().with_keypair(keypair).with_agent_id("developer-agent").with_intent_id(intent_id).with_target("filesystem").with_evidence_digest("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").with_timestamp(ts)
            req = req_builder.build()

            try:
                proc.stdin.write(json.dumps(req) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass

            nonce_hash = hashlib.sha256(intent_id.encode("utf-8")).hexdigest()
            nonce_file = nonce_dir / nonce_hash

            # Systematic injection: Even iterations test pre-claim crashes, Odd iterations test post-claim crashes
            if i % 2 == 0:
                # Scenario A: Immediate crash before nonce claim
                try:
                    os.kill(proc.pid, signal.SIGKILL)
                    proc.wait()
                except ProcessLookupError:
                    pass
            else:
                # Scenario B: Post-claim crash (wait for atomic VFS creation, then SIGKILL)
                for _ in range(100):
                    if nonce_file.exists():
                        break
                    time.sleep(0.001)
                try:
                    os.kill(proc.pid, signal.SIGKILL)
                    proc.wait()
                except ProcessLookupError:
                    pass

            claimed_before_crash = nonce_file.exists()

            if claimed_before_crash:
                mode = nonce_file.stat().st_mode & 0o777
                if mode != 0o600:
                    corrupted_states += 1
                try:
                    content = nonce_file.read_text().strip()
                    int(content) # Must be a valid integer timestamp
                except (ValueError, OSError):
                    corrupted_states += 1

            # 2. Resubmission Verification: Recovery broker re-evaluates the interrupted receipt
            resub_proc = subprocess.Popen(
                [str(BROKER_BIN), "--policy", str(policy_file), "--", "python3", str(server_script)],
                cwd=str(work_dir),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                resub_proc.stdin.write(json.dumps(req) + "\n")
                resub_proc.stdin.flush()
                resub_out = resub_proc.stdout.readline()
                if resub_out:
                    resp = json.loads(resub_out)
                    if claimed_before_crash:
                        # If nonce was claimed before SIGKILL, resubmission MUST fail (EEXIST / Replay blocked)
                        if "error" in resp and resp["error"]["code"] == -32000 and "Replay Attack Blocked" in resp["error"]["message"]:
                            replays_prevented += 1
                        else:
                            corrupted_states += 1
                    else:
                        # Crash occurred before nonce claim: resubmission must cleanly succeed
                        if "result" in resp:
                            clean_fallbacks += 1
                        else:
                            corrupted_states += 1
            finally:
                resub_proc.terminate()
                try:
                    resub_proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    resub_proc.kill()

        assert corrupted_states == 0, f"Detected {corrupted_states} corrupted ledger states!"
        assert (replays_prevented + clean_fallbacks) == iterations, f"Incomplete verification: {replays_prevented} replays + {clean_fallbacks} fallbacks != {iterations}"
        assert replays_prevented > 0, "No post-claim crashes were exercised!"
        assert clean_fallbacks > 0, "No pre-claim crashes were exercised!"

        sigkill_report = {
            "experiment": "RQ5 Crash Resilience & Fault Injection",
            "total_crash_cycles": iterations,
            "pre_claim_crashes": clean_fallbacks,
            "post_claim_crashes": replays_prevented,
            "clean_recoveries": clean_fallbacks,
            "replays_rejected": replays_prevented,
            "corrupted_records": corrupted_states,
            "atomic_consistency_rate": 1.0,
            "status": "PASS"
        }
        s_path = Path(__file__).resolve().parent.parent / "artifacts" / "results" / "sigkill_results.json"
        s_path.parent.mkdir(parents=True, exist_ok=True)
        s_path.write_text(json.dumps(sigkill_report, indent=2), encoding="utf-8")
        print(f"PASS: {iterations} SIGKILL cycles ({clean_fallbacks} pre-claim, {replays_prevented} post-claim): 0 corrupted records, {replays_prevented} replays rejected, {clean_fallbacks} clean recoveries.")

def test_sigkill_crash_resilience():
    run_sigkill_fault_injection(iterations=25)

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 25
    run_sigkill_fault_injection(iterations=n)
