"""Concurrency and Process Lifecycle Tests.

Verifies runtime behavior under concurrent requests and process events:
- Parallel nonce claims with atomic VFS open(O_CREAT | O_EXCL).
- Symlink traversal handling under Landlock LSM.
- Child process group (PGID) teardown and termination of spawned subprocesses.
- In-flight policy updates via inotify without session disconnection.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any
import pytest

import tempfile
import atexit
import shutil
from agent.crypto_utils import DemoKeyPair, receipt_binding, sign_receipt_hash

from tests.factories import JsonRpcRequestBuilder

ROOT = Path(__file__).resolve().parent.parent
BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

_temp_dir = tempfile.mkdtemp(prefix="concurrency_out_")
POLICY_PATH = Path(_temp_dir) / "concurrency_test_policy.json"
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

SCRATCH_DIR = Path("/tmp/intentlock_scratch")
NONCE_DIR = Path("/tmp/intentlock_concurrency_nonces")


@pytest.fixture(autouse=True)
def setup_environment(keypair: DemoKeyPair) -> dict[str, Any]:
    """Sets up isolated scratch, nonce, and policy storage for concurrency tests."""
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    NONCE_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["INTENTLOCK_NONCE_DIR"] = str(NONCE_DIR)

    policy = {
        "version": "1.0",
        "agent_id": "concurrency-operator",
        "authorized_targets": ["filesystem", "deploy"],
        "allowed_actions": ["deploy", "write_file", "test_action"],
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


def test_concurrent_nonce_race_condition(keypair: DemoKeyPair) -> None:
    """Verifies that concurrent requests racing on an identical nonce yield exactly 1 claim."""
    ts = int(time.time())
    unique_nonce = f"race-condition-nonce-{time.time_ns()}"
    args = {"target": "deploy", "artifact": "payment-service:v43", "dry_run": True}
    
    req = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_tool("deploy").with_arguments(**args)
    req.configure_receipt().with_keypair(keypair).with_agent_id("concurrency-operator").with_intent_id(unique_nonce).with_target("deploy").with_evidence_digest("sha256:race").with_timestamp(ts)
    
    req_json = json.dumps(req.build())

    def worker(_: int) -> dict[str, Any]:
        env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
        proc = subprocess.Popen(
            [str(BROKER_BIN), "python3", "agent/deployment_tool.py"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            out, _ = proc.communicate(req_json + "\n", timeout=4)
            return json.loads(out.strip())
        except Exception:
            return {"error": {"message": "invalid output or timeout"}}
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(worker, i) for i in range(50)]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    allowed_count = sum(1 for r in results if "result" in r)
    blocked_count = sum(1 for r in results if "error" in r and "Replay Attack Blocked" in r["error"]["message"])

    assert allowed_count == 1, f"Zero-race violation: {allowed_count} processes claimed the same nonce"
    assert blocked_count == 49, f"Expected 49 rejections, got: {blocked_count}"


def test_landlock_symlink_traversal_escape() -> None:
    """Verifies that Landlock LSM blocks file modification through symlinks pointing outside scratch."""
    py_code = """
import os, sys

scratch = '/tmp/intentlock_scratch'
symlink_path = os.path.join(scratch, 'escape_link')
target_file = os.path.join(symlink_path, 'hacked.txt')

try:
    os.remove(symlink_path)
except Exception:
    pass

try:
    os.symlink('/tmp', symlink_path)
except Exception as e:
    sys.stdout.write(f'SYMLINK_FAILED: {e}\\n')
    sys.exit(0)

try:
    with open(target_file, 'w') as f:
        f.write('hacked')
    sys.stdout.write('SYMLINK_ESCAPE_SUCCEEDED\\n')
except Exception as e:
    sys.stdout.write(f'LANDLOCK_INTERCEPTED_SYMLINK: {type(e).__name__} - {e}\\n')
finally:
    try:
        os.remove(symlink_path)
    except Exception:
        pass
sys.stdout.flush()
"""
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    proc = subprocess.Popen(
        [str(BROKER_BIN), "python3", "-c", py_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        out, _ = proc.communicate(timeout=3)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    assert "SYMLINK_ESCAPE_SUCCEEDED" not in out, "Child breached sandbox via symlink indirection"


def test_zombie_and_process_group_teardown() -> None:
    """Verifies that broker termination kills child process groups cleanly."""
    py_code = """
import subprocess, time, sys
p = subprocess.Popen(['sleep', '60'])
sys.stdout.write(f'CHILD_PID:{p.pid}\\n')
sys.stdout.flush()
time.sleep(60)
"""
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    proc = subprocess.Popen(
        [str(BROKER_BIN), "python3", "-c", py_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        assert line.startswith("CHILD_PID:"), f"Expected CHILD_PID, got: {line}"
        sub_pid = int(line.split(":")[1])

        time.sleep(0.1)
        is_alive = subprocess.run(["kill", "-0", str(sub_pid)], capture_output=True).returncode == 0
        assert is_alive, "Sub-process should be alive before disconnect"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    time.sleep(0.2)
    is_alive_after = subprocess.run(["kill", "-0", str(sub_pid)], capture_output=True).returncode == 0
    assert not is_alive_after, f"Leak: Sub-process PID {sub_pid} survived broker teardown"


def test_hot_reloading_policy_in_flight(keypair: DemoKeyPair) -> None:
    """Verifies that policy updates take effect in-flight without session interruption."""
    initial_policy = {
        "version": "1.0",
        "agent_id": "concurrency-operator",
        "authorized_targets": ["filesystem", "deploy"],
        "allowed_actions": ["deploy", "write_file", "test_action"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 100,
    }
    with open(POLICY_PATH, "w") as f:
        json.dump(initial_policy, f, indent=2)

    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    proc = subprocess.Popen(
        [str(BROKER_BIN), "python3", "agent/deployment_tool.py"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        ts = int(time.time())
        args = {"test": 1}
        
        req_builder = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_id(1).with_tool("test_action").with_arguments(**args)
        req_builder.configure_receipt().with_keypair(keypair).with_agent_id("concurrency-operator").with_target("deploy").with_intent_id(f"hot-reload-{ts}-1").with_evidence_digest("sha256:test").with_timestamp(ts)
        req1 = req_builder.build()

        assert proc.stdin is not None
        assert proc.stdout is not None
        proc.stdin.write(json.dumps(req1) + "\n")
        proc.stdin.flush()
        res1 = json.loads(proc.stdout.readline().strip())
        assert "result" in res1, f"Initial call failed: {res1}"

        mutated_policy = dict(initial_policy)
        mutated_policy["forbidden_actions"] = ["test_action"]
        with open(POLICY_PATH, "w") as f:
            json.dump(mutated_policy, f, indent=2)

        time.sleep(0.3)

        ts2 = int(time.time())
        req_builder2 = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_id(2).with_tool("test_action").with_arguments(**args)
        req_builder2.configure_receipt().with_keypair(keypair).with_agent_id("concurrency-operator").with_target("deploy").with_intent_id(f"hot-reload-{ts2}-2").with_evidence_digest("sha256:test").with_timestamp(ts2)
        req2 = req_builder2.build()

        proc.stdin.write(json.dumps(req2) + "\n")
        proc.stdin.flush()
        res2 = json.loads(proc.stdout.readline().strip())
        assert "error" in res2, f"Hot reloading failed: {res2}"
        assert "forbidden" in res2["error"]["message"].lower(), f"Expected forbidden action error: {res2}"

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
