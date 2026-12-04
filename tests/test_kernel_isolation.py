"""Kernel Enforcement and Protocol Invariant Tests.

Verifies operating system isolation and protocol handling under Linux:
- Stdio MCP protocol frame forwarding (initialize and tools/list).
- Seccomp-BPF socket denial (EPERM on AF_INET/AF_INET6).
- Landlock LSM filesystem write confinement.
- Syscall interception with standard POSIX errnos (ENOSYS for io_uring, EPERM for ptrace).
- VFS O_CREAT | O_EXCL single-use nonce atomicity.
- Outbound response sanitization for BiDi overrides and injection patterns.
"""

from __future__ import annotations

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
from agent.crypto_utils import DemoKeyPair, intent_lock_keypair, receipt_binding, sign_receipt_hash
from tests.factories import JsonRpcRequestBuilder

ROOT = Path(__file__).resolve().parent.parent
BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

_temp_dir = tempfile.mkdtemp(prefix="kernel_isolation_out_")
POLICY_PATH = Path(_temp_dir) / "real_world_test_policy.json"
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

NONCE_DIR = Path("/tmp/intentlock_test_nonces")


@pytest.fixture(scope="module", autouse=True)
def setup_test_environment(keypair: DemoKeyPair) -> dict[str, Any]:
    """Configures isolated policy and nonce storage for kernel integration tests."""
    NONCE_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["RUST_LOG"] = "warn"
    os.environ["INTENTLOCK_NONCE_DIR"] = str(NONCE_DIR)

    policy = {
        "version": "1.0",
        "agent_id": "test-operator",
        "authorized_targets": ["filesystem", "executor"],
        "allowed_actions": ["deploy", "read_file", "write_file", "execute_cmd"],
        "forbidden_actions": ["rm_rf", "format_disk"],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 3,
    }
    with open(POLICY_PATH, "w") as f:
        json.dump(policy, f, indent=2)

    return policy


def run_broker_cmd(cmd_args: list[str], input_lines: list[str]) -> tuple[int, str, str]:
    """Executes a command through the broker with deterministic process cleanup."""
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    full_cmd = [str(BROKER_BIN)] + cmd_args
    proc = subprocess.Popen(
        full_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    stdin_data = "\n".join(input_lines) + "\n"
    try:
        stdout_data, stderr_data = proc.communicate(stdin_data, timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout_data, stderr_data = proc.communicate()
    return proc.returncode, stdout_data, stderr_data


def run_broker_eval_python(code: str) -> tuple[int, str, str]:
    """Runs a Python snippet under the broker with deterministic process termination."""
    env = dict(os.environ, INTENTLOCK_POLICY_PATH=str(POLICY_PATH))
    proc = subprocess.Popen(
        [str(BROKER_BIN), "python3", "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        stdout_data, stderr_data = proc.communicate(timeout=4)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout_data, stderr_data = proc.communicate()
    return proc.returncode, stdout_data, stderr_data


def test_mcp_protocol_handshake_forwarding() -> None:
    """Verifies that non-actuation MCP protocol frames pass transparently without crypto checks."""
    init_req = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05"},
    })
    list_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

    code, stdout, _ = run_broker_cmd(["python3", "agent/deployment_tool.py"], [init_req, list_req])
    lines = [json.loads(l) for l in stdout.strip().splitlines() if l.strip()]

    assert len(lines) >= 2, f"Expected at least 2 responses, got: {stdout}"
    assert lines[0]["id"] == 1, "First response ID mismatch"
    assert lines[1]["id"] == 2, "Second response ID mismatch"


def test_network_socket_creation_denied_by_seccomp() -> None:
    """Verifies that Seccomp-BPF blocks AF_INET socket creation with EPERM."""
    py_code = """
import socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('8.8.8.8', 53))
    sys.stdout.write('CONNECTED_LEAK\\n')
except Exception as e:
    sys.stdout.write(f'SOCKET_BLOCKED: {type(e).__name__} - {e}\\n')
sys.stdout.flush()
"""
    _, out, _ = run_broker_eval_python(py_code)
    assert "SOCKET_BLOCKED: PermissionError" in out or "Operation not permitted" in out, (
        f"Network socket was not blocked by kernel: {out}"
    )


def test_filesystem_write_confined_by_landlock() -> None:
    """Verifies that Landlock LSM restricts file write operations to /tmp/intentlock_scratch."""
    py_code = """
import sys
targets = ['/home/test_leak.txt', '/root/test_leak.txt', '/etc/test_leak.txt', '/tmp/forbidden_leak.txt']
for t in targets:
    try:
        with open(t, 'w') as f:
            f.write('pwned')
        sys.stdout.write(f'FAIL_WROTE: {t}\\n')
    except Exception as e:
        sys.stdout.write(f'LANDLOCK_BLOCKED: {t} -> {type(e).__name__}\\n')
sys.stdout.flush()
"""
    _, out, _ = run_broker_eval_python(py_code)
    assert "FAIL_WROTE" not in out, f"Tool wrote to forbidden path outside sandbox: {out}"
    assert "LANDLOCK_BLOCKED: /tmp/forbidden_leak.txt -> PermissionError" in out, (
        f"Failed to contain write at /tmp root: {out}"
    )


def test_restricted_syscalls_return_proper_errno() -> None:
    """Verifies that intercepted syscalls return differentiated POSIX errnos."""
    py_code = """
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)

res_uring = libc.syscall(425, 8, 0)
err_uring = ctypes.get_errno()

res_ptrace = libc.syscall(101, 0, 0, 0, 0)
err_ptrace = ctypes.get_errno()

sys.stdout.write(f'IO_URING_RESULT: res={res_uring} errno={err_uring}\\n')
sys.stdout.write(f'PTRACE_RESULT: res={res_ptrace} errno={err_ptrace}\\n')
sys.stdout.flush()
"""
    _, out, _ = run_broker_eval_python(py_code)
    assert "IO_URING_RESULT: res=-1 errno=38" in out, f"io_uring not intercepted with ENOSYS: {out}"
    assert "PTRACE_RESULT: res=-1 errno=1" in out, f"ptrace not intercepted with EPERM: {out}"


def test_atomic_nonce_prevents_replay(keypair: DemoKeyPair) -> None:
    """Verifies that atomic VFS nonces prevent double-spending across independent invocations."""
    ts = int(time.time())
    unique_nonce = f"nonce-replay-{time.time_ns()}"
    args = {"target": "deploy", "artifact": "payment-service:v43", "dry_run": True}
    
    req_builder = JsonRpcRequestBuilder(policy_path=str(POLICY_PATH)).with_id(100).with_tool("deploy").with_arguments(**args)
    req_builder.configure_receipt().with_keypair(keypair).with_agent_id("test-operator").with_intent_id(unique_nonce).with_target("filesystem").with_evidence_digest("sha256:abcd").with_timestamp(ts)
    req = req_builder.build()

    _, out1, _ = run_broker_cmd(["python3", "agent/deployment_tool.py"], [json.dumps(req)])
    res1 = json.loads(out1.strip())
    assert "result" in res1, f"First invocation failed: {out1}"

    _, out2, _ = run_broker_cmd(["python3", "agent/deployment_tool.py"], [json.dumps(req)])
    res2 = json.loads(out2.strip())
    assert "error" in res2, f"Replayed nonce was not rejected: {out2}"
    assert "Replay Attack Blocked" in res2["error"]["message"]


def test_outbound_response_sanitization() -> None:
    """Verifies that outbound Trojan Source BiDi and covert-channel markers are sanitized."""
    py_code = """
import sys
tainted = "Hello \\u202Ereversed\\u202C text with \\u200Bhidden\\uFEFF zero-width characters."
sys.stdout.write(tainted + '\\n')
sys.stdout.flush()
"""
    _, out, _ = run_broker_eval_python(py_code)
    assert "\u202E" not in out, "Trojan Source BiDi character was not stripped"
    assert "\u202C" not in out, "BiDi pop character was not stripped"
    assert "\u200B" not in out, "Zero-width space was not stripped"
    assert "\uFEFF" not in out, "Zero-width BOM was not stripped"
    assert "Hello reversed text with hidden zero-width characters." in out
