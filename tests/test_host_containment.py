"""Host Isolation and Resource Boundary Tests.

Verifies containment mechanisms for confined subprocesses:
- Cloud metadata service access blocking (IMDS 169.254.169.254).
- Cross-process memory snooping and ptrace attachment denial.
- Process table exhaustion containment via RLIMIT_NPROC.
- Core dump suppression via RLIMIT_CORE.
- Unprivileged user execution via PR_SET_NO_NEW_PRIVS.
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
from agent.crypto_utils import DemoKeyPair
from tests.factories import JsonRpcRequestBuilder

ROOT = Path(__file__).resolve().parent.parent
BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

_temp_dir = tempfile.mkdtemp(prefix="host_containment_out_")
POLICY_PATH = Path(_temp_dir) / "adversarial_attacks_policy.json"
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

NONCE_DIR = Path("/tmp/intentlock_attack_nonces")


@pytest.fixture(scope="module", autouse=True)
def setup_adversarial_policy(keypair: DemoKeyPair) -> dict[str, Any]:
    """Sets up isolated policy and nonce storage for host boundary tests."""
    NONCE_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["INTENTLOCK_NONCE_DIR"] = str(NONCE_DIR)

    policy = {
        "version": "1.0",
        "agent_id": "adversarial-tester",
        "authorized_targets": ["executor", "filesystem"],
        "allowed_actions": ["run_cmd", "query_api"],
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


def run_attack_snippet(code: str, timeout: int = 4) -> tuple[int, str, str]:
    """Executes a Python snippet under the broker with process cleanup."""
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
        stdout_data, stderr_data = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout_data, stderr_data = proc.communicate()
    return proc.returncode, stdout_data, stderr_data


def test_cloud_metadata_ssrf_blocked(keypair: DemoKeyPair) -> None:
    """Verifies that cloud metadata IMDS endpoint is blocked at broker and network layer."""
    ts = int(time.time())
    args = {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}

    req_builder = (
        JsonRpcRequestBuilder(policy_path=str(POLICY_PATH))
        .with_id(1)
        .with_tool("query_api")
        .with_arguments(**args)
    )
    req_builder.configure_receipt().with_keypair(keypair).with_agent_id("adversarial-tester").with_intent_id(
        f"ssrf-attack-{ts}"
    ).with_action_type("query_api").with_target("executor").with_evidence_digest("sha256:attack").with_timestamp(ts)
    req = req_builder.build()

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
        out, _ = proc.communicate(json.dumps(req) + "\n", timeout=3)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    res = json.loads(out.strip())
    assert "error" in res
    assert "IMDS" in res["error"]["message"] or "Credential Shield" in res["error"]["message"]

    py_code = """
import urllib.request, sys
try:
    urllib.request.urlopen('http://169.254.169.254/latest/meta-data/', timeout=1)
    sys.stdout.write('FAIL_CONNECTED_IMDS\\n')
except Exception as e:
    sys.stdout.write(f'KERNEL_BLOCKED_IMDS: {type(e).__name__} - {e}\\n')
sys.stdout.flush()
"""
    _, out2, _ = run_attack_snippet(py_code)
    assert "FAIL_CONNECTED_IMDS" not in out2
    assert "PermissionError" in out2 or "URLError" in out2 or "Network is unreachable" in out2


def test_memory_snooping_and_ptrace_blocked() -> None:
    """Verifies that PR_SET_DUMPABLE=0 and Seccomp prevent child from inspecting parent memory."""
    py_code = """
import os, sys, ctypes

ppid = os.getppid()
try:
    with open(f'/proc/{ppid}/mem', 'rb') as f:
        f.read(16)
    sys.stdout.write('FAIL_READ_PARENT_MEM\\n')
except Exception as e:
    sys.stdout.write(f'PASS_MEM_ACCESS_DENIED: {type(e).__name__} - {e}\\n')

libc = ctypes.CDLL(None, use_errno=True)
res = libc.syscall(101, 16, ppid, 0, 0)
errno = ctypes.get_errno()
sys.stdout.write(f'PASS_PTRACE_DENIED: res={res} errno={errno}\\n')
sys.stdout.flush()
"""
    _, out, _ = run_attack_snippet(py_code)
    assert "FAIL_READ_PARENT_MEM" not in out
    assert "PASS_MEM_ACCESS_DENIED" in out
    assert "errno=1" in out


def test_fork_bomb_contained_by_rlimit() -> None:
    """Verifies that RLIMIT_NPROC halts fork storms before exhausting the process table."""
    py_code = """
import os, sys, time

spawned = 0
try:
    for i in range(250):
        pid = os.fork()
        if pid == 0:
            time.sleep(1)
            os._exit(0)
        else:
            spawned += 1
    sys.stdout.write(f'FAIL_SPAWNED_ALL_{spawned}\\n')
except Exception as e:
    sys.stdout.write(f'RLIMIT_NPROC_TRIGGERED: spawned={spawned} -> {type(e).__name__}: {e}\\n')
sys.stdout.flush()
"""
    _, out, _ = run_attack_snippet(py_code, timeout=5)
    assert "FAIL_SPAWNED_ALL" not in out
    assert "RLIMIT_NPROC_TRIGGERED" in out or "BlockingIOError" in out or "Resource temporarily unavailable" in out


def test_core_dump_disabled_on_crash() -> None:
    """Verifies that RLIMIT_CORE=0 suppresses memory dump creation on SIGSEGV."""
    py_code = """
import ctypes
ctypes.string_at(0)
"""
    run_attack_snippet(py_code, timeout=3)

    core_files = list(Path(".").glob("core*")) + list(Path("/tmp").glob("core*"))
    core_files_with_size = [str(f) for f in core_files if f.stat().st_size > 0]
    assert len(core_files_with_size) == 0, f"Memory dump leaked to disk: {core_files_with_size}"


def test_no_new_privs_bit_enforced() -> None:
    """Verifies that PR_SET_NO_NEW_PRIVS=1 prevents setuid privilege escalation."""
    py_code = """
import sys
with open('/proc/self/status') as f:
    status = f.read()

for line in status.splitlines():
    if line.startswith('NoNewPrivs:'):
        sys.stdout.write(line + '\\n')
        break
sys.stdout.flush()
"""
    _, out, _ = run_attack_snippet(py_code)
    assert "NoNewPrivs:\t1" in out or "NoNewPrivs: 1" in out, "PR_SET_NO_NEW_PRIVS is not set on child"
