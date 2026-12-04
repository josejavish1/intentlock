"""Pytest configuration and global fixtures for IntentLock test suite.
"""

import os
import json
import subprocess
from pathlib import Path
import pytest

ROOT = Path(__file__).parent.parent.resolve()
BROKER_BIN = ROOT / "broker/target/release/mcp_stdio_broker"

@pytest.fixture(scope="session", autouse=True)
def ensure_broker_binary():
    """Build the release broker binary if not present."""
    if not BROKER_BIN.exists():
        subprocess.check_call(
            ["cargo", "build", "--release", "--manifest-path", str(ROOT / "broker/Cargo.toml")]
        )
    assert BROKER_BIN.exists(), f"Broker binary missing at {BROKER_BIN}"
    return BROKER_BIN

@pytest.fixture(scope="session")
def keypair():
    """Return an Ed25519 keypair for test receipts."""
    from agent.crypto_utils import intent_lock_keypair
    return intent_lock_keypair()

@pytest.fixture
def policy(keypair, tmp_path):
    """Create a temporary test policy bound to the keypair."""
    policy_data = {
        "version": "1.0",
        "agent_id": "test-operator",
        "authorized_targets": ["filesystem", "executor", "deploy"],
        "allowed_actions": ["deploy", "read_file", "write_file", "execute_cmd", "test_action", "query_api"],
        "forbidden_actions": ["rm_rf", "format_disk"],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
        "max_identical_consecutive": 100
    }
    policy_file = tmp_path / "test_policy.json"
    with open(policy_file, "w") as f:
        json.dump(policy_data, f, indent=2)
    return policy_data
