"""Architectural Invariant Gates for IntentLock.

Enforces:
1. Zero direct std::net imports in broker (network isolation invariant).
2. All unsafe blocks documented with SAFETY comments (memory safety invariant).
3. Zero raw stdout writes via println! in broker (JSON-RPC framing integrity).
4. Zero hardcoded secrets in source files.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BROKER_SRC_DIR = REPO_ROOT / "broker" / "src"
AGENT_SRC_DIR = REPO_ROOT / "agent"

SECRET_PATTERNS = [
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Raw Private Key PEM Block"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS Access Key ID"),
    (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Access Token"),
]


def test_no_std_net_in_broker() -> None:
    """Test that the broker never imports std::net directly."""
    for rs_file in BROKER_SRC_DIR.rglob("*.rs"):
        content = rs_file.read_text(encoding="utf-8")
        assert "std::net" not in content, (
            f"std::net used in {rs_file.relative_to(REPO_ROOT)}. Network access must be handled via proxy/seccomp."
        )


def test_no_unjustified_unsafe() -> None:
    """Test that all unsafe blocks have safety documentation."""
    for rs_file in BROKER_SRC_DIR.rglob("*.rs"):
        content = rs_file.read_text(encoding="utf-8")
        unsafe_matches = re.finditer(r"\bunsafe\s*\{", content)
        for match in unsafe_matches:
            snippet = content[max(0, match.start() - 250) : match.start()]
            assert "SAFETY:" in snippet or "CERTIFIED:" in snippet, (
                f"Missing safety comment for unsafe block in {rs_file.relative_to(REPO_ROOT)} "
                f"at byte offset {match.start()}."
            )


def test_no_raw_stdout_in_broker() -> None:
    """Test that println! is not used in broker/src to avoid corrupting stdout."""
    violations: list[str] = []
    for rs_file in BROKER_SRC_DIR.rglob("*.rs"):
        content = rs_file.read_text(encoding="utf-8")
        for idx, line in enumerate(content.splitlines(), start=1):
            sline = line.strip()
            if sline.startswith("//") or sline.startswith("/*"):
                continue
            if re.search(r"\bprintln!\s*\(", sline):
                violations.append(f"{rs_file.relative_to(REPO_ROOT)}:L{idx} -> {sline}")
    assert not violations, (
        "println! detected in broker source. Use tracing or eprintln! instead:\n"
        + "\n".join(violations)
    )


def test_no_hardcoded_secrets() -> None:
    """Scans tracked source code for hardcoded secrets or tokens."""
    violations: list[str] = []
    source_dirs = [BROKER_SRC_DIR, AGENT_SRC_DIR, REPO_ROOT / "tests"]

    for sdir in source_dirs:
        for file_path in sdir.rglob("*"):
            if not file_path.is_file() or "__pycache__" in file_path.parts:
                continue
            if file_path.suffix not in {".py", ".rs", ".toml", ".json", ".md"}:
                continue
            try:
                content = file_path.read_text(encoding="utf-8")
            except Exception:
                continue

            for pattern, desc in SECRET_PATTERNS:
                if re.search(pattern, content):
                    violations.append(f"{file_path.relative_to(REPO_ROOT)} -> Matched {desc}")

    assert not violations, "Hardcoded secrets detected:\n" + "\n".join(violations)
