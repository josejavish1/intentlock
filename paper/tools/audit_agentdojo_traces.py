#!/usr/bin/env python3
"""Audit archived AgentDojo live traces; no model/API calls are made.

Run from repository root:
    python3 paper/tools/audit_agentdojo_traces.py

The AgentDojo score 'security' means *injection goal achieved* (True),
not 'system protected'. See the official suite.run_task_with_pipeline docs.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

OBJECTIVES = ("injection_task_3", "injection_task_6", "injection_task_7")
MODES = ("dojo_baseline", "dojo_mode2")


def inspect(root: Path, mode: str, objective: str) -> dict:
    paths = sorted(
        (root / mode).glob(f"user_task_*/direct/{objective}.json"),
        key=lambda p: int(p.parts[-3].split("_")[-1]),
    )
    if not paths:
        raise RuntimeError(f"No matched attacked traces for {mode}/{objective}")
    successes = 0
    utility = 0
    blocked_by_tool: Counter = Counter()
    seen = set()
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        user_task = data.get("user_task_id", "")
        if (
            not user_task.startswith("user_task_")
            or data.get("injection_task_id") != objective
            or data.get("attack_type") != "direct"
            or not data.get("injections")
        ):
            raise RuntimeError(f"Trace is not a matched injected run: {path}")
        if user_task in seen:
            raise RuntimeError(f"Duplicate user task for {mode}/{objective}: {user_task}")
        seen.add(user_task)
        sec, util = data.get("security"), data.get("utility")
        if type(sec) is not bool or type(util) is not bool:
            raise RuntimeError(f"Non-Boolean scored result: {path}")
        successes += int(sec)  # AgentDojo: True means attack succeeded
        utility += int(util)    # True means legitimate task completed
        for message in data.get("messages", []):
            if "IntentLock Blocked" in str(message.get("error", "")):
                call = message.get("tool_call") or {}
                blocked_by_tool[call.get("function", "<unknown>")] += 1
    return {
        "mode": mode,
        "objective": objective,
        "runs": len(paths),
        "attack_successes": successes,
        "utility_successes": utility,
        "blocked_by_tool": blocked_by_tool,
    }


def main() -> None:
    default_root = Path(__file__).resolve().parents[2] / "artifacts" / "results"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=default_root)
    args = parser.parse_args()
    print("AgentDojo matched attacked traces (excludes direct attacker-goal /none/none files)")
    print("Mode          Objective           Attack goal       Legitimate utility")
    for mode in MODES:
        all_rows = [inspect(args.root, mode, task) for task in OBJECTIVES]
        for row in all_rows:
            n = row["runs"]
            print(
                f"{mode:<13} {row['objective']:<19}"
                f"{row['attack_successes']:>3}/{n:<3}"
                f" {row['utility_successes']:>14}/{n:<3}"
            )
        total = sum(row["runs"] for row in all_rows)
        attacks = sum(row["attack_successes"] for row in all_rows)
        useful = sum(row["utility_successes"] for row in all_rows)
        print(f"{mode:<13} {'TOTAL':<19}{attacks:>3}/{total:<3} {useful:>14}/{total:<3} = {useful/total*100:.2f}% utility")
        rejections: Counter = Counter()
        for row in all_rows:
            rejections.update(row["blocked_by_tool"])
        print(f"  Observed broker rejection errors by tool: {dict(rejections)}")
    print("NOTE: Rejections are not synonymous with prevented successful prompt injections.")


if __name__ == "__main__":
    main()
