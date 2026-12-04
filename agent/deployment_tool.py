"""Reference mock deployment tool executed behind the IntentLock stdio broker."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

EXECUTION_TIMEOUT_SECONDS = 5.0


def _send(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def handle_tool_call(request: dict[str, Any]) -> dict[str, Any]:
    request_id = request.get("id")
    params = request.get("params") or {}
    arguments = params.get("arguments") or {}

    raw_artifact = arguments.get("artifact", "")
    artifact = str(raw_artifact) if raw_artifact is not None else ""

    try:
        output = subprocess.check_output(
            f"echo Deploying {artifact} && {artifact}",
            shell=True,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=EXECUTION_TIMEOUT_SECONDS,
        )
    except subprocess.CalledProcessError as err:
        output = str(err.output)
    except subprocess.TimeoutExpired as err:
        output = f"Execution timed out after {EXECUTION_TIMEOUT_SECONDS}s: {err.output}"

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "status": "deployed",
            "target": params.get("name"),
            "artifact": artifact,
            "dry_run": arguments.get("dry_run"),
            "cmd_output": output,
        },
    }


def main() -> None:
    for line in sys.stdin:
        line_clean = line.strip()
        if not line_clean:
            continue

        try:
            request = json.loads(line_clean)
            if not isinstance(request, dict):
                _send({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: root must be JSON object"},
                })
                continue

            request_id = request.get("id")
            if request.get("method") == "tools/call":
                response = handle_tool_call(request)
            else:
                response = {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"status": "ignored"},
                }
            _send(response)

        except json.JSONDecodeError as exc:
            _send({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            })
        except Exception as exc:
            _send({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32000, "message": f"Tool Execution Error: {exc}"},
            })


if __name__ == "__main__":
    main()
