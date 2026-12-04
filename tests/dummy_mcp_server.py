#!/usr/bin/env python3
import sys
import json
import os

def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
            if "method" in req and req["method"] == "tools/call":
                params = req.get("params", {})
                tool = params.get("name")
                args = params.get("arguments", {})
                
                if tool == "write_file":
                    path = args.get("path")
                    content = args.get("content", "")
                    try:
                        with open(path, "w") as f:
                            f.write(content)
                        res = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"content": [{"type": "text", "text": "Success"}]}}
                    except Exception as e:
                        res = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000, "message": str(e)}}
                elif tool == "read_file":
                    path = args.get("path")
                    try:
                        with open(path, "r") as f:
                            content = f.read()
                        res = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"content": [{"type": "text", "text": content}]}}
                    except Exception as e:
                        res = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000, "message": str(e)}}
                else:
                    res = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"content": [{"type": "text", "text": "Dummy Ok"}]}}
                
                print(json.dumps(res), flush=True)
            else:
                res = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"capabilities": {}}}
                print(json.dumps(res), flush=True)
        except Exception:
            pass

if __name__ == "__main__":
    main()
