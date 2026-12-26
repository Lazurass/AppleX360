"""Local builder server: serves web/ and reports real tool versions.

Stdlib only. Dump inspection happens in the browser from file slices, so
game data never leaves the user's machine.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))


def tool_version(command: list[str]) -> dict:
    exe = shutil.which(command[0])
    if not exe:
        return {"ready": False, "version": None}
    try:
        out = subprocess.run(
            command, capture_output=True, text=True, timeout=5
        )
        text = (out.stdout or out.stderr).strip().splitlines()
        return {"ready": True, "version": text[0] if text else "ready"}
    except Exception:
        return {"ready": False, "version": None}


def tools() -> dict:
    return {
        "python": {"ready": True, "version": f"Python {platform.python_version()}"},
        "clang": tool_version(["clang", "--version"]),
        "node": tool_version(["node", "--version"]),
    }


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=os.path.join(ROOT, "web"), **kwargs)

    def do_GET(self):  # noqa: N802 (stdlib name)
        if self.path == "/api/tools":
            body = json.dumps(tools()).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def log_message(self, *args):  # keep the console clean
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8765"))
    print(f"AppleX360 builder → http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
