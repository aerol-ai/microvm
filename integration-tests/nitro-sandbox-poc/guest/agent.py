#!/usr/bin/env python3
"""agent.py: the code runner inside the Nitro Sandbox.

It listens on vsock port 5000. The parent sends one JSON line and gets one
JSON line back:

    {"op": "ping"}                                  -> {"ok": true, "kernel": ..., ...}
    {"op": "run", "lang": "python", "code": "..."}  -> {"ok": true, "exit_code": 0, "stdout": ..., ...}
    {"op": "run", "lang": "sh", "code": "..."}

The sandbox has no network device, so vsock is the only way in or out.
POC_AGENT_TCP=<port> makes it listen on 127.0.0.1 instead; only the local
self-test uses that (a Mac has no vsock).
"""
import json
import os
import platform
import socket
import subprocess
import sys
import time

PORT = 5000
LANGS = {"python": [sys.executable, "-c"], "sh": ["/bin/sh", "-c"]}


def handle(req):
    op = req.get("op")
    if op == "ping":
        return {"ok": True, "kernel": platform.release(), "python": platform.python_version(),
                "cpus": os.cpu_count(), "pid": os.getpid()}
    if op != "run":
        return {"ok": False, "error": "unknown op %r" % op}
    argv = LANGS.get(req.get("lang", "python"))
    if argv is None:
        return {"ok": False, "error": "unknown lang %r" % req.get("lang")}
    timeout = float(req.get("timeout", 30))
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv + [req["code"]], capture_output=True, text=True, timeout=timeout, cwd="/tmp")
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timed out after %g s" % timeout}
    return {"ok": True, "exit_code": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
            "ms": round((time.monotonic() - t0) * 1000, 1)}


def listen():
    tcp = os.environ.get("POC_AGENT_TCP")
    if tcp:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", int(tcp)))
    else:
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.bind((socket.VMADDR_CID_ANY, PORT))
    s.listen(16)
    return s


def serve(s):
    while True:
        conn, _ = s.accept()
        with conn:
            f = conn.makefile("rwb")
            try:
                reply = handle(json.loads(f.readline()))
            except Exception as e:  # a bad request must not kill PID 1's only job
                reply = {"ok": False, "error": repr(e)}
            try:
                f.write((json.dumps(reply) + "\n").encode())
                f.flush()
            except OSError:
                pass


if __name__ == "__main__":
    sock = listen()
    print("agent: listening on %s" % ("tcp %s" % os.environ["POC_AGENT_TCP"] if os.environ.get("POC_AGENT_TCP")
                                      else "vsock port %d" % PORT), flush=True)
    serve(sock)
