#!/usr/bin/env python3
"""spawn.py: start one AWS Nitro Sandbox and run code in it.

Runs as root on the parent: an EC2 instance launched with Nitro Enclaves on,
booted with the Nitro memory pool reserved (userdata.sh), after setup.sh put
Firecracker, the guest kernel and the root disk in /opt/poc.

    spawn.py [--mode direct|confidential] [--vcpus N] [--mem MiB]
    spawn.py --self-test --agent ../guest/agent.py

A Nitro Sandbox is a Firecracker microVM with one extra API call,
PUT /enclave, sent before InstanceStart. That call makes Firecracker ask the
Nitro Hypervisor (through /dev/nitro_enclaves) for the VM, not KVM. The
parent has no /dev/kvm at all.

The guest has no network. The parent talks to it over vsock: Firecracker
exposes the guest's vsock as a Unix socket on the parent ("CONNECT <port>").

--self-test runs on any machine: it starts agent.py on TCP, puts a fake
Firecracker vsock socket in front of it, and sends the demo requests
through the same client code the real run uses.

Lines that start with "POC " are the result; second-boot.sh copies them to
the serial console, where run.sh reads them.
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

D = "/opt/poc"
FC = "/usr/local/bin/firecracker"
NE = "/sys/class/misc/nitro_enclaves"
AGENT_PORT = 5000
GUEST_CID = 3
# No pci=off: a Nitro Sandbox's devices are PCIe only. Firecracker adds
# root=/dev/vda rw for the root drive.
BOOT_ARGS = "console=ttyS0 reboot=k panic=1 nomodules quiet ipv6.disable_ipv6=1 init=/init"

DEMO_PY = r'''
import hashlib, os, platform, time
print("hello from inside an AWS Nitro Sandbox")
print("python %s, kernel %s, %d vCPU" % (platform.python_version(), platform.release(), os.cpu_count()))
print("memory: %d MiB" % (int(open("/proc/meminfo").readline().split()[1]) // 1024))
t = time.perf_counter()
n = sum(1 for i in range(2, 100000) if all(i % p for p in range(2, int(i ** 0.5) + 1)))
print("primes below 100000: %d (%.0f ms)" % (n, (time.perf_counter() - t) * 1000))
print("sha256(b'nitro') = " + hashlib.sha256(b"nitro").hexdigest())
'''
DEMO_SH = r'''
echo "PCI devices: $(ls /sys/bus/pci/devices 2>/dev/null | wc -l) (virtio over PCIe)"
echo "network interfaces: $(ls /sys/class/net | tr '\n' ' ')"
if [ -e /dev/nsm ]; then echo "/dev/nsm: present"; else echo "/dev/nsm: absent (this guest kernel has no NSM driver)"; fi
echo "boot args: $(cat /proc/cmdline)"
'''


def say(*parts):
    print("POC " + " ".join(str(p) for p in parts), flush=True)


def say_block(text, mark="|"):
    for line in (text or "").rstrip("\n").splitlines():
        say("  %s %s" % (mark, line))


def readline(s, limit=1 << 20):
    buf = bytearray()
    while not buf.endswith(b"\n"):
        c = s.recv(4096 if buf.startswith(b"{") else 1)
        if not c:
            raise ConnectionError("EOF after %d bytes" % len(buf))
        buf += c
        if len(buf) > limit:
            raise ValueError("reply over %d bytes" % limit)
    return bytes(buf).decode().strip()


def vsock_call(uds, req, timeout=60):
    """One request to the guest agent through Firecracker's vsock socket:
    "CONNECT <port>\\n", Firecracker answers "OK <host port>\\n", and the
    rest of the stream is the guest's."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(uds)
        s.sendall(b"CONNECT %d\n" % AGENT_PORT)
        ok = readline(s)
        if not ok.startswith("OK"):
            raise ConnectionError("vsock CONNECT refused: %r" % ok)
        s.sendall((json.dumps(req) + "\n").encode())
        return json.loads(readline(s))
    finally:
        s.close()


def wait_ready(uds, deadline, alive=lambda: True):
    """Ping until the agent answers. Until the guest listens, Firecracker
    closes the connection after CONNECT."""
    last = None
    while time.monotonic() < deadline:
        if not alive():
            raise RuntimeError("firecracker exited while the guest booted")
        try:
            return vsock_call(uds, {"op": "ping"}, timeout=2)
        except (OSError, ConnectionError, ValueError) as e:
            last = e
            time.sleep(0.01)
    raise TimeoutError("guest agent did not answer in time (last: %s)" % last)


def run_demos(uds):
    """Send the demo code; True when both ran and exited 0."""
    ok = True
    for lang, code in (("python", DEMO_PY), ("sh", DEMO_SH)):
        t0 = time.monotonic()
        r = vsock_call(uds, {"op": "run", "lang": lang, "code": code, "timeout": 60}, timeout=90)
        rtt = (time.monotonic() - t0) * 1000
        if not r.get("ok"):
            say("run %s: FAILED: %s" % (lang, r.get("error")))
            ok = False
            continue
        say("run %s: exit %s, %.0f ms in the guest, %.0f ms round trip" % (lang, r["exit_code"], r["ms"], rtt))
        say_block(r["stdout"])
        say_block(r["stderr"], mark="!")
        ok = ok and r["exit_code"] == 0
    return ok


class UnixHTTP:
    """PUT to Firecracker's API socket (HTTP/1.1 over a Unix socket)."""

    def __init__(self, path):
        self.path = path

    def put(self, url, body):
        import http.client
        c = http.client.HTTPConnection("localhost", timeout=30)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30)
        s.connect(self.path)
        c.sock = s
        c.request("PUT", url, body=json.dumps(body), headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        if r.status >= 300:
            raise RuntimeError("PUT %s -> %d %s" % (url, r.status, data.strip()[:400]))


def nitro_state():
    out = []
    for k in ("pcie_slots_in_use", "cpu_pool/in_use", "mem_pool/in_use", "mem_pool/total"):
        try:
            out.append("%s=%s" % (k, open(os.path.join(NE, k)).read().strip()))
        except OSError as e:
            out.append("%s=?(%s)" % (k, e.strerror))
    return " ".join(out)


def tail(path, n):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip().splitlines()[-n:]
    except OSError:
        return []


class Sandbox:
    def __init__(self, name, mode, vcpus, mem):
        self.name, self.mode, self.vcpus, self.mem = name, mode, vcpus, mem
        self.dir = os.path.join(D, "run", name)
        self.api = os.path.join(self.dir, "api.sock")
        self.vsock = os.path.join(self.dir, "v.sock")
        self.serial = os.path.join(self.dir, "serial.out")
        self.log = os.path.join(self.dir, "firecracker.log")
        self.proc = None
        self.t = {}

    def start(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        # Each sandbox writes to its own copy of the disk.
        subprocess.run(["cp", "--reflink=auto", os.path.join(D, "rootfs.ext4"), os.path.join(self.dir, "rootfs.ext4")],
                       check=True)
        t0 = time.monotonic()
        # Output to a file, never a pipe: a full pipe would stall Firecracker.
        self.proc = subprocess.Popen([FC, "--api-sock", self.api], stdout=open(self.log, "w"),
                                     stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        while not os.path.exists(self.api):
            if self.proc.poll() is not None:
                raise RuntimeError("firecracker exited %s before its API socket" % self.proc.returncode)
            if time.monotonic() - t0 > 10:
                raise RuntimeError("no API socket after 10 s")
            time.sleep(0.002)
        self.t["api_socket_ms"] = (time.monotonic() - t0) * 1000
        api = UnixHTTP(self.api)
        t1 = time.monotonic()
        api.put("/machine-config", {"vcpu_count": self.vcpus, "mem_size_mib": self.mem})
        api.put("/boot-source", {"kernel_image_path": os.path.join(D, "bzImage"), "boot_args": BOOT_ARGS})
        api.put("/drives/rootfs", {"drive_id": "rootfs", "path_on_host": os.path.join(self.dir, "rootfs.ext4"),
                                   "is_root_device": True, "is_read_only": False})
        api.put("/vsock", {"guest_cid": GUEST_CID, "uds_path": self.vsock})
        api.put("/serial", {"serial_out_path": self.serial})
        # The one call that makes this a Nitro Sandbox. direct_mode: the
        # parent may read the guest's memory (no attestation device);
        # false = confidential mode. debug_mode turns the serial console
        # on (in confidential mode it also zeroes the attestation PCRs).
        # cpu_overcommit: share parent cores instead of taking whole ones.
        api.put("/enclave", {"direct_mode": self.mode == "direct", "debug_mode": True, "cpu_overcommit": True})
        self.t["configure_ms"] = (time.monotonic() - t1) * 1000
        t2 = time.monotonic()
        api.put("/actions", {"action_type": "InstanceStart"})
        self.t["instance_start_ms"] = (time.monotonic() - t2) * 1000
        t3 = time.monotonic()
        pong = wait_ready(self.vsock, time.monotonic() + 60, alive=lambda: self.proc.poll() is None)
        self.t["boot_to_agent_ms"] = (time.monotonic() - t3) * 1000
        self.t["total_ms"] = (time.monotonic() - t0) * 1000
        return pong

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass
            self.proc.wait()


def real_run(a):
    if os.geteuid() != 0:
        sys.exit("spawn.py: run as root (it opens /dev/nitro_enclaves through Firecracker)")
    say("=== %s mode: %d vCPU, %d MiB ===" % (a.mode, a.vcpus, a.mem))
    say("parent: /dev/nitro_enclaves %s; /dev/kvm %s; %s" % (
        "present" if os.path.exists("/dev/nitro_enclaves") else "MISSING",
        "present" if os.path.exists("/dev/kvm") else "absent (not KVM)", nitro_state()))
    sb = Sandbox("sandbox-" + a.mode, a.mode, a.vcpus, a.mem)
    ok = False
    try:
        pong = sb.start()
        say("sandbox up: guest kernel %s, python %s, %s vCPU" % (pong["kernel"], pong["python"], pong["cpus"]))
        say("timing: firecracker start %.0f ms, configure %.0f ms, InstanceStart %.0f ms, boot to agent %.0f ms; total %.0f ms"
            % (sb.t["api_socket_ms"], sb.t["configure_ms"], sb.t["instance_start_ms"], sb.t["boot_to_agent_ms"],
               sb.t["total_ms"]))
        say("parent while it runs: %s" % nitro_state())
        ok = run_demos(sb.vsock)
    except Exception as e:
        say("FAILED: %s" % e)
        for line in tail(sb.log, 12):
            say("  fc | " + line)
    finally:
        for line in tail(sb.serial, 8):
            say("  guest console | " + line)
        sb.stop()
        say("sandbox stopped; parent after: %s" % nitro_state())
    say("RESULT %s mode: %s" % (a.mode, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


def fake_firecracker_vsock(uds, agent_port):
    """A stand-in for Firecracker's vsock socket: reads "CONNECT <port>",
    answers "OK", then joins the stream to the agent's TCP port."""
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(uds)
    srv.listen(8)

    def pump(src, dst):
        try:
            while True:
                b = src.recv(65536)
                if not b:
                    break
                dst.sendall(b)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def one(c):
        line = readline(c)
        if line != "CONNECT %d" % AGENT_PORT:
            c.close()
            return
        try:
            g = socket.create_connection(("127.0.0.1", agent_port), timeout=5)
        except OSError:
            c.close()  # what Firecracker does while the guest is not listening yet
            return
        c.sendall(b"OK 1073741824\n")
        threading.Thread(target=pump, args=(g, c), daemon=True).start()
        pump(c, g)

    def loop():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def self_test(a):
    tmp = tempfile.mkdtemp(prefix="poc-")
    uds = os.path.join(tmp, "v.sock")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    fake_firecracker_vsock(uds, port)
    env = dict(os.environ, POC_AGENT_TCP=str(port))
    agent = subprocess.Popen([sys.executable, a.agent], env=env)
    failures = []
    try:
        pong = wait_ready(uds, time.monotonic() + 20, alive=lambda: agent.poll() is None)
        say("self-test: agent answered ping (python %s)" % pong["python"])
        # The demo reads /proc and /sys: it must pass only on Linux (run.sh
        # also runs this self-test in the guest's Alpine image). Elsewhere
        # it still proves the requests and replies get through.
        if not run_demos(uds) and sys.platform.startswith("linux"):
            failures.append("demo code did not exit 0")
        checks = [
            ({"op": "nope"}, lambda r: not r["ok"] and "unknown op" in r["error"]),
            ({"op": "run", "lang": "ruby", "code": "1"}, lambda r: not r["ok"] and "unknown lang" in r["error"]),
            ({"op": "run", "code": "import time; time.sleep(5)", "timeout": 0.5},
             lambda r: not r["ok"] and "timed out" in r["error"]),
            ({"op": "run", "code": "raise SystemExit(3)"}, lambda r: r["ok"] and r["exit_code"] == 3),
            ({"op": "run", "lang": "sh", "code": "echo oops >&2; exit 2"},
             lambda r: r["ok"] and r["exit_code"] == 2 and r["stderr"].strip() == "oops"),
        ]
        for req, good in checks:
            r = vsock_call(uds, req, timeout=20)
            if not good(r):
                failures.append("%s -> %s" % (req, r))
        # A request that is not JSON gets an error reply, and the agent lives on.
        c = socket.socket(socket.AF_UNIX)
        c.connect(uds)
        c.sendall(b"CONNECT %d\nnot json\n" % AGENT_PORT)
        readline(c)
        bad = json.loads(readline(c))
        c.close()
        if bad.get("ok") is not False:
            failures.append("bad JSON -> %s" % bad)
        if vsock_call(uds, {"op": "ping"})["ok"] is not True:
            failures.append("agent died after a bad request")
    finally:
        agent.kill()
        agent.wait()
        shutil.rmtree(tmp, ignore_errors=True)
    for f in failures:
        say("self-test FAIL: " + f)
    say("self-test: %s" % ("PASS" if not failures else "FAIL"))
    return 0 if not failures else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("direct", "confidential"), default="direct")
    ap.add_argument("--vcpus", type=int, default=1)
    ap.add_argument("--mem", type=int, default=512, help="MiB, a multiple of 2, 256 or more")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--agent", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "guest", "agent.py"))
    a = ap.parse_args()
    return self_test(a) if a.self_test else real_run(a)


if __name__ == "__main__":
    sys.exit(main())
