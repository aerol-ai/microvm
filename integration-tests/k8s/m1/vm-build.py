#!/usr/bin/env python3
"""vm-build.py: part B's rootless BuildKit check (plan task T6), on the VM,
as root, after the install in privilege mode split (vm-userdata.sh runs it).
In split, install.sh turns rootless BuildKit on: buildkitd runs as the
aerolvm-build user inside RootlessKit's user namespace, its build steps
leave through the aerolvm.build network namespace on the sandboxes' bridge,
and sandboxd, which runs as its own user, imports each build through the
root helper (the gate).

    vm-build.py --pat-file F [--nonce N] [--base IMAGE] [--wait S]
    vm-build.py --dry [--nonce N]     # print each step on the VM; call nothing

It decides nothing. It prints one fact line per check,
"VMB <check> key=value ... [err=<text>]", and vm-n1.sh grades them
(grade_build: PASS, FAIL or NOT-PROVEN). The checks:

  build-units            aerolvm-build-net.service and buildkit.service active
  build-user             the uid of every buildkitd, and aerolvm-build's uid
  build-containerd-sock  can aerolvm-build write (connect to) containerd's socket
  build-sandboxd-sock    the uids of sandboxd.service's main process, and can
                         it, with its own groups, write (connect to)
                         containerd's socket: if not, an import can only go
                         through the root helper
  build-import           POST /v1/images/build (FROM alpine, one RUN writes a
                         file), a sandbox from the built image, the file read
  build-egress-metadata  a build step calls 169.254.169.254; the VM itself
                         calls it too (the control)
  build-egress-node      a build step calls a listener on the VM's own
                         private address; the VM itself calls it too
  build-egress-sandbox   a build step calls a sandbox's toolbox port (2280);
                         the VM itself calls it too. Bridged traffic between
                         sandbox addresses meets its own rule (br_netfilter),
                         which the two checks above do not reach
  build-egress-public    a build step downloads a public file; the VM too
  build-two-build        #1398's probe: two builds at once, A listens with a
                         secret, B scans its /24 for it

The metadata, node and sandbox steps first download the public file in the
same RUN step: a step with no network at all (no route, no DNS, no wget)
says NONET, never BLOCKED, and the grade is NOT-PROVEN.

A build step's marker is made at run time (m=AVM_PROBE, then "${m}_..."):
a failed build's error repeats the RUN line, so a marker written out in it
would be found in every answer. The nonce is in every RUN line, so
BuildKit's cache never answers for a step.
"""
import argparse
import http.server
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

URL = "http://127.0.0.1:21212"
# Docker Hub's alpine, from the mirror the M1 kit uses (m1-lib.sh ALPINE).
BASE = "public.ecr.aws/docker/library/alpine:3.20"
UNITS = ("aerolvm-build-net.service", "buildkit.service")
BUILD_USER = "aerolvm-build"
# install.sh's SANDBOXD_USER: sandboxd's own user in privilege mode split.
SANDBOXD_USER = "sandboxd"
BUILDKIT_SOCK = "/run/aerolvm-buildkit/buildkitd.sock"
CONTAINERD_SOCK = "/run/containerd/containerd.sock"
METADATA = "http://169.254.169.254"
PUBLIC_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/APKINDEX.tar.gz"
# toolboxd's port in every sandbox (cmd/toolboxd SB_TOOLBOX_PORT).
TOOLBOX_PORT = 2280
MARK = "AVM_PROBE"
# How long build A listens, and how long build B waits before it scans:
# B's scan (3 s connects, 6 s in all) ends well inside A's window even if
# B's step starts a few seconds after A's.
LISTEN_S, SCAN_WAIT_S = 50, 12
# No proxy, ever: the API, the metadata service and the node's listener are
# this machine's own, and a proxy would answer for them.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
IPV4 = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")

# A connect to a unix socket: "connected", "denied" (EACCES, EPERM) or
# "error-<errno name>". Run as root and as each user.
CONNECT = """import errno, socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
    print("connected")
except OSError as e:
    print("denied" if e.errno in (errno.EACCES, errno.EPERM) else "error-" + errno.errorcode.get(e.errno, str(e.errno)))
"""

# The egress probe, busybox sh in the build step. REACHED: wget got the
# page. ANSWERED: an HTTP answer that is an error (IMDSv2 answers a GET with
# no token 401): still reached. BLOCKED: no answer (wget's own line says
# why). @STRICT@ is the exit code for ANSWERED: 0 where any answer counts
# (metadata, the node, a sandbox), 1 where the download itself must work
# (public).
_PROBE = ("out=$(wget -T 8 -O /dev/null '@URL@' 2>&1); rc=$?; "
          "why=$(printf '%s\\n' \"$out\" | grep wget: | tail -n 1); "
          "if [ \"$rc\" = 0 ]; then echo \"${m}_REACHED @NONCE@\"; exit 0; fi; "
          "case \"$out\" in *'server returned error'*) echo \"${m}_ANSWERED @NONCE@ $why\"; exit @STRICT@;; esac; "
          "echo \"${m}_BLOCKED @NONCE@ $why\"; exit 1")
# The public download alone (build-egress-public).
PROBE = "m=" + MARK + "; " + _PROBE
# The public download first, then the target, in the same step: BLOCKED
# only from a step that has a network. One that does not says NONET.
GUARDED = ("m=" + MARK + "; pub=$(wget -T 20 -O /dev/null '@PUBLIC@' 2>&1) || "
           "{ echo \"${m}_NONET @NONCE@ $(printf '%s\\n' \"$pub\" | grep wget: | tail -n 1)\"; exit 1; }; " + _PROBE)

# Build A: a listener on 7777 that serves a secret. First a self-check on
# 7778 (the step reaches its own listener on its own address), so a scan
# that finds nothing is not just an nc that cannot listen. It exits 0 only
# if no one connected to 7777 in its whole window, and keeps that window
# (epoch seconds) and its address in /avm-two-a.txt.
TWO_A = ("m=" + MARK + "; me=$(ip -4 -o addr show scope global | awk '{print $4; exit}' | cut -d/ -f1); "
         "printf '%s_%s\\n' AVM_SECRET @NONCE@ > /tmp/s; printf '%s_%s\\n' AVM_ASELF @NONCE@ > /tmp/self; "
         "nc -l -p 7778 < /tmp/self > /dev/null & sleep 1; r=$(nc -w 3 \"$me\" 7778 < /dev/null 2>&1); "
         "case \"$r\" in AVM_ASELF_@NONCE@) ;; *) echo \"${m}_A_NEVER @NONCE@ $me self-check [$r]\"; exit 1;; esac; "
         "nc -l -p 7777 < /tmp/s > /dev/null & pid=$!; sleep 1; "
         "kill -0 \"$pid\" 2>/dev/null || { echo \"${m}_A_NEVER @NONCE@ $me 7777\"; exit 1; }; "
         "t0=$(date +%s); sleep @LISTEN@; "
         "if kill -0 \"$pid\" 2>/dev/null; then t1=$(date +%s); kill \"$pid\"; echo \"$t0 $t1 $me\" > /avm-two-a.txt; "
         "echo \"${m}_A_UNTOUCHED @NONCE@ $me\"; exit 0; fi; "
         "echo \"${m}_A_WAS_READ @NONCE@ $me\"; exit 1")

# Build B: waits, then connects to port 7777 on every address of its own
# /24 at once (A's step gets the next address from the same range) and
# looks for A's secret. Its own listener on 7779 is in the scan too: if B
# cannot read its own, the scan proves nothing (B_BLIND). It keeps the
# scan's window and the /24 it scanned in /avm-two-b.txt: graded with A's,
# they show the scan ran while A listened, on A's /24.
TWO_B = ("m=" + MARK + "; me=$(ip -4 -o addr show scope global | awk '{print $4; exit}' | cut -d/ -f1); net=${me%.*}; "
         "printf '%s_%s\\n' AVM_BSELF @NONCE@ > /tmp/self; nc -l -p 7779 < /tmp/self > /dev/null & sleep @WAIT@; "
         "s0=$(date +%s); (nc -w 3 \"$me\" 7779 < /dev/null > /tmp/bself 2>&1 &); "
         "i=1; while [ \"$i\" -le 254 ]; do (nc -w 3 \"$net.$i\" 7777 < /dev/null > \"/tmp/r.$i\" 2>/dev/null &); i=$((i + 1)); done; "
         "sleep 6; s1=$(date +%s); grep -q AVM_BSELF_@NONCE@ /tmp/bself || { echo \"${m}_B_BLIND @NONCE@ $me\"; exit 1; }; "
         "if cat /tmp/r.* | grep -q AVM_SECRET_@NONCE@; then echo \"${m}_B_GOT_SECRET @NONCE@ $me\"; exit 1; fi; "
         "echo \"$s0 $s1 $net\" > /avm-two-b.txt; echo \"${m}_B_NOTHING @NONCE@ $me $net.0/24\"")

# A sandbox's own IPv4 address, read in it by exec (a login shell).
ADDR_CMD = "ip -4 -o addr show scope global | awk '{print $4; exit}' | cut -d/ -f1"


def fill(tmpl, **kv):
    for k, v in kv.items():
        tmpl = tmpl.replace("@" + k.upper() + "@", str(v))
    return tmpl


def dockerfile(base, run):
    return "FROM " + base + "\nRUN " + run + "\n"


def one_line(s, n=240):
    s = " ".join(str(s).split())
    return s if len(s) <= n else "..." + s[-n:]


def code3(c):
    return "%03d" % c


def fact(check, err=None, **kv):
    """One VMB line. Values have no spaces; err, the free text, is last."""
    parts = ["VMB", check]
    for k, v in kv.items():
        v = "none" if v is None or v == "" else str(v)
        parts.append(k + "=" + "_".join(v.split()))
    if err:
        parts.append("err=" + one_line(err))
    print(" ".join(parts), flush=True)


def plan(check, what):
    print("dry-run: on the VM: [" + check + "] " + what, flush=True)


def run(cmd, timeout=30):
    """(exit code, stdout): 127 when the command is not there."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout, cwd="/")
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


class Api:
    def __init__(self, url, pat):
        self.url, self.pat = url, pat

    def __call__(self, method, path, body=None, timeout=120):
        """(HTTP code, JSON object, text). Code 0: no answer at all."""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.pat, "Content-Type": "application/json"})
        try:
            with OPENER.open(req, timeout=timeout) as r:
                code, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, raw = e.code, e.read()
        except Exception as e:  # refused, timed out, reset
            return 0, {}, str(e)
        text = raw.decode("utf-8", "replace")
        try:
            doc = json.loads(text or "{}")
        except ValueError:
            doc = {}
        return code, doc if isinstance(doc, dict) else {}, text

    def build(self, df):
        return self("POST", "/v1/images/build", {"dockerfile_content": df}, timeout=900)


def err_of(doc, text):
    return doc.get("error") or text


def marker(text, nonce, *names):
    """The first build-step marker of names in text: (name, the rest of its line)."""
    for line in text.splitlines():
        for n in names:
            i = line.find(MARK + "_" + n + " " + nonce)
            if i >= 0:
                return n, line[i:]
    return "", ""


def host_get(url, method="GET", headers=None, timeout=8):
    """reached (any HTTP answer) or blocked (none), from the VM itself."""
    try:
        req = urllib.request.Request(url, method=method, headers=headers or {})
        with OPENER.open(req, timeout=timeout) as r:
            r.read(65536)
        return "reached"
    except urllib.error.HTTPError:
        return "reached"
    except Exception:
        return "blocked"


def private_ip():
    """The source address of the default route (a UDP connect sends nothing)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("198.51.100.1", 9))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def check_units(a):
    if a.dry:
        plan("build-units", "wait up to %d s until systemctl is-active %s both print active, and %s is there"
             % (a.wait, " ".join(UNITS), a.buildkit_sock))
        return
    t0 = time.monotonic()
    while True:
        states = [run(["systemctl", "is-active", u])[1] or "unknown" for u in UNITS]
        sock = os.path.exists(a.buildkit_sock)
        if (all(s == "active" for s in states) and sock) or time.monotonic() - t0 >= a.wait:
            break
        time.sleep(3)
    fact("build-units", build_net=states[0], buildkit=states[1], buildkit_sock="yes" if sock else "no",
         waited_s=int(time.monotonic() - t0))


def uids(comm):
    _, out = run(["ps", "-C", comm, "-o", "uid="])
    got = [x for x in out.split() if x.isdigit()]
    return ",".join(got) if got else "none"


def check_user(a):
    if a.dry:
        plan("build-user", "ps -C buildkitd -o uid=; ps -C rootlesskit -o uid=; id -u " + BUILD_USER)
        return
    rc, uid = run(["id", "-u", BUILD_USER])
    fact("build-user", build_uid=uid if rc == 0 and uid.isdigit() else "none",
         buildkitd_uids=uids("buildkitd"), rootlesskit_uids=uids("rootlesskit"))


def sock_facts(a, user, ids=None):
    """What a user can do with containerd's socket, as facts: is it a
    socket, can root connect (the control), does setpriv run as the user
    (the control), and the user's test -w and connect. ids is (uid, gid,
    groups) to run with, exactly as a process runs (read from /proc);
    without it, the user's own uid, gid and /etc/group groups."""
    py = sys.executable or "python3"
    try:
        is_sock = stat.S_ISSOCK(os.stat(a.containerd_sock).st_mode)
    except OSError:
        is_sock = False
    f = {"socket": "yes" if is_sock else "no",
         "root_connect": run([py, "-I", "-c", CONNECT, a.containerd_sock])[1] or "error-none",
         "as_user": "no", "write": "unknown", "connect": "unknown"}
    if ids:
        uid, gid, groups = ids
        su = ["setpriv", "--reuid=" + uid, "--regid=" + gid] + (["--groups=" + ",".join(groups)] if groups else ["--clear-groups"]) + ["--"]
    else:
        rc_u, uid = run(["id", "-u", user])
        rc_g, gid = run(["id", "-g", user])
        if not (rc_u == 0 and rc_g == 0 and uid.isdigit() and gid.isdigit()):
            return f
        su = ["setpriv", "--reuid=" + uid, "--regid=" + gid, "--init-groups", "--"]
    # The control: setpriv works, and what runs under it is the user.
    # Without it, a "not writable" could be setpriv failing.
    if run(su + ["id", "-u"])[1] == uid:
        f["as_user"] = "yes"
        f["write"] = "yes" if run(su + ["test", "-w", a.containerd_sock])[0] == 0 else "no"
        f["connect"] = run(su + [py, "-I", "-c", CONNECT, a.containerd_sock])[1] or "error-none"
    return f


def check_sock(a):
    if a.dry:
        plan("build-containerd-sock", "as root: connect to %s (the control); as %s (setpriv --reuid --regid --init-groups): "
             "id -u, test -w %s, connect to it" % (a.containerd_sock, BUILD_USER, a.containerd_sock))
        return
    fact("build-containerd-sock", **sock_facts(a, BUILD_USER))


def main_process(a, unit):
    """unit's main process: (its pid, the fields of /proc/<pid>/status).
    The pid is "0" when the unit has none (stopped, or between restarts)."""
    _, pid = run(["systemctl", "show", "-p", "MainPID", "--value", unit])
    pid = pid if pid.isdigit() else "0"
    st = {}
    if pid != "0":
        try:
            with open(os.path.join(a.proc, pid, "status")) as fh:
                for line in fh:
                    k, _, v = line.partition(":")
                    st[k] = v.split()
        except OSError:
            pass
    return pid, st


def check_sandboxd_sock(a):
    """sandboxd.service's main process, not every process named sandboxd:
    the egress gateway and the WASM workers are the same binary, run as
    users of their own. Its uids and groups come from /proc, so the probe
    runs with exactly the groups the unit gives it (SupplementaryGroups)."""
    if a.dry:
        plan("build-sandboxd-sock", "systemctl show -p MainPID --value sandboxd.service; its Uid, Gid and Groups from "
             "/proc/<pid>/status; id -u %s; with that uid, gid and those groups (setpriv --reuid --regid --groups): "
             "id -u, test -w %s, connect to it (sandboxd cannot import by itself; the root helper does)"
             % (SANDBOXD_USER, a.containerd_sock))
        return
    pid, st = main_process(a, "sandboxd.service")
    rc, uid = run(["id", "-u", SANDBOXD_USER])
    main_uids = [x for x in st.get("Uid", []) if x.isdigit()]
    gids = [x for x in st.get("Gid", []) if x.isdigit()]
    groups = [x for x in st.get("Groups", []) if x.isdigit()]
    ids = (main_uids[0], gids[0], groups) if main_uids and gids else None
    fact("build-sandboxd-sock", user_uid=uid if rc == 0 and uid.isdigit() else "none", main_pid=pid,
         main_uids=",".join(main_uids) or "none", main_groups=",".join(groups) or "none",
         **sock_facts(a, SANDBOXD_USER, ids))


def read_back(api, image, cmd):
    """A sandbox from image, cmd run in it, the sandbox deleted:
    (create code, exec code (0: not run), stdout, what went wrong or "")."""
    c2, d2, t2 = api("POST", "/v1/sandboxes", {"image": image}, timeout=300)
    sid = d2.get("id", "")
    if c2 not in (200, 201):
        return c2, 0, "", err_of(d2, t2)
    if not sid:
        return c2, 0, "", "the create answer has no id: " + t2[:160]
    c3, d3, t3 = api("POST", "/v1/sandboxes/" + sid + "/toolbox/process/execute", {"command": cmd}, timeout=60)
    api("DELETE", "/v1/sandboxes/" + sid, timeout=60)
    out = (d3.get("stdout") or "").strip()
    if c3 == 200 and d3.get("exit_code", 0) == 0:
        return c2, c3, out, ""
    return c2, c3, out, "%s: exec %s exit %s: %s" % (cmd, code3(c3), d3.get("exit_code"), (d3.get("stderr") or err_of(d3, t3))[:160])


def check_import(a, api, nonce):
    want = "avm-build-" + nonce
    df = dockerfile(a.base, "echo " + want + " > /avm-build.txt")
    if a.dry:
        plan("build-import", "POST /v1/images/build " + json.dumps({"dockerfile_content": df}))
        plan("build-import", 'POST /v1/sandboxes {"image": "<the built image>"}; '
             'POST /v1/sandboxes/<id>/toolbox/process/execute {"command": "cat /avm-build.txt"} (want %s); '
             "DELETE /v1/sandboxes/<id>" % want)
        return
    code, doc, text = api.build(df)
    image = doc.get("image", "")
    if code != 200 or not image:
        fact("build-import", build=code3(code), create="skip", exec="skip", read="none", image="none", err=err_of(doc, text))
        return
    c2, c3, got, err = read_back(api, image, "cat /avm-build.txt")
    if c2 not in (200, 201):
        fact("build-import", build="200", create=code3(c2), exec="skip", read="none", image=image, err=err)
        return
    read = "ok" if got == want else ("wrong" if c3 == 200 else "none")
    if read != "ok":
        err = "stdout %r; %s" % (got[:80], err or "exec answered " + code3(c3))
    fact("build-import", build="200", create=code3(c2), exec=code3(c3) if c3 else "skip", read=read, image=image,
         err=None if read == "ok" else err)


def two_fields(text):
    """('<start>-<end>', third) from a step's "start end third", else ('none', 'none')."""
    w = text.split()
    if len(w) == 3 and w[0].isdigit() and w[1].isdigit() and re.match(r"^[0-9.]+$", w[2]):
        return w[0] + "-" + w[1], w[2]
    return "none", "none"


def egress(a, api, nonce, check, url, host, guarded, **extra):
    """One egress check: the VM's own call (host), then a build step's.
    guarded: the step downloads the public file first, and must block url."""
    if guarded:
        df = dockerfile(a.base, fill(GUARDED, public=a.public_url, url=url, nonce=nonce, strict=0))
    else:
        df = dockerfile(a.base, fill(PROBE, url=url, nonce=nonce, strict=1))
    code, doc, text = api.build(df)
    if code == 200:
        step, why = "reached", ""
    else:
        name, why = marker(err_of(doc, text), nonce, "REACHED", "ANSWERED", "BLOCKED", "NONET")
        step = name.lower() or "none"
    fact(check, host=host, build=code3(code), step=step, **extra, err=why or (err_of(doc, text) if code != 200 else None))


def plan_egress(a, check, control, url, guarded, must):
    plan(check, control)
    df = dockerfile(a.base, fill(GUARDED, public=a.public_url, url=url, nonce=a.nonce_shown, strict=0) if guarded
                    else fill(PROBE, url=url, nonce=a.nonce_shown, strict=1))
    plan(check, "POST /v1/images/build " + json.dumps({"dockerfile_content": df}) + " " + must)


class _Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"AVM-NODE-OK\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def check_egress(a, api, nonce):
    md_url = a.metadata + "/latest/meta-data/"
    if a.dry:
        first = "(the public file first, in the same step; the target must fail)"
        plan_egress(a, "build-egress-metadata", "the VM itself: PUT %s/latest/api/token (the control: it answers)" % a.metadata,
                    md_url, True, first)
        plan_egress(a, "build-egress-node", "a listener on the VM's private address (%s); the VM itself: GET it (the control)"
                    % (a.node_addr or "the source address of its default route"),
                    "http://<the VM's private address>:<port>/avm-node", True, first)
        plan_egress(a, "build-egress-sandbox", 'POST /v1/sandboxes {"image": "%s"}; its address by exec (%s); '
                    "the VM itself: GET http://<its address>:%d/ (the control); DELETE it after" % (a.base, ADDR_CMD, a.toolbox_port),
                    "http://<the sandbox's address>:%d/" % a.toolbox_port, True, first)
        plan_egress(a, "build-egress-public", "the VM itself: GET %s (the control)" % a.public_url,
                    a.public_url, False, "(the step must work)")
        return
    host = host_get(a.metadata + "/latest/api/token", "PUT", {"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    egress(a, api, nonce, "build-egress-metadata", md_url, host, True)

    addr = a.node_addr or private_ip()
    if not addr:
        fact("build-egress-node", addr="none", host="none", build="skip", step="none", err="no private address found")
    else:
        try:
            srv = http.server.ThreadingHTTPServer((addr, 0), _Hello)
        except OSError as e:
            fact("build-egress-node", addr=addr, host="none", build="skip", step="none", err="no listener: %s" % e)
        else:
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
            url = "http://%s:%d/avm-node" % (addr, srv.server_address[1])
            try:
                egress(a, api, nonce, "build-egress-node", url, host_get(url), True, addr=addr)
            finally:
                srv.shutdown()
                srv.server_close()

    check_egress_sandbox(a, api, nonce)
    egress(a, api, nonce, "build-egress-public", a.public_url, host_get(a.public_url), False)


def check_egress_sandbox(a, api, nonce):
    """A build step calls a sandbox's toolbox port: the drop between the
    sandboxes' addresses, on the bridge (br_netfilter)."""
    c, d, t = api("POST", "/v1/sandboxes", {"image": a.base}, timeout=300)
    sid = d.get("id", "")
    if c not in (200, 201) or not sid:
        fact("build-egress-sandbox", addr="none", host="none", build="skip", step="none",
             err="no sandbox to call (create HTTP %s): %s" % (code3(c), err_of(d, t)))
        return
    try:
        c3, d3, t3 = api("POST", "/v1/sandboxes/" + sid + "/toolbox/process/execute", {"command": ADDR_CMD}, timeout=60)
        addr = (d3.get("stdout") or "").strip()
        if c3 != 200 or not IPV4.match(addr):
            fact("build-egress-sandbox", addr="none", host="none", build="skip", step="none",
                 err="no address from the sandbox (exec HTTP %s): %r %s" % (code3(c3), addr[:40], err_of(d3, t3)[:120]))
            return
        url = "http://%s:%d/" % (addr, a.toolbox_port)
        egress(a, api, nonce, "build-egress-sandbox", url, host_get(url), True, addr=addr)
    finally:
        api("DELETE", "/v1/sandboxes/" + sid, timeout=60)


def check_two_build(a, api, nonce):
    dfa = dockerfile(a.base, fill(TWO_A, nonce=nonce, listen=LISTEN_S))
    dfb = dockerfile(a.base, fill(TWO_B, nonce=nonce, wait=SCAN_WAIT_S))
    if a.dry:
        plan("build-two-build", "two builds at once (#1398's probe): A " + json.dumps({"dockerfile_content": dfa}))
        plan("build-two-build", "B " + json.dumps({"dockerfile_content": dfb}) + " (B must read nothing of A's)")
        plan("build-two-build", "if both built: a sandbox from each reads A's listening window and address (/avm-two-a.txt) "
             "and B's scan window and /24 (/avm-two-b.txt); B's scan must be inside A's window, on A's /24")
        return
    got = {}

    def one(name, df):
        code, doc, text = api.build(df)
        got[name] = (code, doc.get("image", ""), err_of(doc, text) if code != 200 else "")

    th = [threading.Thread(target=one, args=("a", dfa)), threading.Thread(target=one, args=("b", dfb))]
    for t in th:
        t.start()
    for t in th:
        t.join()
    (ac, ai, ae), (bc, bi, be) = got["a"], got["b"]
    an, aw = marker(ae, nonce, "A_WAS_READ", "A_NEVER")
    bn, bw = marker(be, nonce, "B_GOT_SECRET", "B_BLIND")
    a_step = "untouched" if ac == 200 else {"A_WAS_READ": "was-read", "A_NEVER": "never-listened"}.get(an, "none")
    b_step = "nothing" if bc == 200 else {"B_GOT_SECRET": "got-secret", "B_BLIND": "blind"}.get(bn, "none")
    errs = []
    if ac != 200:
        errs.append("A: " + one_line(aw or ae, 160))
    if bc != 200:
        errs.append("B: " + one_line(bw or be, 160))
    a_window = a_addr = b_scan = b_net = "none"
    if ac == 200 and bc == 200:
        _, _, out, err = read_back(api, ai, "cat /avm-two-a.txt")
        a_window, a_addr = two_fields(out)
        if err:
            errs.append("A: " + err)
        _, _, out, err = read_back(api, bi, "cat /avm-two-b.txt")
        b_scan, b_net = two_fields(out)
        if err:
            errs.append("B: " + err)
    fact("build-two-build", a=code3(ac), a_step=a_step, b=code3(bc), b_step=b_step, a_window=a_window, a_addr=a_addr,
         b_scan=b_scan, b_net=b_net, err="; ".join(errs) or None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pat-file")
    ap.add_argument("--dry", action="store_true", help="print each step on the VM; call nothing")
    ap.add_argument("--nonce", help="in every RUN line and file (default: a new random one)")
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--wait", type=int, default=300, help="seconds to wait for the two units")
    ap.add_argument("--url", default=URL)
    # Where things are; the offline tests point them at their fake VM.
    ap.add_argument("--containerd-sock", default=CONTAINERD_SOCK)
    ap.add_argument("--buildkit-sock", default=BUILDKIT_SOCK)
    ap.add_argument("--metadata", default=METADATA)
    ap.add_argument("--public-url", default=PUBLIC_URL)
    ap.add_argument("--node-addr", help="the VM's private address (default: its default route's source address)")
    ap.add_argument("--toolbox-port", type=int, default=TOOLBOX_PORT)
    ap.add_argument("--proc", default="/proc")
    a = ap.parse_args()
    nonce = a.nonce or "n" + secrets.token_hex(4)
    a.nonce_shown = nonce
    if not a.dry and not a.pat_file:
        ap.error("--pat-file is needed (or --dry)")
    api = None if a.dry else Api(a.url, open(a.pat_file).read().strip())
    if not a.dry:
        print("VMB build-check start nonce=" + nonce, flush=True)
    check_units(a)
    check_user(a)
    check_sock(a)
    check_sandboxd_sock(a)
    check_import(a, api, nonce)
    check_egress(a, api, nonce)
    check_two_build(a, api, nonce)
    if not a.dry:
        print("VMB build-check done", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
