# proxy.py: the BYOC lab's stand-in for a customer's HTTP CONNECT proxy
# (#2128). With BYOC_LAB_EGRESS=proxy, B's firewall lets B's nodes out
# only to it. The gateways' links, the joins and B's operator's API calls
# each ask it for a tunnel ("CONNECT host:443") and run their own TLS
# inside it, so it sees only the host and port. It tunnels to the allowed
# ports alone (443 by default), as a strict proxy does: another port gets
# 403, and a request that is not CONNECT gets 405.
#
#   python -u proxy.py <listen port> [<allowed port>...]
#
# It logs each tunnel ("connect <n> from <addr> to <host:port>") and each
# refusal ("refused <n> from <addr> ..."), so the lab can show what went
# through it. It logs no header: a Proxy-Authorization header holds a
# password. Listen port 0 takes a free port; the first line names it.
import socket
import sys
import threading

LISTEN = int(sys.argv[1])
ALLOWED = {int(p) for p in sys.argv[2:]} or {443}
lock = threading.Lock()


def log(msg):
    with lock:
        print(msg, flush=True)


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def answer(c, status):
    try:
        c.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
    except OSError:
        pass
    c.close()


def serve(c, src, n):
    # The request head: its first line names the tunnel. A client may send
    # its first bytes for the tunnel right behind it; they go on to the host.
    c.settimeout(10)
    head = b""
    try:
        while b"\r\n\r\n" not in head:
            d = c.recv(4096)
            if not d or len(head) > 16384:
                raise OSError("no request head")
            head += d
    except OSError as e:
        log(f"refused {n} from {src}: {e}")
        c.close()
        return
    head, rest = head.split(b"\r\n\r\n", 1)
    parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
    if len(parts) != 3 or parts[0] != "CONNECT":
        log(f"refused {n} from {src}: {parts[0] if parts else 'an empty line'}, not CONNECT")
        answer(c, "405 Method Not Allowed")
        return
    target = parts[1]
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    if not host or not port.isdigit() or int(port) not in ALLOWED:
        log(f"refused {n} from {src} to {target}: not an allowed port")
        answer(c, "403 Forbidden")
        return
    try:
        u = socket.create_connection((host, int(port)), timeout=10)
    except OSError as e:
        log(f"failed {n} from {src} to {target}: {e}")
        answer(c, "502 Bad Gateway")
        return
    log(f"connect {n} from {src} to {target}")
    try:
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest:
            u.sendall(rest)
    except OSError:
        c.close()
        u.close()
        return
    c.settimeout(None)
    u.settimeout(None)
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    pipe(u, c)


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", LISTEN))
srv.listen(512)
log(f"proxy: :{srv.getsockname()[1]}, CONNECT to port {' '.join(map(str, sorted(ALLOWED)))}")
k = 0
while True:
    c, addr = srv.accept()
    k += 1
    threading.Thread(target=serve, args=(c, addr[0], k), daemon=True).start()
