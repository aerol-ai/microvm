# edge.py: one of the BYOC lab's stand-ins for Aerol's edge. It listens
# on a port (443) on the kind Docker network and passes each connection,
# bytes untouched, to cell A's NodePort. TLS stays end to end: the link
# and the join check the cell's CA, never this hop. lab.sh runs one per
# entry (link, join, API), each a container with an address of its own,
# so cell B reaches A only on 443.
#
#   python -u edge.py <listen port> <upstream host> <upstream port>
#
# Each connection is logged ("conn <n> from <addr>"), so the lab can show
# that B's traffic went through here.
import socket
import sys
import threading

LISTEN = int(sys.argv[1])
UP = (sys.argv[2], int(sys.argv[3]))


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


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", LISTEN))
srv.listen(512)
print(f"edge: :{LISTEN} -> {UP[0]}:{UP[1]}", flush=True)
n = 0
while True:
    c, addr = srv.accept()
    n += 1
    print(f"conn {n} from {addr[0]}", flush=True)
    try:
        u = socket.create_connection(UP, timeout=10)
        u.settimeout(None)
    except OSError as e:
        print(f"edge: upstream: {e}", flush=True)
        c.close()
        continue
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
