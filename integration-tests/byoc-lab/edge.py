# edge.py: one of the BYOC lab's stand-ins for Aerol's edge. It listens
# on a port (443) on the kind Docker network and passes each connection,
# bytes untouched, to cell A's NodePort. TLS stays end to end: the link
# and the join check the cell's CA, never this hop. lab.sh runs one per
# entry (link, join, API), each a container with an address of its own,
# so cell B reaches A only on 443.
#
#   python -u edge.py <listen port> <upstream host> <upstream port> [<cert> <key>]
#
# With a certificate and its key, it serves TLS and passes the plain bytes
# on, as Aerol's real API entry serves HTTPS. Proxy mode (BYOC_LAB_EGRESS=
# proxy, #2128) runs the API's forwarder so: HTTPS_PROXY covers only
# https:// URLs, so B's operator would reach a plain http:// API only
# straight, and in proxy mode B's firewall shuts that.
#
# Each connection is logged ("conn <n> from <addr>"), so the lab can show
# that B's traffic went through here. Listen port 0 takes a free port; the
# first line names it.
import socket
import sys
import threading

LISTEN = int(sys.argv[1])
UP = (sys.argv[2], int(sys.argv[3]))

if len(sys.argv) == 6:
    # asyncio, not a thread per direction: two threads may not read and
    # write one TLS connection at once.
    import asyncio
    import ssl

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[4], sys.argv[5])
    count = 0

    async def copy(r, w):
        try:
            while d := await r.read(65536):
                w.write(d)
                await w.drain()
        except (OSError, ssl.SSLError):
            pass
        finally:
            w.close()

    async def conn(r, w):
        global count
        count += 1
        print(f"conn {count} from {w.get_extra_info('peername')[0]}", flush=True)
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(*UP), 10)
        except (OSError, asyncio.TimeoutError) as e:
            print(f"edge: upstream: {e}", flush=True)
            w.close()
            return
        await asyncio.gather(copy(r, uw), copy(ur, w))

    async def main():
        srv = await asyncio.start_server(conn, "0.0.0.0", LISTEN, ssl=ctx, backlog=512)
        print(f"edge: :{srv.sockets[0].getsockname()[1]} -> {UP[0]}:{UP[1]} (TLS)", flush=True)
        await srv.serve_forever()

    asyncio.run(main())
    sys.exit(0)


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
print(f"edge: :{srv.getsockname()[1]} -> {UP[0]}:{UP[1]}", flush=True)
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
