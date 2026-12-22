#!/usr/bin/env python3
"""Servers whose requests pass between threads, or whose bytes the program never holds.

    http_relay.py serve PORT chain:N   the thread that reads a request hands it through N queues,
                                       a thread on each; the last computes us= microseconds and
                                       writes the response. The threads between only pass it on.
    http_relay.py serve PORT splice    thread per connection; the 64 KB body goes out of a pipe
                                       with splice, never written by the server
    http_relay.py serve PORT eof       thread per connection; computes us= microseconds, answers
                                       without a length and closes: the close is the response's end
    http_relay.py loadeof PORT COUNT US
                                       COUNT requests /relay?us=US, a connection each, read to its end
    http_relay.py load PORT COUNT GAP_MS US
                                       two requests /warm, then COUNT keep-alive requests
                                       /relay?us=US, GAP_MS apart
    http_relay.py check LOG PORT COUNT US
                                       blame's `req` lines for that port (blame_kv.py): prints
                                       relay seen=N over=N cpu_low=N
        seen: requests listed; over: those given more time than they lasted (a thread's idle
        wait from before the request counted in); cpu_low: those with under 80% of US on a CPU.
"""
import os
import queue
import socket
import sys
import threading
import time
import urllib.parse


def spin(us):
    end = time.thread_time_ns() + us * 1000
    while time.thread_time_ns() < end:
        pass


def request(conn, buf):
    while b"\r\n\r\n" not in buf:
        data = conn.recv(65536)
        if not data:
            return None, b""
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    query = urllib.parse.urlparse(head.split(b" ")[1].decode()).query
    return {k: int(v[0]) for k, v in urllib.parse.parse_qs(query).items()}, rest


def serve_splice(conn):
    rest = b""
    while True:
        args, rest = request(conn, rest)
        if args is None:
            break
        r, w = os.pipe()
        os.write(w, b"x" * 65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
        left = 65536
        while left:
            left -= os.splice(r, conn.fileno(), left)
        os.close(r)
        os.close(w)
    conn.close()


def serve_eof(conn):
    args, _ = request(conn, b"")
    if args is not None:
        spin(args.get("us", 0))
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok\n")
    conn.close()


def serve(port, mode):
    if mode == "eof":
        handle = serve_eof
    elif mode.startswith("chain:"):
        hops = int(mode.split(":")[1])
        queues = [queue.Queue() for _ in range(hops)]

        def hop(i):
            while True:
                conn, args, done = queues[i].get()
                if i + 1 < hops:
                    queues[i + 1].put((conn, args, done))
                    continue
                spin(args.get("us", 0))
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
                done.put(None)

        for i in range(hops):
            threading.Thread(target=hop, args=(i,), daemon=True).start()

        def handle(conn):
            rest, done = b"", queue.Queue()
            while True:
                args, rest = request(conn, rest)
                if args is None:
                    conn.close()
                    return
                queues[0].put((conn, args, done))
                done.get()
    else:
        handle = serve_splice
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        conn, _ = s.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def load(port, count, gap_ms, us):
    s = socket.create_connection(("127.0.0.1", port))
    buf = b""
    # The first requests find threads the agent has not seen run yet (where it cannot
    # look them up before they do): they go by another path and are not judged.
    for i in range(count + 2):
        s.sendall(b"GET /%s?us=%d HTTP/1.1\r\nHost: l\r\n\r\n" % (b"warm" if i < 2 else b"relay", us))
        while b"\r\n\r\n" not in buf:
            buf += s.recv(65536)
        head, _, buf = buf.partition(b"\r\n\r\n")
        want = int(head.lower().split(b"content-length:")[1].split(b"\r\n")[0])
        while len(buf) < want:
            buf += s.recv(65536)
        buf = buf[want:]
        time.sleep(gap_ms / 1000)
    s.close()


def loadeof(port, count, us):
    for _ in range(count):
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"GET /relay?us=%d HTTP/1.1\r\nHost: l\r\n\r\n" % us)
        while s.recv(65536):
            pass
        s.close()


def check(log, port, us):
    seen = over = cpu_low = 0
    for line in open(log, errors="replace"):
        if not line.startswith("req ") or 'line="GET /relay"' not in line:
            continue
        f = dict(kv.split("=", 1) for kv in line.split(' line="')[0].split()[1:])
        if int(f["lport"]) != port:
            continue
        seen += 1
        lasted = int(f["end_ns"]) - int(f["start_ns"])
        parts = sum(int(f[k]) for k in ("cpu_ns", "irq_ns", "runq_ns", "blocked_down_ns", "blocked_client_ns",
                                        "blocked_io_ns", "blocked_mem_ns", "blocked_fsvc_ns", "blocked_other_ns"))
        # Two threads have the request for a moment at each handing on: that much may be over.
        if parts > lasted + 1_000_000:
            over += 1
        if int(f["cpu_ns"]) + int(f["irq_ns"]) < us * 800:
            cpu_low += 1
    print(f"relay seen={seen} over={over} cpu_low={cpu_low}")


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]), sys.argv[3])
    elif sys.argv[1] == "loadeof":
        loadeof(*map(int, sys.argv[2:5]))
    elif sys.argv[1] == "load":
        load(*map(int, sys.argv[2:6]))
    else:
        check(sys.argv[2], int(sys.argv[3]), int(sys.argv[5]))
