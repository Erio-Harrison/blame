#!/usr/bin/env python3
"""Requests whose client does not read the response for a while.

    http_slow_reader.py PORT CONNS COUNT PATH PAUSE_US

One connection per thread, with a small receive buffer and small segments, so
a response of a megabyte does not fit between the two ends. Each of COUNT
requests: the request is sent, nothing is read for PAUSE_US, then the whole
response is read. The server's write of the body waits for the client for
about that long.
"""
import socket
import sys
import threading
import time


def one(port, count, path, pause):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1400)
    s.connect(("127.0.0.1", port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    request = f"GET {path} HTTP/1.1\r\nHost: t\r\n\r\n".encode()
    buf = b""
    for _ in range(count):
        s.sendall(request)
        time.sleep(pause)
        while b"\r\n\r\n" not in buf:
            buf += s.recv(65536)
        head, _, buf = buf.partition(b"\r\n\r\n")
        left = int(head.lower().split(b"content-length:")[1].split(b"\r\n")[0]) - len(buf)
        while left > 0:
            left -= len(s.recv(min(left, 65536)))
        buf = b""
    s.close()


def main():
    port, conns, count = (int(a) for a in sys.argv[1:4])
    path, pause = sys.argv[4], int(sys.argv[5]) / 1e6
    threads = [threading.Thread(target=one, args=(port, count, path, pause)) for _ in range(conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
