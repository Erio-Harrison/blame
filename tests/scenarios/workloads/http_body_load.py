#!/usr/bin/env python3
"""Keep-alive POST load whose bodies arrive in three parts, a pause apart.

    http_body_load.py PORT CONNS SECS PATH BODY_BYTES PAUSE_US

One connection per thread. Each request: the head and the first third of the
body, PAUSE_US later the second, PAUSE_US later the last, then the whole
response is read. A server that hands the body to another goroutine or task
to read has that one waiting for the client while its handler waits for it:
from the second part on, as one that has read some of the request already.
"""
import socket
import sys
import threading
import time


def one(port, secs, path, size, pause):
    s = socket.create_connection(("127.0.0.1", port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    head = f"POST {path} HTTP/1.1\r\nHost: t\r\nContent-Length: {size}\r\n\r\n".encode()
    third = size // 3
    body = b"x" * size
    until = time.monotonic() + secs
    buf = b""
    while time.monotonic() < until:
        s.sendall(head + body[:third])
        time.sleep(pause)
        s.sendall(body[third:2 * third])
        time.sleep(pause)
        s.sendall(body[2 * third:])
        while b"\r\n\r\n" not in buf:
            more = s.recv(65536)
            if not more:
                return
            buf += more
        head_end = buf.index(b"\r\n\r\n") + 4
        length = 0
        for line in buf[:head_end].split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        while len(buf) < head_end + length:
            more = s.recv(65536)
            if not more:
                return
            buf += more
        buf = buf[head_end + length:]
        time.sleep(0.001)
    s.close()


def main():
    port, conns, secs = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
    path, size, pause = sys.argv[4], int(sys.argv[5]), int(sys.argv[6]) / 1e6
    threads = [threading.Thread(target=one, args=(port, secs, path, size, pause)) for _ in range(conns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
