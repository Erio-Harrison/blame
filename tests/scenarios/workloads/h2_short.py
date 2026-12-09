#!/usr/bin/env python3
"""HTTP/2 by hand, for what the usual clients and servers do not do.

  h2_short.py server PORT
      Answers every stream that ends its request with status 200 and the
      trailer grpc-status: 0. Any number of streams a connection.

  h2_short.py calls PORT N GAP [PATH]
      N connections one after the other, GAP seconds apart, one call each
      (stream 1), each closed when its answer is in: the kernel gives the
      next one the socket address the last one had.

  h2_short.py headers PORT CONNS N BYTES WAIT
      CONNS connections at once. Each makes one call, waits WAIT seconds
      (for an agent to attach in), then N - 1 more, every one with a header
      the server has not seen before, BYTES long, that it is told to index.
"""
import os
import socket
import sys
import threading
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HEADERS, SETTINGS = 1, 4
END_STREAM, END_HEADERS = 1, 4


def frame(kind, flags, sid, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + payload


def integer(value, bits, first=0):
    """HPACK's integer, in a prefix of `bits` bits under the bits of `first`."""
    limit = (1 << bits) - 1
    if value < limit:
        return bytes([first | value])
    out, value = bytes([first | limit]), value - limit
    while value >= 128:
        out += bytes([value & 127 | 128])
        value >>= 7
    return out + bytes([value])


def request_block(path, extra=b""):
    # :method POST, :scheme http, :path as a literal with the indexed name.
    return b"\x83\x86\x04" + integer(len(path), 7) + path + extra


def serve(conn):
    # :status 200, then a trailer block with grpc-status: 0 that ends the stream.
    buf, started = b"", False
    while True:
        data = conn.recv(65536)
        if not data:
            break
        buf += data
        if not started:
            if len(buf) < len(PREFACE):
                continue
            buf, started = buf[len(PREFACE):], True
            conn.sendall(frame(SETTINGS, 0, 0))
        out = b""
        while len(buf) >= 9:
            length = int.from_bytes(buf[:3], "big")
            if len(buf) < 9 + length:
                break
            kind, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big")
            buf = buf[9 + length:]
            if kind == HEADERS and flags & END_STREAM:
                out += frame(HEADERS, END_HEADERS, sid, b"\x88")
                out += frame(HEADERS, END_HEADERS | END_STREAM, sid, b"\x00\x0bgrpc-status\x010")
        if out:
            conn.sendall(out)
    conn.close()


def server(port):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


def answered(sock):
    got = b""
    while b"grpc-status" not in got:
        data = sock.recv(65536)
        if not data:
            raise SystemExit("the server closed the connection")
        got += data


def calls(port, count, gap, path):
    opening = PREFACE + frame(SETTINGS, 0, 0)
    opening += frame(HEADERS, END_HEADERS | END_STREAM, 1, request_block(path))
    for _ in range(count):
        time.sleep(gap)
        sock = socket.create_connection(("127.0.0.1", port))
        sock.sendall(opening)
        answered(sock)
        sock.close()
    print(f"calls={count}")


def headers(port, conns, count, size, wait):
    def call(sock, sid):
        value = os.urandom(size // 2).hex().encode()
        # Literal with incremental indexing, new name.
        extra = b"\x40\x07x-token" + integer(len(value), 7) + value
        block = request_block(b"/big.S/Call", extra)
        sock.sendall(frame(HEADERS, END_HEADERS | END_STREAM, sid, block))
        answered(sock)

    def run():
        sock = socket.create_connection(("127.0.0.1", port))
        sock.sendall(PREFACE + frame(SETTINGS, 0, 0))
        call(sock, 1)
        time.sleep(wait)
        for i in range(1, count):
            call(sock, 2 * i + 1)
        sock.close()

    threads = [threading.Thread(target=run) for _ in range(conns)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print(f"calls={conns * count}")


def main():
    mode, port = sys.argv[1], int(sys.argv[2])
    if mode == "server":
        server(port)
    elif mode == "calls":
        path = sys.argv[5].encode() if len(sys.argv) > 5 else b"/short.S/Call"
        calls(port, int(sys.argv[3]), float(sys.argv[4]), path)
    elif mode == "headers":
        headers(port, int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
