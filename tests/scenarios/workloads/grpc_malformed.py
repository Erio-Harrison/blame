#!/usr/bin/env python3
"""gRPC calls spoken by hand, with requests the server refuses in between.

    grpc_malformed.py PORT CONNECTIONS ROUNDS

On every connection, each round is one write of three requests: a call, a
request without `:method`, a call. A server refuses the middle one when it
decodes it (RST_STREAM), before any handler exists for it, and serves the
other two. Every call has a trace id of its own and asks the handler
(helloworld.Greeter/SayHello of the ground-truth servers) to compute for a
time that differs from its neighbours'.

Prints `sent=<calls> answered=<calls answered> refused=<requests reset>`.
"""

import os
import socket
import struct
import sys
import threading

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, RST, SETTINGS, PING = 0, 1, 3, 4, 6
END_STREAM, ACK, END_HEADERS = 1, 1, 4


def frame(kind, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


def block(fields):
    """A header block of literals that are not indexed."""
    out = b""
    for name, value in fields:
        out += b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value
    return out


def request(sid, cpu_us, refused):
    trace = os.urandom(16).hex()
    fields = [
        (b":scheme", b"http"),
        (b":path", b"/helloworld.Greeter/SayHello"),
        (b":authority", b"localhost"),
        (b"content-type", b"application/grpc"),
        (b"te", b"trailers"),
        (b"traceparent", f"00-{trace}-{sid:016x}-01".encode()),
    ]
    if not refused:
        fields.insert(0, (b":method", b"POST"))
    name = f"{cpu_us},0,0,0".encode()
    message = b"\x0a" + bytes([len(name)]) + name
    body = b"\x00" + struct.pack(">I", len(message)) + message
    return frame(HEADERS, END_HEADERS, sid, block(fields)) + frame(DATA, END_STREAM, sid, body)


def connection(port, rounds, totals):
    sock = socket.create_connection(("127.0.0.1", port))
    sock.sendall(PREFACE + frame(SETTINGS, 0, 0))
    buf = b""
    sent = answered = refused = 0
    sid = 1
    for round_ in range(rounds):
        sock.sendall(
            request(sid, 300 + 200 * (round_ % 3), False)
            + request(sid + 2, 0, True)
            + request(sid + 4, 1300 + 200 * (round_ % 3), False)
        )
        sid += 6
        sent += 2
        want = (answered + 2, refused + 1)
        while (answered, refused) != want:
            while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
                more = sock.recv(65536)
                if not more:
                    totals.append((sent, answered, refused))
                    return
                buf += more
            size, kind, flags = int.from_bytes(buf[:3], "big"), buf[3], buf[4]
            payload, buf = buf[9 : 9 + size], buf[9 + size :]
            if kind == SETTINGS and not flags & ACK:
                sock.sendall(frame(SETTINGS, ACK, 0))
            elif kind == PING and not flags & ACK:
                sock.sendall(frame(PING, ACK, 0, payload))
            elif kind == HEADERS and flags & END_STREAM:
                answered += 1
            elif kind == RST:
                refused += 1
    totals.append((sent, answered, refused))
    sock.close()


def main():
    port, connections, rounds = (int(v) for v in sys.argv[1:4])
    totals = []
    threads = [threading.Thread(target=connection, args=(port, rounds, totals)) for _ in range(connections)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"sent={sum(t[0] for t in totals)} answered={sum(t[1] for t in totals)} refused={sum(t[2] for t in totals)}")


if __name__ == "__main__":
    main()
