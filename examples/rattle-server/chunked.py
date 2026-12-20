#!/usr/bin/env python3
"""Send the front server two chunked requests and say what came back.

    examples/rattle-server/build.sh /tmp/server
    examples/rattle-server/chunked.py /tmp/server

The first is an honest POST /save of one chunk of 3 bytes. The second is the
one of hyper's test for CVE-2021-32714: its chunk says it is
0xf0000000000000003 bytes long, and after 3 bytes and the last chunk comes the
text of a GET /compute. Two answers to it mean that text was served as a
second request. Uses ports 9451 and 9452.
"""
import re
import socket
import subprocess
import sys
import tempfile
import time

HEAD = b"POST /save HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
BODIES = {
    "honest": b"3\r\nabc\r\n0\r\n\r\n",
    "overflow": b"f0000000000000003\r\nabc\r\n0\r\n\r\nGET /compute HTTP/1.1\r\nHost: x\r\n\r\n",
}

with tempfile.TemporaryDirectory() as work:
    for name, body in BODIES.items():
        server = subprocess.Popen(
            [sys.argv[1], "-role", "front", "-addr", "9451", "-backend", "9452",
             "-file", work + "/saved", "-log", work + "/log"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        time.sleep(0.4)
        got = b""
        with socket.create_connection(("127.0.0.1", 9451)) as conn:
            conn.settimeout(2)
            conn.sendall(HEAD + body)
            try:
                while data := conn.recv(4096):
                    got += data
            except (socket.timeout, ConnectionError):
                pass
        time.sleep(0.2)
        code = server.poll()
        if code is None:
            server.kill()
        said = server.stderr.read().decode().strip().replace("\n", ": ")
        answers = [m.decode() for m in re.findall(rb"HTTP/1\.1 [0-9]+ [A-Za-z ]+", got)]
        state = "still running" if code is None else f"ended ({code})"
        print(f"{name}: answers {answers}, server {state}" + (f", said: {said}" if said else ""))
        server.wait()
