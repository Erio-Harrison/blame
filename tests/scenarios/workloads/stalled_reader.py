#!/usr/bin/env python3
"""stalled_reader.py STALL_S EVERY_S: copy stdin to stdout; every EVERY_S, read
nothing for STALL_S (a reader that falls behind, a disk that is busy)."""
import os
import sys
import time

stall, every = float(sys.argv[1]), float(sys.argv[2])
due = time.monotonic() + every
while True:
    data = os.read(0, 1 << 16)
    if not data:
        break
    os.write(1, data)
    if time.monotonic() >= due:
        time.sleep(stall)
        due = time.monotonic() + every
