#!/usr/bin/env python3
"""Threads that all sleep until the same moment, on one CPU.

    sleepers.py THREADS SECONDS [BORN_EVERY_MS]

Each thread sleeps until SECONDS after the start, to the nanosecond the same
for all (clock_nanosleep with an absolute time), then until the process is
killed. Their timers are on one CPU and run out together, so one timer
interrupt wakes them all: for an agent attached meanwhile, as many threads it
has not seen yet, first seen being woken, inside an interrupt.

With BORN_EVERY_MS the threads are not all there at the start: one is
started every so many milliseconds until a second before that moment, so
some are born at every point of an agent's attaching, also between its look
at the threads there are and its first sight of new ones.
"""
import ctypes
import os
import sys
import threading
import time

CLOCK_MONOTONIC = 1
TIMER_ABSTIME = 1


class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]


def main():
    threads, seconds = int(sys.argv[1]), float(sys.argv[2])
    os.sched_setaffinity(0, {0})
    libc = ctypes.CDLL(None, use_errno=True)
    at = time.clock_gettime_ns(time.CLOCK_MONOTONIC) + int(seconds * 1e9)
    until = Timespec(at // 10**9, at % 10**9)

    def one():
        libc.clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ctypes.byref(until), None)
        time.sleep(3600)

    every = float(sys.argv[3]) / 1e3 if len(sys.argv) > 3 else 0
    for _ in range(threads):
        if every and time.clock_gettime_ns(time.CLOCK_MONOTONIC) > at - 10**9:
            break
        threading.Thread(target=one, daemon=True).start()
        time.sleep(every)
    time.sleep(3600)


if __name__ == "__main__":
    main()
