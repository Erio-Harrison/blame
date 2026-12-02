#!/usr/bin/env python3
"""The interrupt time blame gives requests against the kernel's own tracepoints.

    irq_check.py SLOW_RAW ORACLE

SLOW_RAW: `blame slow --raw` on a server with a thread per connection, whose
threads are on a CPU for requests only. ORACLE: what tools/irq_oracle.bt
printed for the same process over the same time: per thread, how long its
CPU handled interrupts while it was the current thread.

Prints `requests threads irq_us oracle_us err_pct threads_ok`: blame's irq_ns
summed over all requests, the oracle's total over the threads that served
any (the one that accepts connections serves none), the difference in
percent, and how many of those threads are within 10% (or 100 us).

How close the two can be: their programs run on the same events, one after
the other, and each counts the other's time (measured: +0.6 to +3.3% in all
with blame attached first, 2 to 5% less with the oracle first; started while
blame was still attaching, between its exits and its entries, the oracle is
ahead on one and behind on the other, and blame is 20% under on every
thread). The number of stretches agrees within 1%. On a virtual machine one
thread in a run now and then is off by milliseconds, either way: a single
stretch one tool timed far longer than the other, as when the machine stands
still between the two programs of one event. So: the total, and most
threads, not each one.
"""
import collections
import re
import sys


def main():
    text = open(sys.argv[2]).read()
    oracle = {int(tid): int(ns) for tid, ns in re.findall(r"@ns\[(\d+)\]: (\d+)", text)}
    blame = collections.Counter()
    requests = 0
    for line in open(sys.argv[1], errors="replace"):
        if not line.startswith("req "):
            continue
        d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", " " + line.partition(' line="')[0])}
        blame[d["tid"]] += d["irq_ns"]
        requests += 1
    tids = sorted(blame)
    seen = sum(blame.values())
    truth = sum(oracle.get(tid, 0) for tid in tids)
    ok = sum(abs(blame[tid] - oracle.get(tid, 0)) <= max(oracle.get(tid, 0) // 10, 100_000) for tid in tids)
    err = 100.0 * (seen - truth) / truth if truth else float("nan")
    print(f"requests={requests} threads={len(tids)} irq_us={seen // 1000} oracle_us={truth // 1000} "
          f"err_pct={err:.2f} threads_ok={ok}")


if __name__ == "__main__":
    main()
