#!/usr/bin/env python3
"""The interrupt time blame gives requests against the kernel's own tracepoints.

    irq_check.py SLOW_RAW ORACLE

SLOW_RAW: `blame slow --raw` on a server with a thread per connection, whose
threads are on a CPU for requests only. ORACLE: what tools/irq_oracle.bt
printed for the same process over the same time: per thread, how long its
CPU handled interrupts while it was the current thread.

Prints `requests threads irq_us oracle_us err_pct threads_ok`: blame's irq_ns
summed over all requests, the oracle's total, the difference in percent, and
how many threads are within 10% (or 100 us). The two tools' programs run on
the same events and count each other's time: a few percent either way.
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
    tids = sorted(set(blame) | {tid for tid, ns in oracle.items() if ns > 100_000})
    seen = sum(blame.values())
    truth = sum(oracle.get(tid, 0) for tid in tids)
    ok = sum(abs(blame[tid] - oracle.get(tid, 0)) <= max(oracle.get(tid, 0) // 10, 100_000) for tid in tids)
    err = 100.0 * (seen - truth) / truth if truth else float("nan")
    print(f"requests={requests} threads={len(tids)} irq_us={seen // 1000} oracle_us={truth // 1000} "
          f"err_pct={err:.2f} threads_ok={ok}")


if __name__ == "__main__":
    main()
