#!/usr/bin/env python3
"""The interrupt time blame gives requests against the kernel's own tracepoints.

    irq_check.py SLOW_RAW ORACLE

SLOW_RAW: `blame` as key=value lines (blame_kv.py) on a server with a thread per connection, whose
threads are on a CPU for requests only. ORACLE: what tools/irq_oracle.bt
printed for the same process over the same time: per thread, how long its
CPU handled interrupts while it was the current thread, and how much of that
in stretches of 200 us and more.

Prints `requests threads irq_us oracle_us err_pct threads_ok long_reqs
long_us oracle_long oracle_long_us`: the first six without the long ones
(blame: requests with 200 us of interrupts or more; the oracle: stretches
that long), summed over the threads that served any request (the one that
accepts connections serves none), the difference in percent, and how many
threads are within 10% (or 100 us). Then how many long ones each saw, and
their time. And `parts_off`: the requests whose parts (on a CPU, interrupts,
waiting for one, blocked) do not add up to their time to the nanosecond,
which they must on this server: the programs on interrupts run in the
middle of the others, and when they changed what those were charging (a
clock read before the interrupt, used after it), 23 requests in 1.17 million
had up to twice their time on a CPU.

Why the long ones are apart. The two tools' programs run on the same events,
one after the other, each reading the clock for itself. On a virtual machine
an interrupt now and then arrives with milliseconds gone before its handler
begins, and when that happens between the two programs of one event, the one
that had read the clock counts those milliseconds in the stretch and the
other does not. Measured with two programs on softirq_entry (707,000 events
in 30 s under this load): under 1 us between them for 96%, over 100 us 35
times, up to 6.4 ms; at softirq_exit 18 times. A stretch both saw whole
they time alike (7,686 us against 7,715). So a thread's total was off by one
such stretch in most runs, either way, and no check of the totals could be
exact. Without them every thread was within 0 to 4.4% in the nine runs
looked at, all on blame's side: what the oracle's programs cost, which run
inside blame's stretches. (Blame attached first; with the oracle started
while blame was still attaching, between its exits and its entries, blame
is 20% under on every thread.)

The long ones cannot be compared by their time, for the reason above; their
number has to be alike (a request counts once however many stretches it had,
and a few have 200 us from short ones only), which is what would show
interrupts left open or never seen: within a factor of two and ten.
"""
import collections
import re
import sys

LONG_NS = 200_000


def main():
    text = open(sys.argv[2]).read()

    def per_thread(name):
        return {int(tid): int(v) for tid, v in re.findall(rf"@{name}\[(\d+)\]: (\d+)", text)}

    oracle, oracle_long, oracle_long_n = per_thread("ns"), per_thread("long_ns"), per_thread("long_n")
    blame = collections.Counter()
    requests = long_reqs = long_ns = parts_off = 0
    for line in open(sys.argv[1], errors="replace"):
        if not line.startswith("req "):
            continue
        d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", " " + line.partition(' line="')[0])}
        requests += 1
        parts = d["cpu_ns"] + d["irq_ns"] + d["runq_ns"] + sum(
            v for k, v in d.items() if k.startswith("blocked_") and k != "blocked_fsvc_lock_ns")
        parts_off += parts != d["observed_ns"]
        if d["irq_ns"] >= LONG_NS:
            long_reqs += 1
            long_ns += d["irq_ns"]
            blame[d["tid"]] += 0
        else:
            blame[d["tid"]] += d["irq_ns"]
    tids = sorted(blame)
    short = {tid: oracle.get(tid, 0) - oracle_long.get(tid, 0) for tid in tids}
    seen = sum(blame.values())
    truth = sum(short.values())
    ok = sum(abs(blame[tid] - short[tid]) <= max(short[tid] // 10, 100_000) for tid in tids)
    err = 100.0 * (seen - truth) / truth if truth else float("nan")
    print(f"requests={requests} threads={len(tids)} irq_us={seen // 1000} oracle_us={truth // 1000} "
          f"err_pct={err:.2f} threads_ok={ok} long_reqs={long_reqs} long_us={long_ns // 1000} "
          f"oracle_long={sum(oracle_long_n.get(tid, 0) for tid in tids)} "
          f"oracle_long_us={sum(oracle_long.get(tid, 0) for tid in tids) // 1000} parts_off={parts_off}")


if __name__ == "__main__":
    main()
