"""h2_split_check.py TRUTH ORACLE AGENT_LOG

go_truth -h2 under `blame` (key=value lines) with go_sched_oracle.sh beside it:
per request, joined by trace id (the H lines) and the handler goroutine's
number, `before_handler_runnable_ns` (the handler's waits for a thread before
it first ran for the request) against the oracle's sum of the same goroutine's
waits from being made runnable to being run, up to its handler's start.

Prints key=value:
  requests   requests joined by trace id
  unknown    of them, without before_handler_runnable_ns
  compared   with an oracle line too (bpftrace may drop some)
  blame_us   mean before_handler_runnable_ns of those
  oracle_us  mean of the oracle's
  within     % within 5% or 50 us of the oracle
  over       requests whose before_handler_runnable_ns is more than their before_handler_ns
"""
import re
import sys

truth = {}
for line in open(sys.argv[1]):
    f = line.split()
    if f and f[0] == "H":
        fields = dict(p.split("=", 1) for p in f[3:])
        truth[f[1]] = int(fields.get("goid", 0))
oracle = {}
for line in open(sys.argv[2]):
    f = line.split()
    if len(f) == 3 and f[0] == "E":
        oracle[int(f[1])] = int(f[2])
n = unknown = over = 0
rows = []
for line in open(sys.argv[3], errors="replace"):
    if not line.startswith("req "):
        continue
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in truth:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)}
    n += 1
    ours = d.get("before_handler_runnable_ns", -1)
    if ours < 0:
        unknown += 1
        continue
    over += ours > d.get("before_handler_ns", 0)
    if truth[t] in oracle:
        rows.append((ours, oracle[truth[t]]))
k = max(len(rows), 1)
within = sum(abs(a - b) <= max(50_000, b // 20) for a, b in rows)
print(f"requests={n} unknown={unknown} compared={len(rows)} blame_us={sum(a for a, _ in rows) // k // 1000} "
      f"oracle_us={sum(b for _, b in rows) // k // 1000} within={100 * within / k:.2f} over={over}")
