#!/usr/bin/env python3
"""What blame says the kernel spent reclaiming memory for each request, next
to what the kernel's own tracepoints saw.

    reclaim_check.py TRUTH ORACLE KV

TRUTH: the server's lines (tools/reclaim_truth): id tid begin end.
ORACLE: tools/reclaim_oracle.bt's `R tid begin end on_cpu asleep runq kind`.
KV: blame's `req` lines (blame_kv.py).

A reclaim is a request's when it ran on the handler's thread from the
handler's start to the request's end as blame saw it (the response is sent
after the handler has said it is done, and that can reclaim too). Prints one
line of key=value:

    requests      requests the server answered
    timed         of those, the ones blame gave a time split
    with          of those, the ones a reclaim ran in
    truth_cpu_us  what those reclaims ran on a CPU, by the tracepoints
    reclaim_us    what blame says of those requests' on_cpu was reclaim
    irq_us        blame's interrupt time of those requests (the tracepoints'
                  time on a CPU has it, blame's reclaim does not)
    without_us    blame's reclaim on the requests no reclaim ran in
    over          requests whose reclaim is more than their on_cpu
"""
import re
import sys
from collections import defaultdict

truth_path, oracle_path, kv_path = sys.argv[1:4]

truth = {}
for line in open(truth_path):
    parts = line.split()
    if len(parts) == 4:
        truth[parts[0]] = (int(parts[1]), int(parts[2]), int(parts[3]))

reclaims = defaultdict(list)
for line in open(oracle_path):
    if line.startswith("R "):
        _, tid, begin, end, cpu = line.split()[:5]
        reclaims[int(tid)].append((int(begin), int(end), int(cpu)))

kv = {}
for line in open(kv_path):
    if not line.startswith("req "):
        continue
    m = re.search(r'line="GET /work/(\d+)"', line)
    if not m:
        continue
    fields = dict(f.split("=", 1) for f in line.split() if "=" in f and not f.startswith(("line=", "path=", "trace=")))
    kv[m.group(1)] = fields

out = dict(requests=len(truth), timed=0, with_=0, truth_cpu_us=0, reclaim_us=0, irq_us=0, without_us=0, over=0)
for rid, (tid, t0, t1) in truth.items():
    f = kv.get(rid)
    # Untimed (no handler followed): nothing is said of where its time went.
    if not f or int(f.get("cpu_ns", 0)) + int(f.get("runq_ns", 0)) == 0:
        continue
    out["timed"] += 1
    reclaim = int(f.get("reclaim_ns", 0))
    if reclaim > int(f["cpu_ns"]):
        out["over"] += 1
    end = int(f["end_ns"])
    mine = [r for r in reclaims.get(tid, []) if r[0] >= t0 and r[1] <= end]
    if mine:
        out["with_"] += 1
        out["truth_cpu_us"] += sum(r[2] for r in mine) // 1000
        out["reclaim_us"] += reclaim // 1000
        out["irq_us"] += int(f.get("irq_ns", 0)) // 1000
    else:
        out["without_us"] += reclaim // 1000

print(" ".join(f"{k.rstrip('_')}={v}" for k, v in out.items()))
