#!/usr/bin/env python3
"""Whether a run's windows, its total and its records say the same requests.

    windows_check.py JSON PORT

JSON: `blame --json --list 0 --above 0 --interval N --duration D` of a load that went on past
the end of the run. Of the requests on PORT, prints
    windows n=N short=N over_s=S total_over_s=S service=N service_total=N methods=N methods_total=N
            calls=N finished=N same=0|1
n: windows; short: those shorter than asked (the last may be); over_s: their lengths added up;
service, methods: requests in the windows' `service` and `method` records; *_total: in the
run's; calls: `call` records; finished: the kernel side's count; same: all six are one number.
"""
import json
import sys

recs = []
for line in open(sys.argv[1], errors="replace"):
    if line.startswith("{"):
        recs.append(json.loads(line))
port = int(sys.argv[2])
calls = [r for r in recs if r["type"] == "call" and r["server_port"] == port]
others = sum(r["type"] == "call" and r["server_port"] != port for r in recs)
services = {c["service"] for c in calls}


def of(kind, scope, field):
    return [r for r in recs if r["type"] == kind and r["scope"] == scope and r["service"] in services], field


def total(kind, scope, field):
    rows, _ = of(kind, scope, field)
    return sum(r[field] for r in rows)


windows = [r for r in recs if r["type"] == "health" and r["scope"] == "window"]
lengths = sorted({r["over_ns"] for r in recs if r["type"] in ("service", "method") and r["scope"] == "window"})
asked = (windows[0]["window_s"] if windows else 0) * 1e9
run = [r["over_ns"] for r in recs if r["type"] == "service" and r["scope"] == "total"]
finished = [r for r in recs if r["type"] == "health" and r["scope"] == "total"][-1]["requests"]["finished"]
figures = [total("service", "window", "requests"), total("service", "total", "requests"),
           total("method", "window", "calls"), total("method", "total", "calls"), len(calls), finished - others]
print(f"windows n={len(windows)} short={sum(l < 0.95 * asked for l in lengths)} "
      f"over_s={sum(lengths) / 1e9:.2f} total_over_s={(run[0] if run else 0) / 1e9:.2f} "
      f"service={figures[0]} service_total={figures[1]} methods={figures[2]} methods_total={figures[3]} "
      f"calls={figures[4]} finished={figures[5]} same={int(len(set(figures)) == 1)}")
