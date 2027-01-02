#!/usr/bin/env python3
"""resp_check.py BACK_LOG AGENT_LOG HD_US [nobody]

When a response's first byte and the first byte of its body were written
(`response` of a call record), against the backend of grpc_go_truth's front
(`front back`), called with hd=HD_US: it sends the headers, logs when (H),
waits HD_US, writes the body and logs its handler's end (T). Joined by trace
id. Prints one line of key=value:

    n          requests joined
    head_ok    of those, with the first byte written within 500 us of H (the
               server logs it when its Flush returns: after the write over
               HTTP/1.1, a little before its connection's goroutine writes
               the frame over HTTP/2)
    body_ok    with the body's first byte no less than HD_US after H, and no
               more than a millisecond after the handler's end
    last_ok    with the last write no earlier than the body's first byte and
               no later than the request's end
    gap_ok     with the longest time between two writes the one from the first
               byte to the body's first, and no less than HD_US (less the
               500 us the first byte may be after H)
    head_us    the median of the first byte, since the request's start
    body_us    the median of the body's first byte, since the first byte

With `nobody` the backend sent no body after the headers (nb=1): body_ok
counts the responses told to have none, last_ok those whose last write is
between the first byte and the request's end, gap_ok those whose longest gap
is from the first byte on and no less than HD_US.
"""
import re
import statistics
import sys

back_log, agent_log, hd = sys.argv[1], sys.argv[2], int(sys.argv[3]) * 1000
nobody = len(sys.argv) > 4 and sys.argv[4] == "nobody"
sent, ended = {}, {}
for line in open(back_log):
    f = line.split()
    if len(f) == 3 and f[0] == "H":
        sent[f[1]] = int(f[2])
    elif len(f) == 4 and f[0] == "T":
        ended[f[1]] = int(f[3])
n = head_ok = body_ok = last_ok = gap_ok = 0
heads, bodies = [], []
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in sent or t not in ended:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", line.partition(' line="')[0])}
    first, body, last = d["resp_first_ns"], d["resp_body_ns"], d["resp_last_ns"]
    n += 1
    head_ok += first > 0 and abs(sent[t] - (d["start_ns"] + first)) <= 500_000
    if nobody:
        body_ok += body == 0
        last_ok += first <= last <= d["end_ns"] - d["start_ns"]
        gap_ok += d["resp_gap_at_ns"] == first and d["resp_gap_ns"] >= hd - 500_000
        heads.append(first)
        continue
    body_ok += body > 0 and d["start_ns"] + body >= sent[t] + hd and d["start_ns"] + body <= ended[t] + 1_000_000
    last_ok += body <= last <= d["end_ns"] - d["start_ns"]
    gap_ok += d["resp_gap_at_ns"] == first and hd - 500_000 <= d["resp_gap_ns"] == body - first
    heads.append(first)
    bodies.append(body - first)
med = lambda v: int(statistics.median(v)) // 1000 if v else 0
print(f"n={n} head_ok={head_ok} body_ok={body_ok} last_ok={last_ok} gap_ok={gap_ok} head_us={med(heads)} body_us={med(bodies)}")
