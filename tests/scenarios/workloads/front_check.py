"""front_check.py FRONT_LOG AGENT_LOG

A tokio front whose requests call out (tests/tools/tonic_truth/src/front.rs):
/c over an HTTP/2 connection all requests share, /k from a task of the
request's own that computes first and then reads the answer off a connection
itself. Per request, joined by trace id: how long the front says the call
took against what `blame` (key=value lines) put under waker_down, the wait
for a downstream answer that reached the handler through another task.

/a is /c followed by a line written and flushed through tokio's blocking
pool, which the front times too: what the request is told it waited for the
disk (the blocking pool and waker_disk) is no more than that write took.

Prints key=value, for each of the paths (c_, k_, a_):
  n         requests joined
  call_us   mean time the call took, by the front
  down_us   mean parked_waker_down_ns
  down_pct  waker_down / call, in total
  over      requests where waker_down is more than the call took, 300 us of
            slack: time counted as the wait for the answer that was not
  k_pre_us  mean time the helper computed before it called
  a_disk_over  /a requests told they waited for the disk (parked_blocking_ns +
            parked_waker_disk_ns) more than the write took, 300 us of slack
  a_audit_us  mean time the write took, by the front
  c_long_n  /c requests whose call took 50 ms or more
  c_long_low  of them, those with waker_down under 80% of the call
"""
import re
import sys

front_log, agent_log = sys.argv[1:3]
front = {}
for line in open(front_log):
    f = line.split()
    if len(f) == 5 and f[0] == "F" and f[2] in ("/c", "/k", "/a"):
        front[f[1]] = (f[2][1], int(f[3]), int(f[4]))
s = {p: dict(n=0, call=0, down=0, over=0, pre=0) for p in "cka"}
disk_over = 0
long_n = long_low = 0
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in front:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)}
    path, call, pre = front[t]
    down = d.get("parked_waker_down_ns", 0)
    a = s[path]
    a["n"] += 1
    a["call"] += call
    a["down"] += down
    a["pre"] += pre
    a["over"] += down > call + 300_000
    if path == "a":
        disk_over += d.get("parked_blocking_ns", 0) + d.get("parked_waker_disk_ns", 0) > pre + 300_000
    if path == "c" and call >= 50_000_000:
        long_n += 1
        long_low += down * 10 < call * 8
if not any(a["n"] for a in s.values()):
    sys.exit("no request joined")
out = [f"calls={len(front)}"]
for p, a in s.items():
    n = max(a["n"], 1)
    out.append(f"{p}_n={a['n']} {p}_call_us={a['call'] // n // 1000} {p}_down_us={a['down'] // n // 1000} "
               f"{p}_down_pct={100 * a['down'] / max(a['call'], 1):.1f} {p}_over={a['over']}")
out.append(f"k_pre_us={s['k']['pre'] // max(s['k']['n'], 1) // 1000} c_long_n={long_n} c_long_low={long_low}")
out.append(f"a_disk_over={disk_over} a_audit_us={s['a']['pre'] // max(s['a']['n'], 1) // 1000}")
print(" ".join(out))
