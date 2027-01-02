"""front_check.py FRONT_LOG AGENT_LOG [BACKEND_LOG...]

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

With the backends' logs (T lines: when each call's handler ran), for the
requests that made one call over a shared HTTP/2 connection (/c, /c2, /h):
  own_n     requests joined
  own_once  of them, those with exactly one call timed
  own_ok    of those, the call's wait is no less than the backend took and
            no more than the front's call, 50 us of slack
"""
import re
import sys

front_log, agent_log = sys.argv[1:3]
back = {}
for back_log in sys.argv[3:]:
    for line in open(back_log):
        f = line.split()
        if len(f) > 6 and f[0] == "T":
            back[f[1]] = int(f[6]) - int(f[5])
front = {}
own = {}
for line in open(front_log):
    f = line.split()
    if len(f) == 5 and f[0] == "F" and f[2] in ("/c", "/c2", "/h") and f[1] in back:
        own[f[1]] = int(f[3])
    if len(f) == 5 and f[0] == "F" and f[2] in ("/c", "/k", "/a"):
        front[f[1]] = (f[2][1], int(f[3]), int(f[4]))
s = {p: dict(n=0, call=0, down=0, over=0, pre=0) for p in "cka"}
disk_over = 0
long_n = long_low = 0
own_n = own_once = own_ok = 0
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in front and t not in own:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)}
    if t in own:
        own_n += 1
        if d.get("down_calls", 0) == 1:
            own_once += 1
            own_ok += back[t] - 50_000 <= d.get("down_wait_ns", 0) <= own[t] + 50_000
    if t not in front:
        continue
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
if not own_n and not any(a["n"] for a in s.values()):
    sys.exit("no request joined")
out = [f"calls={len(front)} own_n={own_n} own_once={own_once} own_ok={own_ok}"]
for p, a in s.items():
    n = max(a["n"], 1)
    out.append(f"{p}_n={a['n']} {p}_call_us={a['call'] // n // 1000} {p}_down_us={a['down'] // n // 1000} "
               f"{p}_down_pct={100 * a['down'] / max(a['call'], 1):.1f} {p}_over={a['over']}")
out.append(f"k_pre_us={s['k']['pre'] // max(s['k']['n'], 1) // 1000} c_long_n={long_n} c_long_low={long_low}")
out.append(f"a_disk_over={disk_over} a_audit_us={s['a']['pre'] // max(s['a']['n'], 1) // 1000}")
print(" ".join(out))
