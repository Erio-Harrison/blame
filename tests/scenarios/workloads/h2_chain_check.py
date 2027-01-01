"""h2_chain_check.py FRONT_LOG BACKEND_LOG AGENT_LOG

A front whose requests call a backend over one shared HTTP/2 connection
(tests/tools/grpc_go_truth/front), short of CPU. Per request, joined by trace
id: what the front waited past the backend's handler (its call's end less the
handler's end) against what `blame` as key=value lines (blame_kv.py) put under waker_cpu, late and
waker_gc.

Prints key=value:
  calls         calls the front logged
  n             requests joined
  after_us      mean time from the backend's handler end to the call's end
  waker_us      mean parked_waker_cpu_ns, late_us: mean parked_late_ns,
                gc_us: mean parked_waker_gc_ns
  explained_pct (waker + late + gc) / after, in total
  over          requests where waker + late + gc is more than the request
                less the backend's handler, 50 us of slack: time counted that
                was the backend's. The request from no earlier than the
                front's handler before it on its connection ended: what the
                front did before the call is the request's too, and net/http
                takes the start of the next request in while it is still
                ending the one before (it waits there for its background
                reader, which may wait for a CPU).
                When the backend sent the headers first (an H line), the
                body later: more than the request took to reach the handler,
                from the headers' sending to when the front had them, and
                from the later of that and the handler's end to the call's
                end.
  early         requests blame started before that: before the client could
                have sent them (a newer front only).
  timed         requests with downstream calls timed (`downstream` in a call
                record): a write and the reads after it, which on an HTTP/2
                connection are no call.
  once          requests with exactly one, wait_ok: those of them whose wait
                is no less than the backend's handler took and no more than
                the front's call (50 us of slack).

  once          requests with one call timed
  wait_ok       of those, the call's wait is no less than the backend took
                and no more than the front's call (50 us of slack)
  first_n       requests with one call timed whose backend sent headers first
  first_ok      of those, the first of the answer is told no earlier than the
                backend sent the headers and no later than the front had them

What `over` cannot see: time put in the wrong place while the total stays
within those bounds. The backend stamps the headers' and the handler's end
when its Flush and Write return, a little before its connection's goroutine
writes them: the bounds are that much wide, never narrow. With the headers
sent first, explained_pct means little (its `after` is not where the
request's last data came).
"""
import re
import sys

front_log, back_log, agent_log = sys.argv[1:4]
front = {}
bound = {}
for line in open(front_log):
    f = line.split()
    if f and f[0] == "C":
        # The request's start, no earlier than this (an older front: its call's).
        front[f[1]] = (int(f[6]) if len(f) > 6 else int(f[2]), int(f[3]), int(f[4]) if len(f) > 4 else 0)
        if len(f) > 6:
            bound[f[1]] = int(f[6])
back = {}
headers = {}
for line in open(back_log):
    f = line.split()
    # The h2c backend's H trace sent (grpc_go_truth's server has H lines of its own).
    if len(f) == 3 and f[0] == "H":
        headers[f[1]] = int(f[2])
    if f and f[0] == "T":
        # grpc_go_truth's server: T trace method status goroutine start end ...;
        # the h2c backend: T trace start end.
        back[f[1]] = (int(f[2]), int(f[3])) if len(f) == 4 else (int(f[5]), int(f[6]))
n = after = waker = late = gc = over = early = timed = once = wait_ok = first_n = first_ok = 0
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    # The request line comes quoted before the trace id: what it held is not
    # a field, the last trace= is.
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in front or t not in back:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)}
    (c0, c1, got), (b0, b1) = front[t], back[t]
    if c1 <= b1:
        continue
    w, l, g = d.get("parked_waker_cpu_ns", 0), d.get("parked_late_ns", 0), d.get("parked_waker_gc_ns", 0)
    n += 1
    after += c1 - b1
    waker += w
    late += l
    gc += g
    if t in headers and got:
        allowed = (b0 - c0) + max(got - headers[t], 0) + max(c1 - max(got, b1), 0)
    else:
        allowed = (c1 - c0) - (b1 - b0)
    over += w + l + g > allowed + 50_000
    early += t in bound and d.get("start_ns", bound[t]) < bound[t]
    timed += d.get("down_calls", 0) > 0
    once += d.get("down_calls", 0) == 1
    # From the call's write to the last of its answer read: within the call as the front timed it.
    wait_ok += d.get("down_calls", 0) == 1 and b1 - b0 - 50_000 <= d.get("down_wait_ns", 0) <= c1 - c0 + 50_000
    # The first of its answer: no earlier than the backend sent its headers, no later than the front had them.
    if t in headers and got and d.get("down_calls", 0) == 1:
        first_n += 1
        first_ok += headers[t] - b0 - 50_000 <= d.get("down_service_ns", 0) <= got - c0 + 50_000
if not n:
    sys.exit("no request joined")
print(f"calls={len(front)} n={n} after_us={after // n // 1000} waker_us={waker // n // 1000} late_us={late // n // 1000} "
      f"gc_us={gc // n // 1000} explained_pct={100 * (waker + late + gc) / max(after, 1):.1f} over={over} early={early} timed={timed} once={once} wait_ok={wait_ok} first_n={first_n} first_ok={first_ok}")
