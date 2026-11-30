"""h2_chain_check.py FRONT_LOG BACKEND_LOG AGENT_LOG

A front whose requests call a backend over one shared HTTP/2 connection
(tests/tools/grpc_go_truth/front), short of CPU. Per request, joined by trace
id: what the front waited past the backend's handler (its call's end less the
handler's end) against what `blame slow --raw` put under waker_cpu and late.

Prints key=value:
  n             requests joined
  after_us      mean time from the backend's handler end to the call's end
  waker_us      mean parked_waker_cpu_ns, late_us: mean parked_late_ns
  explained_pct (waker + late) / after, in total
  over          requests where waker + late is more than the call less the
                handler, 50 us of slack: time counted that was the backend's
"""
import re
import sys

front_log, back_log, agent_log = sys.argv[1:4]
front = {}
for line in open(front_log):
    f = line.split()
    if f and f[0] == "C":
        front[f[1]] = (int(f[2]), int(f[3]))
back = {}
for line in open(back_log):
    f = line.split()
    if f and f[0] == "T":
        # grpc_go_truth's server: T trace method status goroutine start end ...;
        # the h2c backend: T trace start end.
        back[f[1]] = (int(f[2]), int(f[3])) if len(f) == 4 else (int(f[5]), int(f[6]))
n = after = waker = late = over = 0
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
    (c0, c1), (b0, b1) = front[t], back[t]
    if c1 <= b1:
        continue
    w, l = d.get("parked_waker_cpu_ns", 0), d.get("parked_late_ns", 0)
    n += 1
    after += c1 - b1
    waker += w
    late += l
    over += w + l > (c1 - c0) - (b1 - b0) + 50_000
if not n:
    sys.exit("no request joined")
print(f"n={n} after_us={after // n // 1000} waker_us={waker // n // 1000} late_us={late // n // 1000} "
      f"explained_pct={100 * (waker + late) / max(after, 1):.1f} over={over}")
