"""down_check.py SERVER_LOG BACKEND_LOG AGENT_LOG

A gRPC server whose handlers call a backend (the servers in tests/tools, with
BACKEND set): per call, joined by trace id, the call of the backend `blame`
(key=value lines) timed for it, against how long the server says that call
took (`D <trace id> <ns>`) and how long the backend's handler ran (`T` lines).

Prints key=value:
  made      calls of the backend the server made
  n         of them, calls of the server blame reported with their trace id
  once      of those, with exactly one downstream call timed
  ok        of those, its wait no less than the backend's handler ran and no
            more than the server's call took, 50 us of slack
"""
import re
import sys

server_log, back_log, agent_log = sys.argv[1:4]
made = {}
for line in open(server_log):
    f = line.split()
    if len(f) == 3 and f[0] == "D":
        made[f[1]] = int(f[2])
back = {}
for line in open(back_log):
    f = line.split()
    if len(f) > 6 and f[0] == "T":
        back[f[1]] = int(f[6]) - int(f[5])
n = once = ok = 0
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    t = t[-1] if t else None
    if t not in made or t not in back:
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)}
    n += 1
    if d.get("down_calls", 0) == 1:
        once += 1
        ok += back[t] - 50_000 <= d.get("down_wait_ns", 0) <= made[t] + 50_000
if not n:
    sys.exit("no call joined")
print(f"made={len(made)} n={n} once={once} ok={ok}")
