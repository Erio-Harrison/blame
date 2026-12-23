"""goh2_check.py SERVER_LOG AGENT_LOG

Go's own HTTP/2 server (tests/tools/go_truth/h2.go): what each handler says
it did against what `blame` (key=value lines) says of the request, joined by
trace id. A figure matches within a tenth of the server's, or 100 us.

Prints key=value:
  truth         requests the server logged
  once          of them, reported exactly once
  timed_pct     of those, with their time followed
  cpu_n, cpu_ok_pct, cpu_err_pct
                the handler's CPU (on_cpu + interrupts): requests compared,
                share that match, (sum agent - sum server) / server
  sleep_n, sleep_ok_pct     time.Sleep against off_thread sleep
  chan_n, chan_ok_pct       a wait on a channel against off_thread channel,
                            less chan_base_us: every handler also waits on
                            channels for its response to be written, after
                            it has returned, which the server cannot time;
                            taken as the median of off_thread channel over
                            the requests that wait on no channel of their own
  sync_n, sync_ok_pct       a wait for a mutex against off_thread sync
  kids_n, kids_exact_pct    requests that spawned goroutines: all counted
  kid_cpu_ok_pct, kid_cpu_err_pct
                            what those took against the spawned units' CPU
"""
import collections
import re
import sys

server_log, agent_log = sys.argv[1:3]
truth = {}
for line in open(server_log):
    f = line.split()
    if len(f) > 3 and f[0] == "H":
        truth[f[1]] = {k: int(v) for k, v in (p.split("=") for p in f[3:])}
seen = collections.defaultdict(list)
for line in open(agent_log, errors="replace"):
    if not line.startswith("req "):
        continue
    head = line.partition(' line="')[0]
    t = re.findall(r" trace=(\w+)", line)
    if t and t[-1] in truth:
        seen[t[-1]].append({k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", head)})


def within(k, t):
    return abs(k - t) <= max(100_000, t // 10)


def pct(part, whole):
    return 100.0 * part / whole if whole else float("nan")


once = [(truth[t], ks[0]) for t, ks in seen.items() if len(ks) == 1]
timed = [(t, k) for t, k in once if k["observed_ns"] + k["retro_ns"] > 0]
out = [f"truth={len(truth)} once={len(once)} timed_pct={pct(len(timed), len(once)):.2f}"]


def compare(name, pairs, err=False):
    ok = sum(within(k, t) for k, t in pairs)
    text = f"{name}_n={len(pairs)} {name}_ok_pct={pct(ok, len(pairs)):.2f}"
    if err:
        total = sum(t for _, t in pairs)
        text += f" {name}_err_pct={pct(sum(k for k, _ in pairs) - total, total):.2f}"
    out.append(text)


compare("cpu", [(k["cpu_ns"] + k.get("irq_ns", 0), t["cpu"]) for t, k in timed], err=True)
compare("sleep", [(k["parked_sleep_ns"], t["sleep"]) for t, k in timed if t["sleep"]])
written = sorted(k["parked_channel_ns"] for t, k in timed if not t["chan"])
base = written[len(written) // 2] if written else 0
compare("chan", [(max(k["parked_channel_ns"] - base, 0), t["chan"]) for t, k in timed if t["chan"]])
out.append(f"chan_base_us={base // 1000}")
compare("sync", [(k["parked_sync_ns"], t["sync"]) for t, k in timed if t["sync"]])
kids = [(t, k) for t, k in timed if t["kids"]]
out.append(f"kids_n={len(kids)} kids_exact_pct={pct(sum(k['helpers'] == t['kids'] for t, k in kids), len(kids)):.2f}")
compare("kid_cpu", [(k["helper_cpu_ns"], t["kidcpu"]) for t, k in kids], err=True)
print(" ".join(out))
