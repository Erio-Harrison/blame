# Using blame

What blame is run with and what it shows. What each figure means and how it
is taken is in [measures.md](measures.md).

## Running it

blame needs root, Linux 5.17 or newer (6.4 on arm64) and a kernel with BTF
(`/sys/kernel/btf/vmlinux`). On a kernel built without BTF, pass a BTF file
for it (e.g. from BTFHub) with `--btf PATH`. blame also needs tracefs
(`/sys/kernel/tracing`), where its tracepoints are found.

In a container, run it privileged and give it the host's tracefs
(`-v /sys/kernel/tracing:/sys/kernel/tracing`); the host's PID namespace is
not needed, but then it sees only the processes of its own and of the
namespaces under it (containers started from where it runs, as from a WSL2
distribution).

```shell
sudo blame --above 100             # requests slower than 100 ms, and where the time went
sudo blame --above 100 --where     # and where in its code each request waited
sudo blame --tui                   # a screen kept up to date instead of lines
sudo blame --json --duration 30    # JSON, one record a line: the slowest requests,
                                   # summaries by method, what was lost
blame --json-fields                # what the JSON fields mean
```

Without `--pid`, blame follows the Go and tokio processes that listen for or
accept TCP connections, and says which servers it found and does not
follow. One started later is followed from when blame has looked at it,
within a second of its first connection; its requests before that are not
reported. A process named with `--pid` is followed whatever
it is: one that is neither Go nor tokio by thread, which is right only where
a request stays on one thread. `--threads-only` without `--pid` follows
every server by thread.

## Options

| Option | What it does |
| --- | --- |
| `--above MS` | Show requests that took at least this many milliseconds. Default: 100. |
| `--pid PID` | Trace only this process, whatever its runtime; may be given more than once. |
| `--duration SECS` | Stop after this many seconds. Default: run until interrupted. |
| `--interval SECS` | Seconds between summaries; 0 prints one only on exit. Default: 10, or 2 with `--tui`. |
| `--rows N` | Services to show per summary; the rest are left out. Default: 20. |
| `--json` | Everything as JSON, one object per line: slow requests, summaries by service and by method, what was found out about each process, and what was lost. |
| `--json-fields` | Print what every field of the `--json` records means, and exit. |
| `--tui` | A screen kept up to date instead of lines (below). Needs a terminal. |
| `--where` | Say where in its code a request's goroutine or tokio task waited ([measures.md](measures.md#where-in-the-code-a-request-waited---where)). |
| `--tls` | Read the requests of TLS connections from the TLS library ([measures.md](measures.md#tls---tls)). Off unless asked for, because of what it costs. |
| `--threads-only` | Attribute by thread in every process, also where a Go or tokio runtime was recognised: no probes in the processes' own code. |
| `--btf PATH` | BTF file to relocate the programs against instead of the running kernel's. |
| `--max-connections N` | Connections that can be followed at once. |
| `--max-requests N` | Requests that can be in flight at once. |

## What it prints

Without `--tui` or `--json`: each request that took `--above` or more, as it
ends, on a few lines: when, how long, its status, what it was, the service
and the process; then its time on a CPU, waiting for one and blocked, by what
it was blocked on; why its goroutine or task was on no thread; what the units
it spawned did; its downstream calls; for a response written in more than
one go (a stream of events, say), when its first byte, the first byte of its
body and the last so far were written, and the longest time between two
of its writes; with `--where`, the places it waited
at. Every `--interval` seconds, and at the end of the run, a summary follows:
by service, by method, each process's waits for a CPU, and what was lost.

A request that has not ended is shown too, once it is `--above` old: before
each summary and at the end of the run, the oldest first, as it is at that
moment, with `in flight:` and what its goroutine or task is in the middle
of, for how long, and with `--where` at which place. It is shown again at the next summary if it goes on, and once more
when it ends. It is in no summary until it has ended.

With `--json`, the same as one object a line; `blame --json-fields` says what
each field means.

## The screen (`--tui`)

Three pages (`1` `2` `3`, or `←` `→`), each of which says in its first line
what it has found and shows the figures for it below.

- **overview** names the method most of the time goes to (not one that only
  waits for another service), in red once 8 in 100 requests take `--above` or
  more; then every method with where a request spent its time. `enter` shows
  the selected method's figures in full, as a table.
- **requests** says which method held up the latest slow requests, and shows
  the selected one hop by hop, for the hops that share its trace id and were
  slow themselves, with what it waited for and, with `--where`, the places
  it waited at. `enter` shows every figure of it, as a table.
- **processes** says whether a process is short of CPU, and what each waited
  for one.

| Key | What it does |
| --- | --- |
| `1` `2` `3`, `←` `→`, `tab` | Change the page. |
| `↑` `↓`, `j` `k`, `PgUp` `PgDn` | Select a row, or scroll. |
| `home`, `g` | Back to the first row; on the requests page, the newest. |
| `enter` | The selected method or request in full, and back. |
| `w` | Switch the tables between the last window (`--interval`) and the run so far. |
| `p`, `space` | Pause. |
| `q` | End the run; what was found and its summary are left as lines. |

While a request other than the newest is selected, the list is kept as it
is; `home` shows the newer ones.
