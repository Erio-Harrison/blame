# Rattle server

What `blame` tells about a service written in [Rattle](https://github.com/anthropics/rattle),
a language blame has no adapter for. A Rattle program links no libc and makes
its system calls itself, and its threads are kernel threads. So blame needs
nothing from it: the thread is the unit of work, as in the
[thread server](../thread-server), and this example is that one again in
another language, with the same routes, load and report.

```
load ──HTTP──▶ front (Rattle, a thread per connection) ──HTTP──▶ backend (Rattle)
                 │
                 └─ /save: 16 KB written and flushed (fsync)
```

- `GET /compute`: 2 ms of computing.
- `GET /lock`: waits for a mutex, then computes 1 ms holding it.
- `POST /save`: 16 KB written to a file and flushed.
- `GET /backend`: asks the backend, which sleeps 5 ms.

Each server writes what it measured itself when it is asked to end
(`GET /quit`): the request's wall time, its thread's CPU time
(`CLOCK_THREAD_CPUTIME_ID`) and its thread's wait for a CPU
(`/proc/thread-self/schedstat`). `../thread-server/report.py` joins those with
blame's figures by trace id.

## The server, twice

| folder | written in | what Rattle proves of it |
|---|---|---|
| [`native/`](native) | plain Rattle (`src/main.rt`) | that it is safe, with no check left in the program for an index or a sum |
| [`dialect/`](dialect) | Rattle's Rust dialect (`src/main.rs`) | that it is safe; a bad index or an overflow ends the program, as in Rust |

Both are proved safe down to the executable: no memory is read or written that
should not be. Neither is proved to be a correct HTTP server.

`dialect/src/main.rs` is Rust too, so rustc builds the same file, to compare.
Its whole proof is one line, which names the default tactic.

`native/` is what the proofs changed. Plain Rattle checks nothing as the
program runs, so the compiler asked about each place that could go wrong, and
each was a real question about the code:

- A request's `Content-Length` and the ports on the command line were read
  into a `u64` with nothing to stop a long number from overflowing. `number`
  now stops before it can.
- `find` has a contract, `at + length needle ≤ length hay` for the place it
  returns. That is what lets `header` and `read_message` add to that place and
  cut the request there.
- `header`'s two loops have invariants (`proofs/Invariants.antt`): the value
  starts and ends inside the head.
- Sums that may wrap say so (`wrapping_add`, `saturating_add`), and each
  function that does IO is marked `#[unconfined]`.

## Running

x86-64 Linux only: Rattle has no other target. Needs root through `sudo`
(blame), a C compiler (the load is the thread server's), `curl`, `python3`,
Rattle's checkout with its compiler in `rattle/build/rattle`, and, for the
builds with proofs, Bazel (Bazelisk reads the version from `.bazelversion`).
With blame built (`cargo build --release`):

```sh
export RATTLE_HOME=/path/to/rattle/rattle
examples/rattle-server/run.sh normal /tmp/rattle-server
examples/thread-server/report.py /tmp/rattle-server normal
```

`BUILD` chooses the server, as [`build.sh`](build.sh) says: `native` (the
default) and `dialect` with their proofs, `unproved` for the dialect's with no
proof and no Bazel, `rustc` for rustc.

A build with proofs also checks the proofs of the standard library below it.
The first one took 13 minutes here, and one step of it 8 GB of memory; after
that, a change to the server is proved again in 15 to 40 s. An unproved build
takes a second.

Keep the output directory on a local disk: `/save` writes there. Each run loads
the servers for 24 s, attaches blame 3 s in and watches for 15 s. It uses CPUs
0-5: the front server on 0-1, the backend on 2, the load on 4-5. The `cpu`
scenario is the thread server's.

### The compiler

Rattle is built from its source by `./bootstrap.sh`. Its README asks for 32 GiB
of memory, which is what makes that take 4 to 6 hours: the slow stage runs one
job for each 4.3 GB that is free. On a laptop with 12 GB (WSL2, 22 threads) it
ran two jobs and took 4 h 30 min, 3 h 33 min of that in stage 1, and gave the
same compiler, byte for byte, as others have built
(sha256 `f33002fb…47e0` at commit `3237c1496`).

## What it showed (2026-12-20, x86-64 under WSL2, Rattle at its first release, `normal`)

blame reported the processes as `units: thread`, with nothing unsupported and
no request lost, for every build. p50 of the request, then where its time
went, mean per request, for `native/`:

| request | p50 | CPU | waiting for CPU | disk | downstream | other blocked |
|---|---|---|---|---|---|---|
| `/compute` | 2.1 ms | 1,606 us | 819 us | | | |
| `/lock` | 1.2 ms | 954 us | 592 us | | | 301 us |
| `/save` | 4.2 ms | 110 us | 1,225 us | 3,010 us | | 52 us |
| `/backend` | 5.3 ms | 44 us | 538 us | | 5,131 us | |
| backend `/sleep` | 5.1 ms | 58 us | 12 us | | | 5,068 us |

Against the servers' own figures, the two servers with their proofs and the
dialect's built by rustc (46,802, 46,880 and 45,939 requests):

| the server measured | blame | native | dialect | rustc |
|---|---|---|---|---|
| the thread's CPU time | CPU | +1.6% | +2.1% | +3.2% |
| the thread's wait for a CPU | waiting for CPU | +2.3% | +2.9% | +3.5% |
| the wait for the mutex | other blocked | −2.4% | −4.6% | −4.7% |
| write + fsync | disk + other blocked | −0.8% | −1.1% | −1.3% |
| the call to the backend | downstream | −0.4% | −0.5% | −0.6% |
| nanosleep | other blocked | −0.3% | −0.3% | −0.4% |

In all three, 98.2–100% of requests were within 100 us or 10%, and every call
to the backend was seen, though blame attached with calls in flight. The
builds differ by less than one run differs from the next: to blame, a Rattle
service is a thread-per-connection service like any other, proved or not.

### The machine's clock

These runs were made with the kernel's clock held at its own rate. Left alone,
WSL kept speeding it up to follow the host's, by 0 to 10% from one minute to
the next (`adjtimex` showed a tick of 10,000 to 11,000 us), and then blame
stood further from the servers, by the same amount for every build: CPU +5.4%,
+4.1% and +6.2% in one set of runs, +10.7%, +10.7% and +11.3% in another.
blame times by `CLOCK_MONOTONIC`, which is the clock that was sped up; the
kernel counts a thread's CPU time and its wait for a CPU by one that was not.
Against the host's clock it was the second that was right: over 40 s the first
ran 3.3% fast. A machine whose clock is steered that hard is rare, but on one,
blame's times are long by as much.

Not covered: a Rattle service that serves many requests on one thread (its
`async`), which blame would see as it sees any event loop, and TLS, which a
Rattle program does not get from a libssl blame can probe.
