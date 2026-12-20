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
- `POST /save`: 16 KB written to a file and flushed. Its body may be chunked.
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
| [`dialect/`](dialect) | Rattle's Rust dialect (`src/main.rs`) | that it is safe; a bad index or an overflow ends the whole program (in Rust, the thread) |

Both are proved safe down to the executable: no memory is read or written that
should not be. Neither is proved to be a correct HTTP server.

`dialect/src/main.rs` is Rust too, so rustc builds the same file, to compare.
Its whole proof is one line, which names the default tactic.

## Real code in it: hyper's chunked decoder

A chunked body is read by the decoder of
[hyper](https://github.com/hyperium/hyper) 0.14.9, as it was before the fix for
[CVE-2021-32714](https://rustsec.org/advisories/RUSTSEC-2021-0079.html). It
reads a chunk's size one hex digit at a time:

```rust
*size *= radix;
*size += (b - b'0') as u64;
```

A size of more than 16 digits overflows the `u64`. The states, the matches and
the arithmetic here are hyper's; its asynchronous reader is a slice and a
position, and its `io::Error` a text. hyper is Copyright (c) 2014-2021 Sean
McArthur, under the MIT licence in [`LICENSE-hyper`](LICENSE-hyper).

`dialect/` has that code as it was, so it is not a server to use. Plain Rattle
does not build it: it checks nothing as the program runs, so each `*` is a
question to answer first, and of this decoder it asked for hyper's three
multiplications, each as `(args.size.old * 16) < (2 ^ 64)`. It asked nothing of
the three additions: after a product that fits, 15 more fits too. `native/` has
what hyper did in 0.14.10, `checked_mul` and `checked_add` and an error for a
size that does not fit.

[`chunked.py`](chunked.py) sends a server a chunk with the size of hyper's own
test for the fix, `f0000000000000003`, then 3 bytes, the last chunk, and the
text of a `GET /compute`. (The load below sends no
chunked body, so blame's figures are of the rest of the server.)

| build | what it did |
|---|---|
| `rustc` (`-O`) | two answers: the size wrapped to 3, and the text after the body was served as a second request. This is the CVE |
| `dialect`, with its proof | no answer: the whole server ends by an illegal instruction, after `attempt to multiply with overflow` |
| `unproved` | as `dialect` |
| `native`, with its proof | no answer: the connection is closed, and the server goes on |

The dialect's proof is one line, and it is true: a program that stops at an
overflow is safe. The wrong length is gone, and the service with it. The
dialect asks what plain Rattle asked once a function says it must not panic
(`#[never_panics]`), which a `.rs` file may not say: the file has to be a `.rt`
one that begins `#![dialect(Rust)]`.

blame reads the same sizes to find where a request ends, and added them up the
same way: sent that request, it counted the text after the body as a request
the `native/` server never served. It now gives such a message up and counts it
(`req_parse_desync`).

Neither server is proved to decode a chunked body correctly. Each goal was
about a product, and none about HTTP: a 400 would be the right answer to that
request, and `native/` only closes the connection.

The rest of `native/` that the proofs changed:

- A request's `Content-Length` and the ports on the command line were read
  into a `u64` with nothing to stop a long number from overflowing. `number`
  now stops before it can.
- `find` has a contract, `at + length needle ≤ length hay` for the place it
  returns. That is what lets `header` and `read_message` add to that place and
  cut the request there.
- `header`'s two loops have invariants (`proofs/Invariants.antt`): the value
  starts and ends inside the head.
- Sums that may wrap say so (`wrapping_add`, `saturating_add`), where a chunked
  body ends is kept inside what was read, and each function that does IO is
  marked `#[unconfined]`.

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
proof and no Bazel, `rustc` for rustc. For the chunked requests:

```sh
BUILD=rustc examples/rattle-server/build.sh /tmp/server
examples/rattle-server/chunked.py /tmp/server
```

A build with proofs also checks the proofs of the standard library below it.
The first one from this folder took 6 to 13 minutes here, and one process of
it close to 8 GB of memory; with those proofs kept, the other server took 8 s,
and a change to one about as long. An unproved build takes a second.

Keep the output directory on a local disk: `/save` writes there. Each run loads
the servers for 24 s, attaches blame 3 s in and watches for 15 s. It uses CPUs
0-5: the front server on 0-1, the backend on 2, the load on 4-5. The `cpu`
scenario is the thread server's.

### The compiler

Rattle is built from its source by `./bootstrap.sh`. Its README asks for 32 GiB
of memory, which is what makes that take 4 to 6 hours: the slow stage runs one
job for each 4.3 GB that is free. On a laptop with 12 GB (WSL2, 22 threads),
stopped after stage 2 and taken up again the next day from its own lines, it
ran two jobs and took 4 h 30 min, 3 h 33 min of that in stage 1, and gave the
same compiler, byte for byte, as others have built
(sha256 `f33002fb…47e0` at commit `3237c1496`).

## What it showed (2026-12-20, x86-64 under WSL2, Rattle at its first release, `normal`)

blame reported the processes as `units: thread`, with nothing unsupported and
no request lost, for every build. p50 of the request, then where its time
went, mean per request, for `native/`:

| request | p50 | CPU | waiting for CPU | disk | downstream | other blocked |
|---|---|---|---|---|---|---|
| `/compute` | 2.1 ms | 1,604 us | 830 us | | | |
| `/lock` | 1.2 ms | 958 us | 626 us | | | 323 us |
| `/save` | 3.8 ms | 114 us | 1,198 us | 2,652 us | | 41 us |
| `/backend` | 5.3 ms | 45 us | 546 us | | 5,145 us | |
| backend `/sleep` | 5.2 ms | 62 us | 13 us | | | 5,073 us |

Against the servers' own figures, the two servers with their proofs and the
dialect's built by rustc (47,123, 46,792 and 46,851 requests):

| the server measured | blame | native | dialect | rustc |
|---|---|---|---|---|
| the thread's CPU time | CPU | +2.3% | +2.5% | +2.5% |
| the thread's wait for a CPU | waiting for CPU | +3.0% | +3.1% | +3.3% |
| the wait for the mutex | other blocked | −5.0% | −6.4% | −4.6% |
| write + fsync | disk + other blocked | −1.2% | −1.1% | −1.2% |
| the call to the backend | downstream | −0.5% | −0.5% | −0.6% |
| nanosleep | other blocked | −0.4% | −0.4% | −0.4% |

In all three, 98.7–100% of requests were within 100 us or 10%, and every call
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
