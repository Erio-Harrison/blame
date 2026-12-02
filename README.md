# blame

Where the time of a service's requests went, from eBPF, without changing or
restarting the service: each HTTP/1.1 request and gRPC call split into time on
a CPU, waiting for one, and blocked on the disk, a downstream call, a file
service or a lock, by thread, goroutine or tokio task. Worked examples with
their figures are in `examples/` (`thread-server`, `torch-inference`,
`pay-demo`).

The kernel side is C (`blame/src/bpf/`), compiled with clang and loaded by
libbpf through [libbpf-rs](https://github.com/libbpf/libbpf-rs); the agent is Rust.

## Prerequisites

Build on Linux:

1. stable rust toolchain: `rustup toolchain install stable`
1. clang with the BPF target, libelf and zlib headers, e.g. on Ubuntu:
   `apt install clang make libelf-dev zlib1g-dev pkg-config`
   (add `libbpf-dev` for editor navigation in the C code; the build does not use it)

To run: root, and a kernel with BTF (`/sys/kernel/btf/vmlinux`). On a kernel
built without BTF, pass a BTF file for it (e.g. from BTFHub) with `--btf PATH`.
`slow` also needs tracefs (`/sys/kernel/tracing`), where its tracepoints are
found. In a container, run it privileged and give it the host's tracefs
(`-v /sys/kernel/tracing:/sys/kernel/tracing`); the host's PID namespace is
not needed, but then it sees only the processes of its own and of the
namespaces under it (containers started from where it runs, as from a WSL2
distribution).
The binary links libbpf statically and libelf, zlib and zstd dynamically.

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Loading eBPF programs needs root:

```shell
cargo build --release
sudo ./target/release/blame                    # trace exec events
sudo ./target/release/blame top --duration 10  # how long runnable threads wait for a CPU, per service /
                                               # container / pod, any process (not only HTTP or gRPC)
sudo ./target/release/blame top --histogram    # also the whole machine's waits, bucket by bucket
sudo ./target/release/blame slow --above 100   # HTTP/1.1 requests and gRPC calls slower than 100 ms,
                                               # and where the time went
sudo ./target/release/blame slow --json --duration 30   # the same as JSON, one record a line:
                                               # the slowest calls, summaries by method, what was lost
./target/release/blame slow --json-fields      # what the JSON fields mean
```

`slow` needs Linux 5.17 or newer (6.0 on arm64) and has only been run on arm64.
Processes built with Go 1.18–1.27, or with tokio 1.48–1.54 and a symbol table,
are attributed by goroutine or task instead of by thread; `--threads-only`
turns that off. gRPC calls (plaintext HTTP/2) are shown by method, status and
trace id; their time is broken down for servers on grpc-go 1.40–1.85 and on
tokio (tonic), which get probes in the process; on connections older than the
agent those probes also read the method, trace id and status the process has
already decoded. HTTP/1.1 requests carry the trace id of their `traceparent`
header too, read as the headers arrive. `--deep` also follows the goroutines and tasks a request
spawns (tokio's `spawn_blocking` too) and shows their time apart, and why the
request's goroutine or task was on no thread: for Go, why it parked (a
channel, a lock, a timer, the network, the garbage collector, or waiting to
be run); for tokio's multi-thread and current-thread runtimes, what woke it (the network, a
timer, another task, the blocking pool, or waiting to be polled). Of such a
wait, once what it waited for was there, what the goroutines, tasks and
threads that had to wake it waited for a CPU is shown apart (`waker_cpu`): the
answer had arrived, and the process was short of CPU to pass it on (the
goroutine or task that reads the connection waiting to run, Go's netpoll or
tokio's I/O driver waiting for a CPU). It is a lower bound: where data of
several HTTP/2 streams is read together, the wait before the last of it
arrived is not counted, and behind a lock that many goroutines queue for
(the write lock of an HTTP/2 client connection, say) the wakes pass through
dozens of hands and only part of the wait is followed. `late`, likewise:
its data was there and the runtime had not looked for it yet (its threads
ran other goroutines or tasks first), or it waited to be run once woken for
it. `waker_gc` (Go): the goroutine that had to wake it was itself stopped
for the garbage collector on its way there. And what the goroutine, task or thread that had to
wake it was itself waiting for meanwhile, followed back along the wakes: the
disk (`waker_disk`: a request parked on a channel or a join handle while a
worker, a blocking pool or a helper reads or flushes the disk for it, also
through a lock the reader held and when it is queued behind other requests'
work), an answer on a connection the process called out on (`waker_down`: a
handler waiting on a channel for a pooled HTTP client, a raft round to the
peers), a timer (`waker_sleep`: a task that waits out a timeout), the client
to send (`waker_client`). Each is a lower bound. It costs
some 10-13% of throughput on light Go requests (the default mode some 6-8%).
In a process attributed by thread that computes in parallel with GNU's OpenMP
runtime (libgomp: PyTorch's Linux wheels bring their own), `--deep` follows
the threads of a team that take up a request's work, and shows their time on
a CPU and waiting for one the same way: a forward pass of 4.5 ms whose thread
was on a CPU 3.7 ms had 14.6 ms more of its team's. Not what a team's threads
spin between regions, and not other OpenMP runtimes (LLVM's, Intel's) or
thread pools of other kinds (ONNX Runtime's: there, one thread per request,
`intra_op_num_threads=1`, is what is exact).
With the summaries comes, per traced process, what all its threads waited
for a CPU, in four parts by what the CPU they were queued on did meanwhile:
another of its own threads ran on it; a CPU limit of its control group kept
them off it (a container's, say: the kernel's own count, kernels from 6.6);
something else ran on it (the CPU was taken from the process); it ran
nothing but its idle task (a wait counts from the wakeup, and an idle CPU
takes a while to be woken). "Its own threads" says no more than that: other
CPUs may have been idle meanwhile, with threads kept to too few CPUs or more
Go threads allowed than CPUs, so it is not by itself a shortage of CPUs.
Interrupts are not a part of these waits: they are in whichever part the CPU
was in when it handled them, "idle" included (the time a request's own CPU
handled interrupts is another matter: `interrupts`, below). Next to the four: what the
hypervisor took from the CPUs the process used (steal, as `/proc/stat` says
it; 0 also where the hypervisor does not say), and the most its control
groups were throttled by a CPU limit (`cpu.stat`), which is what tells of a
limit on kernels older than 6.6. That is where a Go or tokio service robbed
of its CPU, or out of its limit, shows without `--deep`: a request's own wait
for a CPU stays near zero there, because the runtime's thread that could not
run was not yet working for it, and the request only waits longer on a
channel, a lock or the network; with `--deep`, most of that is `waker_cpu`
(`examples/pay-demo`). The figures are the process's, not divided among
requests; another process of the same service is "something else".
A request's `on_cpu` is all the time its thread, goroutine or task was on a
CPU, in the kernel too, and so includes what the probes themselves cost there:
some 10 us a request on a Go server whose requests each spawn three goroutines,
and several times that when the VM it was measured on was slow.
Not in it: the time its CPU spent handling interrupts meanwhile, a device's
or a timer's handler and the work those leave for right after (packets
received, timers run out). The kernel counts that as the interrupted thread's
own CPU time, and so do `top` and a thread's CPU clock; here it is a part of
its own (`interrupts`), because it is not what the request computed: some 1%
of the time on a CPU for a server on the loopback interface, and some ten
times that in stretches when a virtual machine's host is slow. (That is
not what makes requests look slower on a CPU in such a stretch: there,
interrupts were 7% of the time by which `on_cpu` was over what the server
had computed. The rest was not found; a host that stops the whole virtual
CPU is not seen from inside it.) Against the kernel's own
tracepoints summed per thread it is within 1-5% on every thread, which is
what the two tools' probes cost each other, for interrupts shorter than
200 us. Longer ones, which a virtual machine has (an interrupt arriving
with milliseconds gone before its handler begins), two tools on the same
events cannot time alike: the one whose program had read the clock before
those milliseconds counts them, the other does not. On x86 the local timer's and some other
vectors' handlers have entries of their own, which are not followed: their
time stays in `on_cpu`. The four programs this takes run on every interrupt
of the machine, some 50 ns each: about 2% of throughput for the lightest
requests on a saturated server.
Waits for a file on network storage or a FUSE filesystem (NFS such as EFS or a
NAS, SMB, virtiofs) are shown as `fileservice`, apart from the local disk;
the part of it spent waiting for a lock another thread held, mostly another
request writing or flushing the same file, is shown with it
(`fileservice=76ms(lock=72ms)`).
With `--tls`, requests over TLS (HTTPS, gRPC over TLS) are read where the
TLS library hands their plaintext over: OpenSSL's libssl loaded as a shared
library (`SSL_read`, `SSL_write` and their `_ex` forms), Go's `crypto/tls`
(`(*Conn).Read` and `Write`, found in stripped binaries too; arm64 only), and
rustls 0.23 (`take_received_plaintext` and `send_appdata_encrypt`, which
keep their symbols with fat or thin LTO). A session that is given its socket
other than by `SSL_set_fd` (Apache's mod_ssl, HAProxy) is placed by the socket
calls made inside its calls, its handshake's too (`SSL_do_handshake`,
`SSL_accept`). Without `--pid`, libssl's probes go on the file, for every
process that runs it: a worker a server starts later (Apache, PHP, gunicorn)
is read from its first connection, and other programs that use the same
libssl pay the same trap on each of those calls. With `--pid` they are in the
named processes only, and not in the ones those fork. They are broken down
the same way:
the Go, tokio, grpc-go and tonic servers the acceptance tests check against
pass the same checks over TLS as without it, on connections opened before
blame as after (a few reads on those older connections, made before their
socket was seen, are counted as `tls_no_socket`), and a C++ server with a
thread per connection over OpenSSL is within 3% of its own figures for each
part. Each of those calls costs a trap into the kernel, two for Go's: on
light requests, with one CPU saturated, another 10-17% of throughput for
gRPC calls and 25-30% for HTTP/1.1 on top of what the agent costs without
it, and 40-50% with OpenSSL at 60k requests/s, so it is off unless asked
for. Without it, client connections that begin with a TLS handshake are
counted as `tls_unread`, so that requests not seen for that are not silent
(in a server started while the agent runs, when they close);
those that kernel TLS takes up during the handshake are read from their
socket calls instead. What it does not
read: other TLS libraries (Java's own, rustls before 0.23), Go on x86-64, a
TLS library linked into the program but Go's and rustls (the BoringSSL that
gRPC's CMake build and the `grpcio` wheels bring), and OpenSSL used over
buffers in memory rather than the socket: gRPC's C++ core, also when built on
the system's libssl, and Python's asyncio, whose calls are counted as
`tls_no_socket`.
Not covered yet: TLS other than the above, io_uring, a time breakdown for
HTTP/2 servers other than grpc-go and tonic (they get latency, method, status
and trace id), runtimes other than Go and tokio (they are seen thread by
thread), and x86_64 (written, not run).

(`CARGO_TARGET_DIR` may point elsewhere.) `cargo run` runs the agent as your
user, which cannot load eBPF programs; either run the built binary with sudo as
above, or set a local cargo runner that prefixes `sudo` (`.cargo/config.toml`
is not tracked).

`blame/build.rs` compiles the eBPF programs, generates the Rust skeleton
and embeds the object in the binary.

## Tests

```shell
cargo test                                # unit tests
./tests/scenarios/m0_acceptance.sh        # needs root and a built binary
./tests/scenarios/m1_acceptance.sh
./tests/scenarios/m2_acceptance.sh        # systemd; ENVS="systemd docker k8s" adds Docker and k3s
./tests/scenarios/m4_acceptance.sh        # requests against servers that log the answer; ONLY="1 3" runs sections;
                                          # the Go server needs a Go toolchain (GO=/path/to/go, or go on PATH);
                                          # with bpftrace, interrupt time is compared too; the logs of a run
                                          # in which a check failed are kept (KEEP_WORK=1: always)
./tests/scenarios/core_acceptance.sh      # CO-RE relocation against fake target layouts
./tests/scenarios/accuracy_acceptance.sh  # run-queue p99 / p99.9 against a known answer (systemd)
./tests/scenarios/cpu_wait.sh             # a process's four waits for a CPU against an oracle (bpftrace)
./tests/check.sh                          # fmt, clippy, unit tests; --full adds all scenarios above but core_acceptance
```

## License

blame is distributed under the [MIT license].

The one exception is the eBPF code that is loaded into the kernel
(`blame/src/bpf/`), which is available under either the [MIT license] or
the [GNU General Public License, Version 2], at your option. You can use it
under MIT terms; the GPL option is there because the kernel only lets
GPL-compatible programs call some of the helpers it uses (for example
`bpf_probe_read_kernel_str`).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you shall be licensed as above, without any
additional terms or conditions.

[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
