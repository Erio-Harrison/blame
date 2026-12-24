# blame

Where the time of a service's requests went, from eBPF, without changing or
restarting the service.

blame follows each HTTP/1.1 request, HTTP/2 request and gRPC call of the
processes on a Linux machine, and splits its time into what it spent on a
CPU, waiting for one, and blocked: on the disk, a downstream call, a file
service, memory or a lock. In Go and tokio programs it follows the request by
goroutine or task rather than by thread, with the ones it spawns, and can say
at which function and line the request waited.

![blame --tui on the four services of the pay demo, with the ledger holding its database locked: the overview names the ledger's method and the lock it waits for, the methods with where a request spent its time, a method's figures as a table, the slow requests with the hop that held each up, and the processes](docs/tui.gif)

## Quick start

It needs root, Linux 5.17 or newer (6.0 on arm64) and a kernel with BTF
(`/sys/kernel/btf/vmlinux` is there). On Ubuntu or Debian:

```shell
sudo apt install clang make libelf-dev zlib1g-dev pkg-config curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust; skip if you have it
. "$HOME/.cargo/env"
git clone https://github.com/Erio-Harrison/blame && cd blame
cargo build --release
sudo ./target/release/blame --above 100    # requests slower than 100 ms, and where the time went
sudo ./target/release/blame --tui          # the same on a screen kept up to date
```

Requests are followed from when it prints `blame: attached`, a few seconds
after it starts on a machine with many processes. Stop it with Ctrl-C; it
prints what it saw over the whole run.

## Documentation

- [docs/usage.md](docs/usage.md): running it, every option, what it prints,
  the pages and keys of `--tui`.
- [docs/measures.md](docs/measures.md): what each figure is, how it is taken,
  what it costs and what is not covered: runtimes and versions, why a
  request was on no thread, a process's waits for a CPU, interrupts, memory
  reclaim, TLS, `--where`.
- `blame --json-fields`: what the fields of the JSON records mean.
- [examples/](examples/): worked examples with their figures
  (`thread-server`, `torch-inference`, `pay-demo`, `rattle-server`).

## Building

The kernel side is C (`src/bpf/`), compiled with clang and loaded by libbpf
through [libbpf-rs](https://github.com/libbpf/libbpf-rs); the user-space side
is Rust. `build.rs` compiles the eBPF programs, generates the Rust skeleton
and embeds the object in the binary, which links libbpf statically and
libelf, zlib and zstd dynamically.

1. stable rust toolchain with rustfmt, which formats the generated skeleton:
   `rustup toolchain install stable` (rustup's default profile has rustfmt;
   with the minimal one, `rustup component add rustfmt`)
1. clang with the BPF target, libelf and zlib headers, e.g. on Ubuntu:
   `apt install clang make libelf-dev zlib1g-dev pkg-config`
   (add `libbpf-dev` for editor navigation in the C code; the build does not use it).
   Built so and run on Ubuntu 22.04 (clang 14) and 24.04 (clang 18).

Use `cargo build`, `cargo check`, etc. as normal (`CARGO_TARGET_DIR` may
point elsewhere). `cargo run` runs blame as your user, which cannot load eBPF
programs; either run the built binary with sudo as above, or set a local
cargo runner that prefixes `sudo` (`.cargo/config.toml` is not tracked).

## Tests

```shell
cargo test                                # unit tests
./tests/scenarios/requests_acceptance.sh  # needs root and a built binary; requests against servers that log
                                          # the answer; ONLY="1 3" runs sections;
                                          # the Go server needs a Go toolchain (GO=/path/to/go, or go on PATH);
                                          # with bpftrace, interrupt time is compared too; the logs of a run
                                          # in which a check failed are kept (KEEP_WORK=1: always)
./tests/scenarios/core_acceptance.sh      # CO-RE relocation against edited copies of the kernel's BTF
./tests/scenarios/cpu_wait.sh             # a process's four waits for a CPU against an oracle (bpftrace)
./tests/scenarios/lifetime_acceptance.sh  # processes and connections that come and go
./tests/check.sh                          # fmt, clippy, unit tests; --full adds all scenarios above
```

## License

blame is distributed under the [MIT license].

The one exception is the eBPF code that is loaded into the kernel
(`src/bpf/`), which is available under either the [MIT license] or
the [GNU General Public License, Version 2], at your option. You can use it
under MIT terms; the GPL option is there because the kernel only lets
GPL-compatible programs call some of the helpers it uses (for example
`bpf_probe_read_kernel_str`).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you shall be licensed as above, without any
additional terms or conditions.

[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
