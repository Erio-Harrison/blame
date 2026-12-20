# Rattle and a real overflow

Not a measurement by `blame`: a note beside the [Rattle server](../rattle-server)
on what its two kinds of proof cover, tried on code that was in production.

The code is the chunked body decoder of [hyper](https://github.com/hyperium/hyper)
0.14.9, as it was before the fix for
[CVE-2021-32714](https://rustsec.org/advisories/RUSTSEC-2021-0079.html). It
reads a chunk's size one hex digit at a time:

```rust
*size *= radix;
*size += (b - b'0') as u64;
```

A size of more than 16 digits overflows the `u64`. Built by rustc with
optimization the product wraps, the decoder takes the chunk for a short one,
and what follows it is read as the next request.

The states, the matches and the arithmetic here are hyper's. Its asynchronous
reader is a slice and a position, and its `io::Error` a text. hyper is
Copyright (c) 2014-2021 Sean McArthur, under the MIT licence in
[`LICENSE-hyper`](LICENSE-hyper).

## The decoder, twice

| folder | written in | the code |
|---|---|---|
| [`dialect/`](dialect) | Rattle's Rust dialect (`src/main.rs`), Rust too | hyper 0.14.9's, with the overflow |
| [`native/`](native) | plain Rattle (`src/main.rt`) | with hyper 0.14.10's fix, `checked_mul` and `checked_add` |

## Running

x86-64 Linux only. `BUILD=rustc` needs rustc alone; the others need Rattle's
checkout with its compiler in `rattle/build/rattle`, and those with proofs
Bazel, as the [Rattle server](../rattle-server#running) says.

```sh
BUILD=rustc examples/rattle-chunked/run.sh
RATTLE_HOME=/path/to/rattle/rattle BUILD=dialect examples/rattle-chunked/run.sh
RATTLE_HOME=/path/to/rattle/rattle examples/rattle-chunked/run.sh
```

`run.sh` builds the decoder and gives it two bodies: an honest one of 3 bytes,
and the one of hyper's own test for the fix, whose chunk says it is
`f0000000000000003` bytes long, followed by 3 bytes, the last chunk and a
request of 32 bytes.

## What it showed (2026-12-20, Rattle at commit `3237c1496`)

Every build read the honest body as 3 bytes with nothing after it. The other:

| build | what it did |
|---|---|
| rustc `-O` | `body: 3 bytes, left after it: 32 bytes`: the size wrapped to 3. This is the CVE |
| rustc, no optimization | the thread panics, `attempt to multiply with overflow` |
| `dialect`, with its proof | the same file, proved as it stands; run, the process ends by an illegal instruction after `attempt to multiply with overflow` |
| `unproved` | as `dialect` |
| plain Rattle, hyper 0.14.9's code | does not build |
| `native`, with its proof | `error: invalid chunk size: overflow`, exit 1 |

- The dialect's proof is one line, which names the default tactic. It says the
  program is safe, and a program that stops at an overflow is safe. The wrong
  length is gone; the service goes down with it.
- Plain Rattle checks nothing as the program runs, so each `*` is a question to
  answer before the build. Of hyper 0.14.9's code it asked five. Three were
  hyper's three multiplications, each as `(args.size.old * 16) < (2 ^ 64)`.
  The other two were about the position in the slice, which is this example's
  and not hyper's. It asked nothing of the three additions: after a product
  that fits, 15 more fits too.
- What made it build is what hyper did in 0.14.10: `checked_mul` and
  `checked_add`, and an error for a size that does not fit. The position is
  subtracted with `saturating_sub`.
- The dialect asks the same once a function says it must not panic:
  `#[never_panics]` on `read_size` brought the same three multiplications, and
  one more for the call that fetches the byte. That attribute is not taken in a
  `.rs` file; the file has to be a `.rt` one that begins `#![dialect(Rust)]`.

Neither build is proved to decode chunked bodies correctly. Each goal was about
a product, and none about HTTP.
