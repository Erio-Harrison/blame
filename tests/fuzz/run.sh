#!/usr/bin/env bash
# Fuzz the protocol parsers against references, from tests/fuzz/seeds.
#
#   tests/fuzz/run.sh [SECONDS] [TARGET...]
#
# Each target first replays every seed (the seeds that once failed are
# regression tests; an HTTP/1 one must be read to its end), and those of
# seeds/TARGET-giveup, which blame must give up, and of seeds/TARGET-insync,
# where it must not get in step at a byte that is no frame's start (over
# calls, or at a preface: one call of a payload's bytes that are frames end
# to end cannot be told from frames); then it fuzzes for SECONDS
# (default 30; 0 = replay only).
# Targets: h1req h1resp h1conn h2 hpack h2names (default: all).
#
# The kernel side's targets drive it as it is, through on_client_data()
# (src/bpf/request/http2.h) and shim.h; hpack is the agent's decoder, as
# the kernel side decodes no header block:
#   h1req   src/bpf/request/http1.h and proto/http1.h, requests, against llhttp
#   h1resp  src/bpf/request/http1.h and proto/http1.h, responses, against llhttp
#   h1conn  src/bpf/request/http1.h, a connection's requests and answers,
#           against what they were
#   h2      src/bpf/request/http2.h and proto/http2.h against a plain frame walker
#   hpack   src/proto/hpack.rs against fluke-hpack
#   h2names src/bpf/request/http2.h (through h2k.c) and src/proto/h2meta.rs,
#           from frames to the names of streams, against what the streams were
#
# Needs clang with libFuzzer. llhttp is fetched once, by release and by the
# sha256 of each file used, into the build directory; with no network and no
# copy there, the check fails. A failing input is kept and its path printed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
secs=${1:-30}
shift || true
targets=("$@")
(( ${#targets[@]} )) || targets=(h1req h1resp h1conn h2 hpack h2names)

target_dir=$(cargo metadata --manifest-path "$here/../../Cargo.toml" --no-deps --format-version 1 |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
build=$target_dir/fuzz
mkdir -p "$build"

LLHTTP_VERSION=9.5.0
llhttp=$build/llhttp-$LLHTTP_VERSION
fetch_llhttp() {
    local sums="5991f488c37fd8ac14a6601ec66cf314894c3ab17136bf1b4a334fd56ad8996c  src/api.c
a1f2b23168f8e9b5bfa464c89027d3ca259fc649ae3d7e72bfff997d1aeb5d72  src/http.c
a40d8546ea80981acab811bade686fbeaf2d595ffce158de81f965ddd189f36b  src/llhttp.c
47ecc66bbd19aa6a50c16d4e3a1b3ece50a687a4bbc08defd719056a5e5f6d1a  include/llhttp.h"
    if [[ -d $llhttp ]] && (cd "$llhttp" && sha256sum -c --quiet <<<"$sums") 2>/dev/null; then
        return
    fi
    rm -rf "$llhttp" "$llhttp.tmp"
    mkdir -p "$llhttp.tmp"
    curl -fsSL "https://github.com/nodejs/llhttp/archive/refs/tags/release/v$LLHTTP_VERSION.tar.gz" |
        tar xz --strip-components=1 -C "$llhttp.tmp"
    (cd "$llhttp.tmp" && sha256sum -c --quiet <<<"$sums")
    mv "$llhttp.tmp" "$llhttp"
}

# fluke-hpack builds its Huffman table anew for every string it decodes:
# most of the hpack target's time. A copy of the crate, in the build
# directory, keeps one table per thread; the crate is checked by the sha256
# of the file changed, so a new release is not patched blind.
FLUKE_DECODER_SHA256=17ead0ada038946d8ad7463dd01129db538ed1ab0c945be2689af6d18c163b89
patched_fluke() {
    local src dst=$build/fluke-hpack-patched
    src=$(cargo metadata --manifest-path "$here/hpack/Cargo.toml" --format-version 1 |
        python3 -c 'import json,os,sys; print(next(os.path.dirname(p["manifest_path"])
            for p in json.load(sys.stdin)["packages"] if p["name"] == "fluke-hpack"))')
    echo "$FLUKE_DECODER_SHA256  $src/src/decoder.rs" | sha256sum -c --quiet >&2
    rm -rf "$dst"
    cp -r "$src" "$dst"
    python3 - "$dst/src/decoder.rs" >&2 <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = """        let mut decoder = HuffmanDecoder::new();
        let decoded = match decoder.decode(raw_string) {"""
new = """        thread_local!(static HUFFMAN: std::cell::RefCell<HuffmanDecoder> =
            std::cell::RefCell::new(HuffmanDecoder::new()));
        let decoded = match HUFFMAN.with(|d| d.borrow_mut().decode(raw_string)) {"""
assert s.count(old) == 1, "fluke-hpack's decoder.rs is not the one the patch is for"
open(p, "w").write(s.replace(old, new))
PY
    echo "$dst"
}

cflags=(-O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -w)

build_target() {
    case $1 in
    h1req | h1resp)
        fetch_llhttp
        clang "${cflags[@]}" -I"$llhttp/include" "$here/$1.c" \
            "$llhttp/src/api.c" "$llhttp/src/http.c" "$llhttp/src/llhttp.c" -o "$build/$1" ;;
    h1conn | h2)
        clang "${cflags[@]}" "$here/$1.c" -o "$build/$1" ;;
    hpack | h2names)
        # libFuzzer's coverage for Rust, as cargo-fuzz gives it; --target keeps
        # it out of build scripts. Overflow checks are on in the profile.
        local triple fluke
        triple=$(rustc -vV | sed -n 's/^host: //p')
        fluke=$(patched_fluke)
        # The patch is the build's, not the crate's: the lock file, which
        # cargo rewrites for it, is put back.
        cp "$here/hpack/Cargo.lock" "$build/Cargo.lock.kept"
        restore_lock() { mv "$build/Cargo.lock.kept" "$here/hpack/Cargo.lock"; }
        RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing" \
            cargo build --quiet --release \
            --config "patch.crates-io.fluke-hpack.path=\"$fluke\"" --manifest-path "$here/hpack/Cargo.toml" \
            --target "$triple" --target-dir "$build/hpack-target" || { restore_lock; exit 1; }
        restore_lock
        cp "$build/hpack-target/$triple/release/$1" "$build/$1" ;;
    *)
        echo "unknown target: $1" >&2
        exit 2 ;;
    esac
}

failed=()
for t in "${targets[@]}"; do
    printf '\n== fuzz %s (%ss)\n' "$t" "$secs"
    build_target "$t"
    work=$(mktemp -d "$build/$t-run.XXXXXX")
    cp "$here/seeds/$t"/* "$work/" 2>/dev/null || true
    mkdir -p "$work/corpus" "$work/out"
    log=$work/log
    # The llhttp comparison is on for the HTTP/1 targets.
    if ! (cd "$work/out" && H1_DIFF=1 H1_EXPECT_READ=1 "$build/$t" "$here/seeds/$t"/* >"$log" 2>&1); then
        echo "a seed fails: see $log"
        grep -E 'MISMATCH|blame:|ref:|panicked' "$log" | head -6 || true
        failed+=("$t")
        continue
    fi
    if [[ -d $here/seeds/$t-giveup ]] && ! (cd "$work/out" && H1_DIFF=1 H1_EXPECT_GIVEUP=1 \
            "$build/$t" "$here/seeds/$t-giveup"/* >"$log" 2>&1); then
        echo "a seed blame must give up is not given up: see $log"
        grep -E '^Running|MISMATCH' "$log" | grep -B1 MISMATCH | head -4 || true
        failed+=("$t")
        continue
    fi
    # And those of seeds/TARGET-insync, where blame must not get in step
    # where the stream has no frame boundary (h2: H2_FALSE_SYNC).
    if [[ -d $here/seeds/$t-insync ]] && ! (cd "$work/out" && H2_FALSE_SYNC=across \
            "$build/$t" "$here/seeds/$t-insync"/* >"$log" 2>&1); then
        echo "a seed blame must not get in step in is: see $log"
        grep -E '^Running|MISMATCH' "$log" | grep -B1 MISMATCH | head -4 || true
        failed+=("$t")
        continue
    fi
    if (( secs > 0 )); then
        if ! (cd "$work/out" && H1_DIFF=1 "$build/$t" -max_total_time="$secs" -max_len=3000 \
                -print_final_stats=1 "$work/corpus" "$here/seeds/$t" >"$log" 2>&1); then
            echo "failed: input in $work/out, log $log"
            grep -E 'MISMATCH|blame:|ref:|panicked' "$log" | head -6 || true
            failed+=("$t")
            continue
        fi
        grep -E '^stat::number_of_executed_units' "$log" | sed 's/^stat::/  /' || true
    fi
    rm -rf "$work"
done
if (( ${#failed[@]} )); then
    printf '\nfuzz failed: %s\n' "${failed[*]}"
    exit 1
fi
printf '\nfuzz: all targets passed\n'
