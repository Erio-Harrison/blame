#!/usr/bin/env bash
# Build the example's server.
#
#   examples/rattle-server/build.sh OUTPUT
#
# RATTLE_HOME is the `rattle` folder of Rattle's checkout, with its compiler
# in build/rattle (x86-64 Linux only). BUILD says which server, and how:
#
#   native (the default)  native/, plain Rattle, with its proofs
#   dialect               dialect/, Rattle's Rust dialect, with its proofs
#   unproved              dialect/, by `rattle build --unproved`: no Bazel, and
#                         done in seconds, but no proof is checked
#   rustc                 dialect/, by rustc (the file is Rust too), to compare
#
# The two with proofs are built by Bazel (BAZEL, default bazel), which also
# checks the proofs of the library below them: 6 to 13 minutes and close to
# 8 GB of memory the first time, seconds after that.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
build=${BUILD:-native}
case $build in
rustc)
    exec rustc --edition 2024 -O -o "$out" "$here/dialect/src/main.rs" ;;
native|dialect)
    : "${RATTLE_HOME:?RATTLE_HOME=/path/to/rattle/rattle}"
    (cd "$here" && "${BAZEL:-bazel}" build "--override_module=rattle=$RATTLE_HOME" "//$build:server")
    install -m 755 "$here/bazel-bin/$build/server" "$out" ;;
unproved)
    : "${RATTLE_HOME:?RATTLE_HOME=/path/to/rattle/rattle (or BUILD=rustc)}"
    lib=$RATTLE_HOME/library
    "${RATTLE:-$RATTLE_HOME/build/rattle}" build --unproved --crate-name server --output "$out" \
        --library-crates core,os,access,heap,global,alloc,std \
        "core=$lib/core/src/lib.rt" \
        "os=$lib/os/src/lib.rt,core" \
        "access=$lib/access/src/lib.rt,core,os" \
        "global=$lib/global/src/lib.rt,core" \
        "alloc=$lib/alloc/src/lib.rt,core,global" \
        "heap=$lib/heap/src/lib.rt,core,access,os" \
        "std=$lib/std/src/lib.rt,core,access,alloc,global,heap,os" \
        "server=$here/dialect/src/main.rs,core,std" ;;
*)
    echo "BUILD=native, dialect, unproved or rustc" >&2; exit 2 ;;
esac
