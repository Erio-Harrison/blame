#!/usr/bin/env bash
# Pre-commit check. CI (.github/workflows/check.yml) runs the fast one; the
# acceptance scenarios need root, eBPF and a kernel to try them on, and are
# run by hand.
#
#   tests/check.sh          fast: fmt (Rust and C), clippy, unit tests (no root needed)
#   tests/check.sh --full   also builds the release binary, fuzzes the
#                           protocol parsers (tests/fuzz) and runs the
#                           acceptance scenarios (they use sudo themselves)
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "cargo fmt --check"
cargo fmt --all -- --check

step "clang-format --dry-run"
# The C code (.clang-format); clang-format 18, as other versions lay it out
# otherwise. CLANG_FORMAT names another binary of it.
clang_format=${CLANG_FORMAT:-$(command -v clang-format-18 || command -v clang-format)}
"$clang_format" --version | grep -q 'version 18\.' ||
    { echo "clang-format 18 is needed (apt install clang-format-18)" >&2; exit 1; }
git ls-files -z '*.c' '*.h' | xargs -0 "$clang_format" --dry-run --Werror

step "cargo clippy"
cargo clippy --all-targets -- -D warnings

step "cargo test"
# The tests run under `sudo -E` (.cargo/config.toml), whose PATH has no go:
# the ones that read the go command find it by GOROOT.
if [[ -z "${GOROOT:-}" ]] && command -v go >/dev/null; then
    export GOROOT="$(go env GOROOT)"
fi
cargo test

if [[ "${1:-}" == "--full" ]]; then
    step "cargo build --release"
    cargo build --release
    # Every scenario runs, so one failure does not hide the others. They run
    # one after another: each stops the agents it started when it is done.
    failed=()
    step "tests/fuzz/run.sh 30"
    tests/fuzz/run.sh 30 || failed+=("tests/fuzz/run.sh")
    for s in tests/scenarios/requests_acceptance.sh tests/scenarios/cpu_wait.sh \
             tests/scenarios/lifetime_acceptance.sh tests/scenarios/core_acceptance.sh; do
        step "$s"
        bash "$s" || failed+=("$s")
    done
    if (( ${#failed[@]} )); then
        printf '\nfailed: %s\n' "${failed[*]}"
        exit 1
    fi
fi

printf '\nall checks passed\n'
