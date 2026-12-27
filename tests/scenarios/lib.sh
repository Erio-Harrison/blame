#!/usr/bin/env bash
# Shared helpers for scenario scripts; source it.
# Processes are tracked and killed by PID, never by `pkill -f` (it can match
# the calling shell). Scenarios need root or passwordless sudo.

SCN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NCPU="$(nproc)"

PASS=0
FAIL=0
ok()   { echo "  PASS  $1"; PASS=$((PASS + 1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
note() { echo "        $1"; }

# --- numbers ------------------------------------------------------------------

# Comparisons fail on a value that is not a number: an empty one (a checker
# that did not say it), or nan (one with no samples to say it of).
isnum() { [[ $1 =~ ^[-+]?[0-9]+(\.[0-9]+)?$ ]]; }
le() { isnum "$1" && isnum "$2" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 <= b + 0) }'; }
ge() { isnum "$1" && isnum "$2" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 >= b + 0) }'; }

# --- binary under test --------------------------------------------------------

resolve_bin() {
    BIN="${BLAME_BIN:-$(cargo metadata --no-deps --format-version 1 \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release/blame}"
    if [[ ! -x "$BIN" ]]; then
        echo "blame binary not found at $BIN; run 'cargo build --release' first" >&2
        return 1
    fi
    # Process name of the agent, for pgrep/pkill -x; the kernel keeps 15 chars.
    AGENT_NAME="$(basename "$BIN" | cut -c1-15)"
}

need_root() {
    sudo -n true 2>/dev/null || { echo "needs root or passwordless sudo" >&2; return 1; }
}

# --- tracked background processes ---------------------------------------------

_TRACKED=()

# Start a command in the background and remember its PID.
spawn() {
    "$@" >/dev/null 2>&1 &
    _TRACKED+=("$!")
}

# Stop everything `spawn` started, and only that.
reap_tracked() {
    local pid
    for pid in "${_TRACKED[@]:-}"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
    done
    for pid in "${_TRACKED[@]:-}"; do
        [[ -n "$pid" ]] && wait "$pid" 2>/dev/null
    done
    _TRACKED=()
}

# CPU hogs that never sleep. `$2` is a taskset CPU list, e.g. "5" or "0-5".
start_hogs() {
    local count=$1 cpus=$2 i
    for ((i = 0; i < count; i++)); do
        spawn taskset -c "$cpus" sh -c 'while :; do :; done'
    done
}

# --- BPF object bookkeeping ---------------------------------------------------

# One program id per line, sorted.
bpf_prog_ids() { bpf_ids prog; }
bpf_map_ids() { bpf_ids map; }
bpf_ids() {
    sudo -n bpftool "$1" show -j 2>/dev/null \
        | python3 -c 'import json,sys; print("\n".join(str(p["id"]) for p in json.load(sys.stdin)))' \
        | sort
}

# --- agent processes ----------------------------------------------------------

# Unreaped zombies still answer pgrep; filter them out or wait loops hang.
live_agents() {
    local pid
    for pid in $(pgrep -x "$AGENT_NAME"); do
        grep -q '^State:.*Z' "/proc/$pid/status" 2>/dev/null && continue
        echo "$pid"
    done
}

# Let run again an agent a case stopped, and the sudo above it: a stopped
# child stops sudo too, and a stopped sudo never reaps the child once it ends.
resume_agents() {
    local pid
    # The sudo is the agent's parent, however it was invoked.
    for pid in $(live_agents); do
        sudo -n kill -CONT "$pid" "$(ps -o ppid= -p "$pid")" 2>/dev/null
    done
}

# --- output parsing -----------------------------------------------------------

# Value of KEY=N in the kernel counters line of a log.
kernel_counter() { grep -oP "(?<=\b$2=)[0-9]+" "$1" | tail -1; }

# --- blame as key=value lines ---------------------------------------------------

# Start blame in the background with ARGS, its JSON records turned into the
# `req ...`, `method ...`, `process_cpu ...`, `kernel ...` and `blame: ...`
# lines the checks read (workloads/blame_kv.py), written to LOG as they come:
# blame_kv LOG ARGS... AGENT_JOB is the pipeline's, done when blame is.
blame_kv() {
    local log=$1
    shift
    { sudo -n "$BIN" --json --list 0 "$@" 2>&1 | python3 -u "$SCN_DIR/workloads/blame_kv.py" >"$log"; } &
    AGENT_JOB=$!
}
