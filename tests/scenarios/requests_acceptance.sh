#!/usr/bin/env bash
#
# Request boundary acceptance: `blame` against servers that log, for every
# request, when it started and ended, how much CPU its thread used and what
# each blocking call was waiting for (tests/tools/http_truth.c).
#
# [1] boundaries     every request is seen once, with the right start and end,
#                    for three server designs and the awkward ways of using a
#                    connection (keep-alive, split bodies, chunked, slow
#                    clients, 100-continue, HEAD, close, abort, pipelining)
# [2] real servers   request counts match the server's own log
# [3] attribution    CPU and sleep of the serving threads land on the right
#                    request; idle waits land on none; disk waits and memory
#                    stalls are told from other sleeps
# [4] limits         what cannot be followed is counted, and what is still
#                    reported stays correct
# [5] late attach    a server that is already busy is picked up
# [6] discovery      servers are found without being named
# [7] no residue
# [8] runtimes       Go (net/http) and tokio servers, whose goroutines and
#                    tasks move between threads: time lands on the request
#                    of the goroutine or task, not of the thread
# [9] HTTP/2         streams as requests: where each starts and ends, against a
#                    server and client that speak the frames by hand
# [10] gRPC          calls by method, status and trace id, and the time of the
#                    handler that served each, against grpc-go and tonic servers
# [11] spawned       goroutines and tasks a request spawns are followed as its
#                    helpers
# [12] file services waits for NFS, FUSE or virtiofs are not taken for disk
#                    waits (needs a directory on one: BLAME_FSVC_DIR, or this
#                    checkout on one)
# [13] park reasons  why a request's goroutine or task was on no thread
# [14] OpenMP        the threads of a team that take up a request's parallel
#                    work (GNU libgomp): their CPU and their wait for a CPU,
#                    against a server that opens regions (needs -fopenmp)
# [15] TLS           requests over TLS read from OpenSSL's calls (--tls), from
#                    the first ones after attaching to a busy server (needs
#                    openssl)
# [16] in flight     requests that have not ended are told as they are so far,
#                    with what each is in the middle of, against Go and tokio
#                    servers whose requests each do one thing for long
#
# What all of a process's threads waited for a CPU is tested apart, in
# tests/scenarios/cpu_wait.sh.
#
# Needs root or passwordless sudo, a C compiler, python3, curl. nginx is used if
# installed; the Go server needs a Go toolchain (skipped without one), the
# tokio server is built with cargo. The gRPC servers also need their
# libraries (grpc-go, tonic), fetched on the first build; skipped without.
# Each section is a file in requests/, sourced here in order: they share this
# file's helpers, counters and work directory.
#     ./tests/scenarios/requests_acceptance.sh [blame-binary]
# Env: BLAME_BIN, SCN_DURATION (seconds of load per case, default 4),
#      ONLY (space separated section numbers; default all),
#      GO (the go command; default: the one on PATH),
#      BLAME_FSVC_DIR (a directory on a file service, for [12]),
#      KEEP_WORK=1 (keep the logs, to look into a failure)

set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ -n "${1:-}" ]] && BLAME_BIN="$1"
resolve_bin || exit 1
need_root || exit 1

DUR="${SCN_DURATION:-4}"
PORT=19200
BACKEND_PORT=19100
WORKLOADS="$SCN_DIR/workloads"
WORK="$(mktemp -d)"
chmod 755 "$WORK"
AGENT_JOB=""
MEM_CG=""
cleanup() {
    stop_agent
    reap_tracked
    [[ -n "$MEM_CG" ]] && sudo -n rmdir "$MEM_CG" 2>/dev/null
    # [12] makes its files on the file service, which may be this checkout.
    [[ -n "${FSVC_TMP:-}" ]] && rm -rf "$FSVC_TMP"
    # The logs are kept when a check failed, to look into it: one that fails
    # once in many runs is not to be had again by asking. KEEP_WORK=1: always.
    if [[ -n "${KEEP_WORK:-}" ]] || (( ${FAIL:-0} > 0 )); then
        echo "work directory kept: $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

# With OpenMP where the compiler has it, for [14]; the rest does not use it.
HAVE_OMP=1
cc -O2 -Wall -pthread -fopenmp -o "$WORK/http_truth" "$SCN_DIR/../tools/http_truth.c" 2>/dev/null || {
    HAVE_OMP=
    cc -O2 -Wall -pthread -o "$WORK/http_truth" "$SCN_DIR/../tools/http_truth.c" || exit 1
}
# HTTPS too where OpenSSL is there to build it with (HTTP_LOAD_TLS=1).
if cc -O2 -Wall -pthread -DWITH_TLS -o "$WORK/http_load" "$SCN_DIR/../tools/http_load.c" -lssl -lcrypto 2>/dev/null \
    && openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
        -days 1 -subj /CN=localhost >/dev/null 2>&1; then
    HAVE_TLS=1
else
    HAVE_TLS=""
    cc -O2 -Wall -pthread -o "$WORK/http_load" "$SCN_DIR/../tools/http_load.c" || exit 1
fi
# The cases over TLS: the servers and loads take these from the environment,
# the agent reads TLS (--tls).
tls_on() { export TLS_CERT="$WORK/tls.crt" TLS_KEY="$WORK/tls.key" HTTP_LOAD_TLS=1 GRPC_TLS=1 AGENT_EXTRA=--tls; }
tls_off() { unset TLS_CERT TLS_KEY HTTP_LOAD_TLS GRPC_TLS AGENT_EXTRA; }

# --- thresholds ---------------------------------------------------------------
# Pairs must have both ends within 300 us of the server's own clock. The dev VM
# freezes for up to 130 ms every ~10 s, which can push a request or two out,
# and so can a server thread losing its CPU between a call and its clock
# reading: the loads below keep the servers' busy threads below the CPU count.
PAIRED_PCT_MIN=99
# The milestone's criterion: latency within 5% of the server's own figure.
LATENCY_ERR_PCT_MAX=5
# Share of requests whose CPU / sleep is within 100 us or 10% of the server's
# figure, and the error of the totals. Seen in the dev VM: 98-100%, within 4%.
ATTR_OK_PCT_MIN=90
ATTR_ERR_PCT_MAX=10
# What a wait behind another wait matches the server on: a lower bound, cut
# where it cannot be told where in the wait it fell.
BEHIND_OK_PCT_MIN=80
# Sleep charged to requests that never slept, as a share of the idle time the
# server reported. Without the wake-source rules this is 25-100%.
IDLE_PCT_MAX=1

# --- helpers ------------------------------------------------------------------

abs() { isnum "$1" && awk -v a="$1" 'BEGIN { print (a < 0 ? -a : a) }'; }
# a - b, or "?" if either is not a number: for messages, where $(( )) on an
# empty value would end the whole section without a word.
minus() { isnum "$1" && isnum "$2" && awk -v a="$1" -v b="$2" 'BEGIN { print a - b }' || echo "?"; }
boot_ns() { python3 -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))'; }

# Start a ground-truth server; its pid lands in SERVER_PID.
start_server() {
    local mode=$1 port=$2 log=$3
    shift 3
    spawn "$WORK/http_truth" "$mode" "$port" "$log" "$@"
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.3
}

# Start `blame` on every request; the rest of the arguments are passed on.
start_agent() {
    local log=$1
    shift
    # shellcheck disable=SC2086 # AGENT_EXTRA: options for every agent of a case, split.
    blame_kv "$log" --above 0 --interval 0 "$@" ${AGENT_EXTRA:-}
    for _ in $(seq 100); do
        grep -q 'blame: attached' "$log" 2>/dev/null && return 0
        sleep 0.1
    done
    bad "agent never reported being attached: $(cat "$log")"
    # The servers of this case would otherwise hold the ports for the next.
    stop_agent
    stop_servers
    return 1
}

stop_agent() {
    [[ -z "$AGENT_JOB" ]] && return
    sleep 0.5   # one drain interval, so the last requests are printed
    local pid
    for pid in $(live_agents); do sudo -n kill -INT "$pid" 2>/dev/null; done
    wait "$AGENT_JOB" 2>/dev/null
    AGENT_JOB=""
}

# Stop the servers so they write their logs.
stop_servers() { reap_tracked; }

client() { python3 "$WORKLOADS/http_client.py" "$PORT" "$@" >/dev/null 2>&1; }
load() { "$WORK/http_load" "$PORT" "$@" >/dev/null 2>&1; }

# A load that is running when the agent attaches must not be one of a fixed
# length: how long attaching takes (seconds, and more right after another
# agent left) would then decide how much of it is left to judge, down to
# nothing. It is given LATE_SECS, far more than it will run, and is told to
# stop a set time after the agent said it was attached: `late_stop SECONDS
# PID`. The load generators finish the requests they are in at SIGTERM.
LATE_SECS=600
late_stop() {
    sleep "$1"
    kill -TERM "$2" 2>/dev/null
    wait "$2" 2>/dev/null
}

# Run the comparison; the result line lands in CHECK.
# A checker that fails or says nothing is a failure of the case, said once.
check() {
    if ! CHECK=$(python3 "$WORKLOADS/http_check.py" "$@" 2>"$WORK/check.err") || [[ -z "$CHECK" ]]; then
        bad "the checker failed on $1: $(tail -1 "$WORK/check.err")"
        CHECK=""
        return 1
    fi
    note "$CHECK"
}
# The same for the other checkers: VAR SCRIPT ARGS... sets VAR.
run_checker() {
    local var=$1 out
    shift
    if ! out=$(python3 "$@" 2>"$WORK/check.err") || [[ -z "$out" ]]; then
        bad "the checker $(basename "$1") failed on $2: $(tail -1 "$WORK/check.err")"
        out=""
    fi
    printf -v "$var" '%s' "$out"
}
val() { echo "$CHECK" | grep -oP "(?<=\b$1=)-?[0-9.]+"; }

# wait_shares LOG: requests, and what percent of the time their unit was
# off its thread was a wait for a CPU (its own or its wakers'), for a channel
# or another task, for nothing known.
wait_shares() {
    python3 - "$WORKLOADS" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import http_check
reqs = http_check.load_kernel(sys.argv[2])
keys = [k for r in reqs[:1] for k in r if k.startswith("parked_")]
total = sum(r.get(k, 0) for r in reqs for k in keys) or 1
share = lambda names: 100 * sum(r.get("parked_" + n + "_ns", 0) for r in reqs for n in names) // total
print(len(reqs), share(["runnable", "waker_cpu"]), share(["channel", "task", "sync"]), share(["other"]))
PY
}

# --where: requests, their time off their thread (ms), and the % of it waiting
# to be run (waited_to_run_ns), over the requests that have it.
to_run_share() {
    python3 - "$WORKLOADS" "$1" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import http_check
reqs = [r for r in http_check.load_kernel(sys.argv[2]) if r["to_run_ns"] >= 0]
off = sum(r[k] for r in reqs for k in r if k.startswith("parked_"))
print(len(reqs), off // 1000000, 100 * sum(r["to_run_ns"] for r in reqs) // (off or 1))
PY
}

# Idle time the server reported, in microseconds (label 1 = idle).
truth_idle_us() {
    python3 - "$1" <<'EOF'
import struct, sys
rec = "<BBHIQQIIQQQQII"
data = open(sys.argv[1], "rb").read()
idle = 0
for off in range(0, len(data) - struct.calcsize(rec) + 1, struct.calcsize(rec)):
    r = struct.unpack_from(rec, data, off)
    if r[0] == 2 and r[1] == 1:
        idle += r[5] - r[4]
print(idle // 1000)
EOF
}

# expect_boundaries WHAT [SLACK]: SLACK requests may be counted on one side
# only (those under way at a cut-off).
expect_boundaries() {
    local what=$1 slack=${2:-0} diff
    if ! isnum "$(val truth)" || ! isnum "$(val kernel)"; then
        bad "$what: no counts to compare (truth=$(val truth) kernel=$(val kernel))"
        return 1
    fi
    diff=$(( $(val truth) - $(val kernel) ))
    (( ${diff#-} <= slack && $(val truth) > 0 )) \
        && ok "$what: every request seen once ($(val kernel))" \
        || bad "$what: server served $(val truth), agent reported $(val kernel)"
    ge "$(val paired_pct)" "$PAIRED_PCT_MIN" && (( $(val spurious) * 1000 <= $(val kernel) + 1000 )) \
        && ok "$what: starts and ends match the server's ($(val paired_pct)%)" \
        || bad "$what: paired $(val paired_pct)%, spurious $(val spurious)"
}

# Everything the agent reported pairs with a request the server served, with
# the right start and end, bar the odd one whose clock reading on the server
# side was delayed. (Requests the agent left out are checked by the callers.)
still_right() {
    (( $(val kernel) > 0 && ($(val kernel) - $(val paired)) * 1000 <= $(val kernel) + 1000 ))
}

# Thread-per-connection servers log every wait for the rest of a request:
# the agent's client-wait time must match where there was one, and be next to
# nothing where there was none (an idle keep-alive wait is not a client wait).
expect_client_waits() {
    local what=$1 need_samples=$2
    if (( need_samples )); then
        ge "$(val client_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val client_n) >= need_samples )) \
            && ok "$what: waits for the rest of a request match the server's ($(val client_ok_pct)% of $(val client_n))" \
            || bad "$what: client waits: ok $(val client_ok_pct)% of $(val client_n)"
    fi
    # At most 1 us per request on average, plus 1 ms in all.
    (( $(val client_extra_us) <= $(val kernel) + 1000 )) \
        && ok "$what: no client wait charged where the server had none ($(val client_extra_us)us)" \
        || bad "$what: $(val client_extra_us)us of client wait charged where the server had none"
}

expect_no_loss() {
    local what=$1 log=$2 name
    for name in "${@:3}"; do
        [[ "$(kernel_counter "$log" "$name")" == "0" ]] \
            && ok "$what: $name is 0" \
            || bad "$what: $name=$(kernel_counter "$log" "$name")"
    done
}

# Whether section N was asked for.
want() { [[ -z "${ONLY:-}" || " $ONLY " == *" $1 "* ]]; }

echo "blame request acceptance ($BIN)"
echo "  load=${DUR}s cpus=${NCPU}"

# --- [1] boundaries -----------------------------------------------------------
want 1 && source "$SCN_DIR/requests/01-boundaries.sh"

# --- [2] real servers ---------------------------------------------------------
want 2 && source "$SCN_DIR/requests/02-real-servers.sh"

# --- [3] attribution ----------------------------------------------------------
want 3 && source "$SCN_DIR/requests/03-attribution.sh"

# --- [4] limits ---------------------------------------------------------------
want 4 && source "$SCN_DIR/requests/04-limits.sh"

# --- [5] late attach ----------------------------------------------------------
want 5 && source "$SCN_DIR/requests/05-late-attach.sh"

# --- [6] discovery ------------------------------------------------------------
want 6 && source "$SCN_DIR/requests/06-discovery.sh"

# --- [7] no residue -----------------------------------------------------------
want 7 && source "$SCN_DIR/requests/07-no-residue.sh"

# --- [8] runtimes -------------------------------------------------------------
want 8 && source "$SCN_DIR/requests/08-runtimes.sh"

# --- [9] HTTP/2 ---------------------------------------------------------------
want 9 && source "$SCN_DIR/requests/09-http2.sh"

# --- [10] gRPC ----------------------------------------------------------------
want 10 && source "$SCN_DIR/requests/10-grpc.sh"

# --- [11] spawned units ------------------------------------------------------
want 11 && source "$SCN_DIR/requests/11-spawned.sh"

# --- [12] file services -------------------------------------------------------
want 12 && source "$SCN_DIR/requests/12-file-services.sh"

# --- [13] why a goroutine is off its thread -------------------------------------
want 13 && source "$SCN_DIR/requests/13-park-reasons.sh"

# --- [14] OpenMP teams ----------------------------------------------------------
want 14 && source "$SCN_DIR/requests/14-openmp.sh"

# --- [15] TLS ---------------------------------------------------------------------
want 15 && source "$SCN_DIR/requests/15-tls.sh"

# --- [16] in flight ---------------------------------------------------------------
want 16 && source "$SCN_DIR/requests/16-in-flight.sh"

echo
echo "result: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
