#!/usr/bin/env bash
# Acceptance: what the agent holds for processes and connections that come
# and go, and a few ways of building and running a server that it once did
# not see through. Every case here is one that was wrong before it was fixed:
# found by an experiment, kept as a check.
#
#   [1] HTTP/2 calls on connections of one call each keep their names; a
#       path is shown without its query, ids in it as a route
#   [2] two processes of one control group are both shown its throttled time
#   [3] a position-independent Go binary of Go 1.25 is read
#   [4] what is read from a Go binary is kept once, for all its processes,
#       and deleted with the last of them
#   [5] the probes of a process that is gone are taken off
#   [6] a process named by --pid is followed after its main thread has ended
#   [7] the agent ends quietly when what reads its output has gone
#   [8] OpenMP: a libgomp replaced under the running server, and a second
#       copy in the same process, are followed
#   [9] a process that ends while its TLS probes go on does not leave its
#       libssl taken for probed
#  [10] header tables of connections joined late are held to their size
#  [11] grpc-go: a handler that starts or ends after its connection was
#       closed is not taken for one of the next connection at that address
#  [12] what the kernel spends reclaiming memory for a request is said to be
#       that, out of its time on a CPU
#
# Usage: lifetime_acceptance.sh [path-to-blame-binary]
# Env: ONLY (space separated section numbers; default all),
#      GO (the go command), KEEP_WORK=1 (keep the logs)
# Exit: 0 when no check failed. A case that cannot run here says SKIP and
# why: it has not passed.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ -n "${1:-}" ]] && BLAME_BIN="$1"
resolve_bin || exit 1
need_root || exit 1

PORT=19400
WORKLOADS="$SCN_DIR/workloads"
TOOLS="$SCN_DIR/../tools"
WORK="$(mktemp -d)"
chmod 755 "$WORK"
AGENT_JOB=""
SCOPE=""
BPFTRACE_JOB=""
SKIP=0
skip() { echo "  SKIP  $1"; SKIP=$((SKIP + 1)); }

stop_agent() {
    [[ -z "$AGENT_JOB" ]] && return
    sleep 0.5 # one drain interval, so the last requests are printed
    local pid
    resume_agents
    for pid in $(live_agents); do sudo -n kill -INT "$pid" 2>/dev/null; done
    wait "$AGENT_JOB" 2>/dev/null
    AGENT_JOB=""
}

# Stop the servers `spawn` started.
stop_servers() { reap_tracked; }

cleanup() {
    [[ -n "$BPFTRACE_JOB" ]] && sudo -n kill "$BPFTRACE_JOB" 2>/dev/null
    stop_agent
    reap_tracked
    [[ -n "$SCOPE" ]] && sudo -n systemctl stop "$SCOPE" 2>/dev/null
    if [[ -n "${KEEP_WORK:-}" ]] || (( ${FAIL:-0} > 0 )); then
        echo "work directory kept: $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

# start_agent LOG ARGS...: `blame` in the background, its output in LOG;
# returns once it says it is attached. Every request is shown, or those
# slower than ABOVE ms.
start_agent() {
    local log=$1
    shift
    # --kv: as key=value lines (lib.sh: blame_kv); otherwise as text.
    if [[ "${1:-}" == --kv ]]; then
        shift
        blame_kv "$log" --above "${ABOVE:-0}" --interval 0 "$@"
    else
        sudo -n "$BIN" --above "${ABOVE:-0}" --interval 0 "$@" >"$log" 2>&1 &
        AGENT_JOB=$!
    fi
    for _ in $(seq 300); do
        grep -q 'blame: attached' "$log" 2>/dev/null && return 0
        sleep 0.1
    done
    bad "agent never reported being attached: $(head -c 300 "$log")"
    stop_agent
    reap_tracked
    return 1
}

# The agent's own process (not the sudo above it).
agent_pid() { live_agents | tail -1; }
agent_fds() { sudo -n ls "/proc/$(agent_pid)/fd" | wc -l; }
# How many entries a table of the agent's has.
entries() {
    sudo -n bpftool -j map dump name "$1" 2>/dev/null \
        | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))'
}
get() { curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$1"; }
# Whether section N was asked for.
want() { [[ -z "${ONLY:-}" || " $ONLY " == *" $1 "* ]]; }
isnum() { [[ $1 =~ ^[0-9]+$ ]]; }

cc -O2 -Wall -pthread -fopenmp -o "$WORK/http_truth" "$TOOLS/http_truth.c" 2>/dev/null && HAVE_OMP=1 || {
    HAVE_OMP=
    cc -O2 -Wall -pthread -o "$WORK/http_truth" "$TOOLS/http_truth.c" || exit 1
}
GO_CMD="${GO:-$(command -v go || true)}"
TT_TARGET="$(dirname "$(dirname "$BIN")")/tokio_truth"
tt_build() { cargo build --release --quiet "$@" --manifest-path "$TOOLS/tokio_truth/Cargo.toml" --target-dir "$TT_TARGET"; }
ttt_build() { cargo build --release --quiet --features tls "$@" --manifest-path "$TOOLS/tokio_truth/Cargo.toml" --target-dir "$TT_TARGET-tls"; }

echo "blame lifetime acceptance ($BIN)"

# --- [1] HTTP/2 on short connections ----------------------------------------
want 1 && {
echo
echo "[1] HTTP/2: connections of one call each, at one socket address after the other"
# The kernel gives a new connection the socket address the last one had, and
# stream ids start over: a call must get its own stream's headers, not find
# the next connection's in their place.
h2_calls() { # NAME COUNT GAP
    spawn python3 "$WORKLOADS/h2_short.py" server "$PORT"
    local server=${_TRACKED[-1]} total unnamed
    sleep 0.5
    start_agent "$WORK/h2_$1.log" --kv --pid "$server" || return
    python3 "$WORKLOADS/h2_short.py" calls "$PORT" "$2" "$3" >/dev/null
    sleep 1
    stop_agent
    stop_servers
    total=$(grep -c '^req ' "$WORK/h2_$1.log")
    unnamed=$(grep '^req ' "$WORK/h2_$1.log" | grep -vc ' path=POST?/short\.S/Call ')
    (( total == $2 && unnamed == 0 )) \
        && ok "$1: every call has its name ($total)" \
        || bad "$1: $unnamed of $total calls without their name ($2 made)"
}
h2_calls "100 connections a second" 1000 0.01
h2_calls "connections flat out" 10000 0

# What is kept of a connection is let go when it is closed. Kept until it was
# the least recently used of 8192, these 20000 connections (small headers)
# cost 14 MiB, and 60000 with 3 KB of headers each 107 MiB.
spawn python3 "$WORKLOADS/h2_short.py" server "$PORT"
server=${_TRACKED[-1]}
sleep 0.5
ABOVE=60000 start_agent "$WORK/h2_kept.log" --kv --pid "$server" && {
    start=$(awk '/^VmRSS/ {print $2}' "/proc/$(agent_pid)/status")
    python3 "$WORKLOADS/h2_short.py" calls "$PORT" 20000 0 >/dev/null
    sleep 0.5
    end=$(awk '/^VmRSS/ {print $2}' "/proc/$(agent_pid)/status")
    stop_agent
    isnum "$start" && isnum "$end" && (( end - start < 5000 )) \
        && ok "closed connections are let go (the agent's memory: $((start / 1024)) MiB, then $((end / 1024)) MiB after 20000 connections)" \
        || bad "the agent's memory: ${start:-?} kB, then ${end:-?} kB after 20000 connections"
}
stop_servers

# A query is not part of which method was called, and is not for showing;
# an id in a path is one route, as over HTTP/1.
spawn python3 "$WORKLOADS/h2_short.py" server "$PORT"
server=${_TRACKED[-1]}
sleep 0.5
start_agent "$WORK/h2_query.log" --pid "$server" && {
    for i in 1 2 3 4 5; do
        python3 "$WORKLOADS/h2_short.py" calls "$PORT" 1 0.3 "/items/$i?token=SECRET$i" >/dev/null
    done
    sleep 0.5
    stop_agent
    stop_servers
    (( $(grep -c SECRET "$WORK/h2_query.log") == 0 )) \
        && ok "no query is shown" \
        || bad "queries shown: $(grep -m1 SECRET "$WORK/h2_query.log" | cut -c1-120)"
    # In the table of methods: one row for the five calls.
    grep -q ' /items/{id}  *5 ' "$WORK/h2_query.log" \
        && ok "paths with ids are one route (5 calls in its row)" \
        || bad "paths with ids: $(grep -c ' /items/[0-9{][^ ]*  *[0-9]*  *0 ' "$WORK/h2_query.log") rows of methods for 5 calls of one route"
}
}

# --- [2] one control group, two processes -------------------------------------
want 2 && {
echo
echo "[2] two servers in one control group with a CPU limit"
if ! command -v systemd-run >/dev/null; then
    skip "no systemd-run to make a control group with a limit"
else
    SCOPE="blame-lifetime-$$.scope"
    sudo -n systemd-run --quiet --scope --unit="$SCOPE" -p CPUQuota=30% -- bash -c \
        "'$WORK/http_truth' tpc $PORT /dev/null & '$WORK/http_truth' tpc $((PORT + 1)) /dev/null & wait" \
        >/dev/null 2>&1 &
    sleep 1
    pids=()
    for port in "$PORT" "$((PORT + 1))"; do
        pids+=("$(pgrep -x http_truth | while read -r pid; do
            [[ "$(tr '\0' ' ' <"/proc/$pid/cmdline")" == *" tpc $port "* ]] && echo "$pid"
        done | head -1)")
    done
    if [[ -z "${pids[0]}" || -z "${pids[1]}" ]]; then
        bad "the two servers did not start in the control group"
    else
        blame_kv "$WORK/throttled.log" --above 100000 --interval 0 --duration 8 \
            --pid "${pids[0]}" --pid "${pids[1]}"
        sleep 2.5
        # 4 threads to each, every request 3 ms of CPU: far over 30% of one.
        python3 - "$PORT" "$((PORT + 1))" <<'EOF'
import socket, sys, threading, time
def run(port):
    end = time.time() + 4
    sock = socket.create_connection(("127.0.0.1", port))
    while time.time() < end:
        sock.sendall(b"GET /n?size=100&cpu=3000 HTTP/1.1\r\nHost: x\r\n\r\n")
        got = b""
        while b"\r\n\r\n" not in got:
            got += sock.recv(65536)
threads = [threading.Thread(target=run, args=(int(p),)) for p in sys.argv[1:] for _ in range(4)]
[t.start() for t in threads]
[t.join() for t in threads]
EOF
        wait "$AGENT_JOB" 2>/dev/null
        AGENT_JOB=""
        t=()
        for pid in "${pids[@]}"; do
            t+=("$(grep -o "process_cpu pid=$pid .*" "$WORK/throttled.log" | grep -oP '(?<=cgroup_throttled_ns=)[0-9]+' | tail -1)")
        done
        # Over a second each, and the same group's figure for both.
        isnum "${t[0]}" && isnum "${t[1]}" && (( t[0] > 1000000000 && t[0] == t[1] )) \
            && ok "both processes are shown the group's throttled time ($((t[0] / 1000000)) ms)" \
            || bad "throttled time: ${t[0]:-none} ns for one process, ${t[1]:-none} ns for the other"
    fi
    sudo -n systemctl stop "$SCOPE" 2>/dev/null
    SCOPE=""
fi
}

# --- [3] a position-independent Go 1.25 binary --------------------------------
want 3 && {
echo
echo "[3] Go 1.25, position-independent"
# Up to Go 1.25 the linker puts the function table of such a binary in the
# data made read-only after relocation, under another section name.
GO125="${GO125:-go1.25.7}"
if [[ -z "$GO_CMD" ]]; then
    skip "no go command"
elif ! (cd "$TOOLS/go_truth" && GOTOOLCHAIN="$GO125" "$GO_CMD" build -buildmode=pie -o "$WORK/go125_pie" .) 2>"$WORK/go125.err"; then
    skip "no $GO125 toolchain to build with: $(tail -1 "$WORK/go125.err")"
elif ! readelf -SW "$WORK/go125_pie" | grep -q '\.data\.rel\.ro\.gopclntab'; then
    skip "$GO125 built a binary with its function table under the usual name"
else
    spawn "$WORK/go125_pie" "$PORT" /dev/null
    server=${_TRACKED[-1]}
    sleep 0.5
    start_agent "$WORK/go125.log" --kv --pid "$server" && {
        for _ in 1 2 3 4 5; do get "$PORT/w?kids=2&kcpu=1000&size=200"; done
        stop_agent
        stop_servers
        grep -q "^blame: pid $server: .*spawned goroutines followed" "$WORK/go125.log" \
            && ok "its functions are found" \
            || bad "note: $(grep "^blame: pid $server" "$WORK/go125.log" | cut -c1-160)"
        helped=$(grep '^req ' "$WORK/go125.log" | grep -c ' helpers=3 ')
        (( helped == 5 )) \
            && ok "the goroutines a request starts are followed (5 of 5 requests)" \
            || bad "requests with their 3 helpers: $helped of 5"
    }
fi
}

# --- [4] Go tables, once a binary ---------------------------------------------
want 4 && {
echo
echo "[4] what is read from a Go binary is kept once for its processes"
if [[ -z "$GO_CMD" ]]; then
    skip "no go command"
elif ! command -v bpftool >/dev/null; then
    skip "no bpftool to count table entries with"
elif ! (cd "$TOOLS/go_truth" && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/go_truth" .); then
    bad "go_truth did not build"
else
    go_pids=()
    go_args=()
    for i in 0 1 2 3 4 5; do
        spawn "$WORK/go_truth" "$((PORT + i))" /dev/null
        go_pids+=("${_TRACKED[-1]}")
        go_args+=(--pid "${_TRACKED[-1]}")
    done
    sleep 0.5
    start_agent "$WORK/gobin.log" --kv "${go_args[@]}" && {
        bases=$(entries SPAWN_BASE)
        starts=$(entries SPAWN_SKIP)
        parks=$(entries GO_PARK_BASE)
        (( bases == 1 && parks == 1 && starts > 500 )) \
            && ok "six processes of one binary: one set of tables ($starts goroutine starts)" \
            || bad "six processes of one binary: SPAWN_BASE=$bases GO_PARK_BASE=$parks SPAWN_SKIP=$starts"
        kill "${go_pids[@]:0:5}"
        sleep 3
        (( $(entries SPAWN_SKIP) == starts )) \
            && ok "five of them gone: the tables stay for the sixth" \
            || bad "five gone: SPAWN_SKIP=$(entries SPAWN_SKIP), was $starts"
        # The last one still has them: a 2 ms sleep is a sleep, and what the
        # request starts is followed.
        for _ in 1 2 3; do get "$((PORT + 5))/w?sleep=2000&kids=2&kcpu=300&size=200"; done
        sleep 0.6
        slept=$(grep '^req ' "$WORK/gobin.log" | grep ' helpers=3 ' | grep -oP '(?<=parked_sleep_ns=)[0-9]+' | awk '$1 > 1500000' | wc -l)
        (( slept == 3 )) \
            && ok "the sixth is still told apart: sleeps as sleeps, helpers followed (3 of 3)" \
            || bad "the sixth: $slept of 3 requests with their sleep and helpers"
        kill "${go_pids[5]}"
        sleep 3
        left="$(entries SPAWN_SKIP) $(entries SPAWN_BASE) $(entries GO_WAIT_KIND) $(entries GO_SEMA_CALLER) $(entries GO_PARK_BASE)"
        [[ "$left" == "0 0 0 0 0" ]] \
            && ok "all gone: the tables are empty" \
            || bad "all gone: entries left in SPAWN_SKIP, SPAWN_BASE, GO_WAIT_KIND, GO_SEMA_CALLER, GO_PARK_BASE: $left"
        stop_agent
    }
    stop_servers
fi
}

# --- [5] probes of processes that are gone --------------------------------------
want 5 && {
echo
echo "[5] a server restarted under the agent: its probes come off"
if ! tt_build 2>"$WORK/tt_build.log"; then
    skip "tokio_truth did not build: $(tail -1 "$WORK/tt_build.log")"
else
    start_agent "$WORK/restart.log" --kv && {
        before=$(agent_fds)
        while_running=0
        for _ in 1 2 3; do
            spawn "$TT_TARGET/release/tokio_truth" "$PORT" /dev/null
            sleep 0.4
            get "$PORT/n?size=100"
            sleep 1.6
            get "$PORT/n?size=100"
            while_running=$(agent_fds)
            stop_servers
            sleep 3
        done
        after=$(agent_fds)
        seen=$(grep -c "lport=$PORT " "$WORK/restart.log")
        stop_agent
        (( while_running > before + 20 )) \
            && ok "the server gets its probes ($((while_running - before)) open files)" \
            || bad "open files: $before before, $while_running with the server running"
        # Other servers of the machine may have come or gone meanwhile.
        (( after < before + 20 )) \
            && ok "after three restarts none of them is left ($before open files before, $after after)" \
            || bad "open files: $before before, $after after three restarts"
        (( seen == 6 )) \
            && ok "every restarted server's requests are seen ($seen)" \
            || bad "requests seen: $seen of 6"
    }
fi
}

# --- [6] the main thread ends ------------------------------------------------------
want 6 && {
echo
echo "[6] a process named by --pid whose main thread ends"
if ! cc -O2 -Wall -pthread -o "$WORK/main_exit" "$TOOLS/main_exit.c"; then
    bad "main_exit did not build"
else
    # The main thread must end with the agent attached: it is given longer
    # than attaching takes.
    spawn "$WORK/main_exit" "$PORT" 8
    server=${_TRACKED[-1]}
    sleep 0.3
    start_agent "$WORK/main_exit.log" --kv --pid "$server" && {
        grep -q '^State:.*Z' "/proc/$server/status" 2>/dev/null \
            && bad "the main thread ended before the agent was attached"
        for i in 1 2 3; do get "$PORT/before$i"; done
        for _ in $(seq 120); do
            grep -q '^State:.*Z' "/proc/$server/status" 2>/dev/null && break
            sleep 0.1
        done
        sleep 0.3
        for i in 1 2 3; do get "$PORT/after$i"; done
        stop_agent
        before=$(grep -c 'GET /before' "$WORK/main_exit.log")
        after=$(grep -c 'GET /after' "$WORK/main_exit.log")
        grep -q '^State:.*Z' "/proc/$server/status" 2>/dev/null \
            || bad "the main thread did not end while the process lived on"
        (( before == 3 && after == 3 )) \
            && ok "its requests are seen before the main thread ends and after (3 and 3)" \
            || bad "requests seen: $before of 3 before the main thread ended, $after of 3 after"
    }
    stop_servers
fi
}

# --- [7] a closed pipe ---------------------------------------------------------------
want 7 && {
echo
echo "[7] what reads the agent's output goes away"
spawn "$WORK/http_truth" tpc "$PORT" /dev/null
server=${_TRACKED[-1]}
sleep 0.3
(
    sudo -n "$BIN" --json --above 0 --interval 1 --duration 8 --pid "$server" 2>"$WORK/pipe.err" | head -1 >/dev/null
    echo "${PIPESTATUS[0]}" >"$WORK/pipe.status"
) &
piped=$!
sleep 2.5
for _ in 1 2 3 4 5; do get "$PORT/n?size=200"; sleep 0.3; done
wait "$piped"
stop_servers
status=$(cat "$WORK/pipe.status")
# 141: ended by SIGPIPE, as any tool in a pipeline is.
[[ "$status" == 141 ]] && ! grep -q panicked "$WORK/pipe.err" \
    && ok "it ends as a tool in a pipeline does (status $status), without a panic" \
    || bad "status $status; $(grep -m1 panicked "$WORK/pipe.err" | cut -c1-120)"
}

# --- [8] OpenMP runtimes ---------------------------------------------------------------
want 8 && {
echo
echo "[8] OpenMP: a libgomp replaced under the server, and two in one process"
LIBGOMP=$(ldconfig -p 2>/dev/null | awk '/libgomp\.so\.1 /{print $NF; exit}')
if [[ -z "$HAVE_OMP" || -z "$LIBGOMP" ]]; then
    skip "no OpenMP to build with"
else
    # helpers NAME LOG: requests in LOG that had three helpers, and all of them.
    omp_helped() { grep '^req ' "$1" | grep -c ' helpers=3 '; }
    # A package upgrade puts a new file under the library's name; the server
    # goes on with the one it mapped.
    mkdir -p "$WORK/gomp"
    cp "$LIBGOMP" "$WORK/gomp/libgomp.so.1"
    LD_LIBRARY_PATH="$WORK/gomp" spawn "$WORK/http_truth" tpc "$PORT" /dev/null
    server=${_TRACKED[-1]}
    sleep 0.5
    cp "$LIBGOMP" "$WORK/gomp/new" && mv "$WORK/gomp/new" "$WORK/gomp/libgomp.so.1"
    if ! grep -q 'gomp/libgomp.so.1 (deleted)' "/proc/$server/maps"; then
        bad "replaced: the server does not run on the copy that was replaced"
    else
        start_agent "$WORK/omp_replaced.log" --kv --pid "$server" && {
            # The first region's function gets its probes at the next round.
            for _ in $(seq 8); do get "$PORT/n?omp=4&ocpu=3000"; sleep 0.4; done
            stop_agent
            helped=$(omp_helped "$WORK/omp_replaced.log")
            (( helped >= 6 )) \
                && ok "replaced: the team's threads are followed ($helped of 8 requests)" \
                || bad "replaced: $helped of 8 requests with their three helpers"
        }
    fi
    stop_servers

    cp "$LIBGOMP" "$WORK/gomp/libgomp.so.1"
    if ! cc -O2 -Wall -fopenmp -shared -fPIC -DWORK_ONLY -Wl,-rpath,"$WORK/gomp" \
            -o "$WORK/omp_work.so" "$TOOLS/omp_two.c" \
        || ! cc -O2 -Wall -pthread -fopenmp -o "$WORK/omp_two" "$TOOLS/omp_two.c"; then
        bad "omp_two did not build"
    else
        spawn "$WORK/omp_two" "$PORT" "$WORK/omp_work.so"
        server=${_TRACKED[-1]}
        sleep 0.5
        copies=$(grep libgomp "/proc/$server/maps" | awk '{print $6}' | sort -u | wc -l)
        if (( copies != 2 )); then
            bad "two copies: the server maps $copies libgomp files"
        else
            start_agent "$WORK/omp_two.log" --kv --pid "$server" && {
                for path in a b; do
                    for _ in $(seq 6); do get "$PORT/$path"; sleep 0.4; done
                done
                stop_agent
                a=$(grep 'line="GET /a"' "$WORK/omp_two.log" | grep -c ' helpers=3 ')
                b=$(grep 'line="GET /b"' "$WORK/omp_two.log" | grep -c ' helpers=3 ')
                (( a >= 4 && b >= 4 )) \
                    && ok "two copies: the teams of both are followed ($a and $b of 6 requests)" \
                    || bad "two copies: requests with their helpers: $a of 6 through one, $b of 6 through the other"
            }
        fi
        stop_servers
    fi
fi
}

# --- [9] a process that ends while its TLS probes go on ------------------------------
want 9 && {
echo
echo "[9] TLS: a process ends between its libssl probes and the rest (--tls)"
# A process with OpenSSL and rustls gets the probes on its libssl file first
# (they serve every process that maps the file), then those in its own
# binary. The agent is stopped between the two, the process killed, and the
# agent let go on: the second lot fails. The next server on that libssl must
# still be read.
LIBSSL=$(ldconfig -p 2>/dev/null | awk '/libssl\.so\.3 /{print $NF; exit}')
if ! command -v bpftrace >/dev/null; then
    skip "no bpftrace to stop the agent with"
elif [[ -z "$LIBSSL" ]] || ! command -v openssl >/dev/null; then
    skip "no OpenSSL 3"
elif ! openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
        -days 1 -subj /CN=localhost >/dev/null 2>&1; then
    bad "could not make a certificate"
elif ! ttt_build 2>"$WORK/ttt_build.log"; then
    skip "tokio_truth with TLS did not build: $(tail -1 "$WORK/ttt_build.log")"
else
    # A copy of libssl that no other process of the machine maps.
    mkdir -p "$WORK/ssl"
    cp "$LIBSSL" "$WORK/ssl/libssl.so.3"
    start_agent "$WORK/ssl.log" --kv --tls && {
        LD_PRELOAD="$WORK/ssl/libssl.so.3" TLS_CERT="$WORK/tls.crt" TLS_KEY="$WORK/tls.key" \
            spawn "$TT_TARGET-tls/release/tokio_truth" "$PORT" /dev/null
        victim=${_TRACKED[-1]}
        # The agent's perf_event_open calls: for no one process (a probe on a
        # file), then the first for the victim alone, where it is stopped.
        sudo -n bpftrace --unsafe -e 'tracepoint:syscalls:sys_enter_perf_event_open /comm == "'"$AGENT_NAME"'"/ {
            if ((int32)args->pid < 0) { @files++; }
            else if (args->pid == '"$victim"' && @files > 0 && @done == 0) { @done = 1; signal(19); printf("stopped\n"); }
        }' >"$WORK/bpftrace.out" 2>&1 &
        BPFTRACE_JOB=$!
        for _ in $(seq 100); do
            grep -q 'Attaching' "$WORK/bpftrace.out" && break
            sleep 0.1
        done
        sleep 1
        # Its first connection is what has the agent look at it.
        python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT)).close()"
        for _ in $(seq 100); do
            grep -q '^stopped' "$WORK/bpftrace.out" && break
            sleep 0.1
        done
        caught=""
        if grep -q '^stopped' "$WORK/bpftrace.out"; then
            caught=1
            kill -9 "$victim"
            wait "$victim" 2>/dev/null
            sleep 0.3
        fi
        resume_agents
        sudo -n kill "$BPFTRACE_JOB" 2>/dev/null
        BPFTRACE_JOB=""
        sleep 1.5
        reap_tracked
        LD_LIBRARY_PATH="$WORK/ssl" spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
        server=${_TRACKED[-1]}
        sleep 1
        grep -q "$WORK/ssl/libssl" "/proc/$server/maps" \
            || bad "the next server does not run on the libssl copy"
        made=$(python3 "$WORKLOADS/tls_http.py" load "$PORT" 3 2 | grep -oP '(?<=requests=)[0-9]+')
        sleep 1
        stop_agent
        stop_servers
        seen=$(grep -c "^req .* pid=$server " "$WORK/ssl.log")
        # Its first requests go by while its probes go on.
        if [[ -z "$caught" ]]; then
            bad "the agent was not caught between the two lots of probes: $(tail -1 "$WORK/bpftrace.out" | cut -c1-120)"
        else
            isnum "$made" && (( made > 20 && seen * 2 > made )) \
                && ok "the next server on that libssl is read ($seen of $made requests)" \
                || bad "the next server on that libssl: $seen of ${made:-no} requests seen"
        fi
    }
fi
}

# --- [10] header tables joined late --------------------------------------------------
want 10 && {
echo
echo "[10] HTTP/2 connections open before the agent, with large headers told to be kept"
# A header table joined late is kept by guess: by what the largest table
# could hold, not by a number of entries of any size.
spawn python3 "$WORKLOADS/h2_short.py" server "$PORT"
server=${_TRACKED[-1]}
sleep 0.5
python3 "$WORKLOADS/h2_short.py" headers "$PORT" 6 3000 8000 6 >"$WORK/headers.out" &
load=$!
sleep 1
rss_kb() { awk '/^VmRSS/ {print $2}' "/proc/$(agent_pid)/status"; }
ABOVE=60000 start_agent "$WORK/headers.log" --kv --pid "$server" && {
    start=$(rss_kb)
    wait "$load"
    sleep 0.5
    end=$(rss_kb)
    stop_agent
    calls=$(grep -oP '(?<=calls=)[0-9]+' "$WORK/headers.out")
    # 6 tables of 4096 entries of 8 KB each would be 190 MiB.
    isnum "$start" && isnum "$end" && [[ "$calls" == 18000 ]] && (( end - start < 30000 )) \
        && ok "the agent's memory stays where it was ($((start / 1024)) MiB, then $((end / 1024)) MiB after $calls calls)" \
        || bad "the agent's memory: ${start:-?} kB, then ${end:-?} kB after ${calls:-no} calls"
}
stop_servers
}

# --- [11] handlers that outlive their connection -----------------------------------
want 11 && {
echo
echo "[11] grpc-go: connections closed while their handlers still run"
# grpc-go hands a stream it has read to its handler after the connection was
# closed, and the handler answers. By then the socket's address is a later
# connection's, whose streams have the same ids: found by address alone, the
# handler was bound to that connection's request (7 to 19 calls of 22000 a
# run, shown with another goroutine and the wrong time before and after the
# handler), and 2000 lookups a run were counted as stream ids read wrong.
GRPC="$TOOLS/grpc_go_truth"
if [[ -z "$GO_CMD" ]]; then
    skip "no go command (set GO or put go on PATH)"
elif ! (cd "$GRPC" && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_go" ./server \
        && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_churn" ./churn) 2>"$WORK/grpc_build.err"; then
    bad "the gRPC test programs do not build: $(tail -1 "$WORK/grpc_build.err")"
else
    spawn "$WORK/grpc_go" "$PORT" "$WORK/churn.srv" 2
    server=${_TRACKED[-1]}
    sleep 0.5
    start_agent "$WORK/churn.log" --kv --pid "$server" && {
        "$WORK/grpc_churn" "$PORT" 24 15 2 30 "1500,0,0,0;1000,2000,1500,0;500,500,500,0;300,0,0,0;1000,0,0,5" \
            >"$WORK/churn.cli" 2>"$WORK/churn.err"
        sleep 1
        stop_agent
        stop_servers
        R=$(python3 "$WORKLOADS/grpc_check.py" "$WORK/churn.srv" "$WORK/churn.log" "$WORK/churn.cli" 2>&1 | tail -1)
        cval() { tr ' ' '\n' <<<"$R" | sed -n "s/^$1=//p"; }
        given_up=$(grep -c '^X ' "$WORK/churn.cli")
        unmatched=$(grep -aoP '(?<=grpc_handoff_unmatched=)[0-9]+' "$WORK/churn.log" | tail -1)
        isnum "$(cval followed)" && (( $(cval followed) > 5000 && given_up > 1000 )) \
            && (( $(cval named) == $(cval reported) && $(cval path_ok) == $(cval paths) \
                  && $(cval status_ok) == $(cval statuses) && $(cval trace_wrong) == 0 )) \
            && ok "every call that was answered has its name and status ($(cval reported) calls, $given_up more given up with their connection)" \
            || bad "calls: $R (given up: $given_up)"
        isnum "$(cval followed)" && (( $(cval followed) > 5000 && $(cval unit_ok) == $(cval followed) )) \
            && ok "each is attributed to the goroutine that ran it ($(cval unit_ok) of $(cval followed))" \
            || bad "attributed to the goroutine that ran it: $(cval unit_ok) of $(cval followed)"
        [[ "$unmatched" == 0 ]] \
            && ok "no handler of a closed connection is looked up at its address (grpc_handoff_unmatched=0)" \
            || bad "grpc_handoff_unmatched=${unmatched:-none} (handlers of closed connections looked up at an address that is another's)"
    }
    stop_servers
fi
}

# --- [12] memory reclaim on a request's thread ---------------------------------
want 12 && {
echo
echo "[12] requests the kernel reclaims memory for, in a control group at its limit"
# A thread whose memory the group cannot hold runs the kernel's reclaim
# itself, mostly on its CPU: that time was counted as its own computing, and
# only what it slept of it as memory. The tracepoints of reclaim are the
# truth: what of it ran on the request's thread, in its handler.
CG_MAX=$((1024 * 1024 * 1024))
if [[ -z "$GO_CMD" ]]; then
    skip "no go command (set GO or put go on PATH)"
elif ! command -v systemd-run >/dev/null || ! command -v bpftrace >/dev/null; then
    skip "needs systemd-run (a group with a memory limit) and bpftrace (the truth)"
elif [[ ! -e /proc/pressure/memory ]]; then
    skip "the kernel's pressure stall information is off (psi=0): reclaim is not marked"
elif ! (cd "$TOOLS/reclaim_truth" && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/reclaim_truth" .) 2>"$WORK/reclaim_build.err"; then
    bad "reclaim_truth does not build: $(head -c 300 "$WORK/reclaim_build.err")"
else
    rport=$((PORT + 20))
    # load SECONDS: 6 workers send requests one after the other.
    load() { "$WORK/reclaim_truth" -addr "127.0.0.1:$rport" -load "${1}s" -c 6 >/dev/null; }

    # Without a limit: nothing is reclaim.
    spawn "$WORK/reclaim_truth" -addr "127.0.0.1:$rport" -truth "$WORK/rc_free.truth"
    server=${_TRACKED[-1]}
    sleep 0.5
    start_agent "$WORK/rc_free.log" --kv --pid "$server" && {
        load 5
        sleep 1
        stop_agent
        total=$(grep -c '^req .*GET /work/' "$WORK/rc_free.log")
        some=$(grep '^req ' "$WORK/rc_free.log" | grep -vc ' reclaim_ns=0 ')
        (( total >= 300 && some == 0 )) \
            && ok "with memory to spare, no request's time is reclaim ($total requests)" \
            || bad "with memory to spare: $some of $total requests with reclaim"
    }
    stop_servers

    # At the limit: 4 goroutines fill the group with negative dentries first.
    SCOPE="blame-reclaim-$$.scope"
    sudo -n systemd-run --quiet --scope --unit="$SCOPE" -p MemoryMax="$CG_MAX" -p MemorySwapMax=0 -- \
        "$WORK/reclaim_truth" -addr "127.0.0.1:$rport" -mb 32 -neg 4 -dir "$WORK/neg" \
        -truth "$WORK/rc_full.truth" >/dev/null 2>&1 &
    sleep 1
    server=$(pgrep -nx reclaim_truth)
    cg="/sys/fs/cgroup$(sudo -n systemctl show -p ControlGroup --value "$SCOPE" 2>/dev/null)"
    for _ in $(seq 120); do
        (( $(cat "$cg/memory.current" 2>/dev/null || echo 0) >= CG_MAX * 95 / 100 )) && break
        sleep 0.5
    done
    if [[ -z "$server" ]] || (( $(cat "$cg/memory.current" 2>/dev/null || echo 0) < CG_MAX * 95 / 100 )); then
        bad "the group did not fill (server ${server:-not started}, $(( $(cat "$cg/memory.current" 2>/dev/null || echo 0) >> 20 )) MiB of $((CG_MAX >> 20)))"
    else
        sudo -n bpftrace "$TOOLS/reclaim_oracle.bt" "$server" >"$WORK/rc_full.oracle" 2>&1 &
        BPFTRACE_JOB=$!
        for _ in $(seq 300); do grep -q Attaching "$WORK/rc_full.oracle" && break; sleep 0.1; done
        start_agent "$WORK/rc_full.log" --kv --pid "$server" && {
            load 20
            sleep 1
            stop_agent
            sudo -n kill -INT "$BPFTRACE_JOB" 2>/dev/null
            wait "$BPFTRACE_JOB" 2>/dev/null
            BPFTRACE_JOB=""
            R=$(python3 "$WORKLOADS/reclaim_check.py" "$WORK/rc_full.truth" "$WORK/rc_full.oracle" "$WORK/rc_full.log")
            rval() { tr ' ' '\n' <<<"$R" | sed -n "s/^$1=//p"; }
            note "$R"
            truth=$(rval truth_cpu_us) seen=$(rval reclaim_us) irq=$(rval irq_us)
            # The tracepoints' time on a CPU has the interrupts in it; blame
            # says those apart.
            # Reclaim comes in stalls of the whole group, a second or more
            # for every request then running: what is judged is its time.
            if ! isnum "$truth" || (( $(rval with) < 5 || truth < 1000000 )); then
                bad "too little reclaim on requests to judge (at least 1 s on 5): $R"
            else
                (( (seen + irq) * 100 >= truth * 90 && (seen + irq) * 100 <= truth * 110 )) \
                    && ok "reclaim on a CPU is said to be reclaim: $((seen / 1000)) ms (+ $((irq / 1000)) ms interrupts) of $((truth / 1000)) ms by the kernel's tracepoints, $(rval with) requests" \
                    || bad "reclaim on a CPU: blame $seen us (+ $irq us interrupts), tracepoints $truth us ($R)"
                (( $(rval without_us) * 50 <= seen && $(rval over) == 0 && $(rval timed) * 100 >= $(rval requests) * 99 )) \
                    && ok "and nowhere else: $(rval without_us) us on the $(( $(rval timed) - $(rval with) )) requests no reclaim ran in; never more than on_cpu" \
                    || bad "reclaim where there was none, or more than on_cpu: $R"
            fi
        }
    fi
    sudo -n systemctl stop "$SCOPE" 2>/dev/null
    SCOPE=""
    sudo -n rm -rf "$WORK/neg"
fi
}

echo
echo "result: $PASS passed, $FAIL failed, $SKIP skipped"
(( FAIL == 0 ))
