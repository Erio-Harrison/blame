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
#
# What all of a process's threads waited for a CPU is tested apart, in
# tests/scenarios/cpu_wait.sh.
#
# Needs root or passwordless sudo, a C compiler, python3, curl. nginx is used if
# installed; the Go server needs a Go toolchain (skipped without one), the
# tokio server is built with cargo. The gRPC servers also need their
# libraries (grpc-go, tonic), fetched on the first build; skipped without.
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

# Comparisons fail on a value that is not a number: an empty one (a checker
# that did not say it), or nan (one with no samples to say it of).
isnum() { [[ $1 =~ ^[-+]?[0-9]+(\.[0-9]+)?$ ]]; }
le() { isnum "$1" && isnum "$2" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 <= b + 0) }'; }
ge() { isnum "$1" && isnum "$2" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 >= b + 0) }'; }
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
want 1 && {
echo
echo "[1] request boundaries against the server's own log"
for mode in tpc epoll pool; do
    scenarios="keepalive bigbody chunked slow head close abort down"
    # The pool server answers neither 100-continue nor pipelined requests.
    [[ "$mode" != pool ]] && scenarios="$scenarios expect100 pipeline"
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    start_server "$mode" "$PORT" "$WORK/b_$mode.bin" -b "$BACKEND_PORT"
    start_agent "$WORK/b_$mode.log" --pid "$SERVER_PID" || continue
    for scenario in $scenarios; do client "$scenario" 200 4; done
    stop_agent
    stop_servers
    check "$WORK/b_$mode.bin" "$WORK/b_$mode.log"
    expect_boundaries "$mode"
    # Slow clients, split bodies and 100-continue all leave the server waiting
    # for the rest of a request; only this server logs each such wait.
    [[ "$mode" == tpc ]] && expect_client_waits "$mode" 100
    expect_no_loss "$mode" "$WORK/b_$mode.log" req_parse_desync req_queue_full \
        req_response_unmatched req_insert_failed req_conn_insert_failed ringbuf_full
    # Method and path are kept; the query string, which can carry secrets, is not.
    grep -q '^req .*line="GET /k"' "$WORK/b_$mode.log" \
        && ! grep -q '^req .*line="[^"]*?' "$WORK/b_$mode.log" \
        && ok "$mode: requests carry their method and path, without the query string" \
        || bad "$mode: request lines are missing or carry a query string"
    # The abort scenario closes connections mid-request; nothing else may.
    aborted=$(kernel_counter "$WORK/b_$mode.log" req_aborted)
    in_flight=$(kernel_counter "$WORK/b_$mode.log" in_flight)
    note "aborted=$aborted in_flight=$in_flight"
    (( aborted > 0 && aborted <= 200 && in_flight == 0 )) \
        && ok "$mode: requests cut off by the client are counted as aborted, none left over" \
        || bad "$mode: aborted=$aborted in_flight=$in_flight"
done
}

# --- [2] real servers ---------------------------------------------------------
want 2 && {
echo
echo "[2] request counts against real servers"
mkdir -p "$WORK/www" && echo hello >"$WORK/www/index.html"
(cd "$WORK/www" && exec python3 -m http.server "$PORT" --bind 127.0.0.1) >"$WORK/py.log" 2>&1 &
PY_PID=$!
_TRACKED+=("$PY_PID")
sleep 0.7
start_agent "$WORK/py_slow.log" --pid "$PY_PID" && {
    for _ in $(seq 60); do
        python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/index.html').read()"
    done
    stop_agent
    stop_servers
    served=$(grep -c '"GET /index.html' "$WORK/py.log")
    seen=$(grep -c '^req .*line="GET /index.html"' "$WORK/py_slow.log")
    note "python http.server: served=$served seen=$seen"
    (( served == 60 && seen == served )) \
        && ok "python http.server: every request seen, with its method and path" \
        || bad "python http.server: served=$served seen=$seen"
}
if command -v nginx >/dev/null 2>&1; then
    cat >"$WORK/nginx.conf" <<EOF
daemon off; worker_processes 2; pid $WORK/nginx.pid; error_log $WORK/nginx.err;
events { worker_connections 256; }
http {
    access_log $WORK/nginx.access;
    client_body_temp_path $WORK/nb; proxy_temp_path $WORK/np; fastcgi_temp_path $WORK/nf;
    uwsgi_temp_path $WORK/nu; scgi_temp_path $WORK/ns;
    server { listen 127.0.0.1:$PORT; root $WORK/www; }
}
EOF
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    # No --pid: the workers are found because they listen.
    start_agent "$WORK/ng_slow.log" && {
        load 8 "$DUR" 1000 /index.html,/missing
        stop_agent
        stop_servers
        served=$(wc -l <"$WORK/nginx.access")
        seen=$(grep -c '^req .*lport='"$PORT"' ' "$WORK/ng_slow.log")
        note "nginx: served=$served seen=$seen"
        (( served > 100 && seen == served )) \
            && ok "nginx: every request seen" \
            || bad "nginx: served=$served seen=$seen"
    }
    # What a browser behind a proxy sends and gets: kilobytes of cookies in
    # one read, a path with a long query, a compressed answer that nginx
    # writes chunked from five and more buffers in one writev, and methods of
    # WebDAV and of caches. Each of these once lost the connection's requests.
    yes 'the quick brown fox jumps over the lazy dog' | head -c 300000 >"$WORK/www/big.txt"
    sed -i 's|server {|gzip on; gzip_types text/plain; gzip_min_length 1; large_client_header_buffers 8 16k; &|' "$WORK/nginx.conf"
    : >"$WORK/nginx.access"
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    start_agent "$WORK/ng_gzip.log" && {
        cookie="Cookie: $(head -c 12000 /dev/zero | tr '\0' c)"
        curl -s --compressed -H "$cookie" -o /dev/null "http://127.0.0.1:$PORT/big.txt?[1-150]"
        curl -s --compressed -o /dev/null "http://127.0.0.1:$PORT/index.html?q=$(head -c 6000 /dev/zero | tr '\0' q)&n=[1-50]"
        for m in PROPFIND PURGE REPORT MKCOL QUERY; do
            curl -s -X "$m" -o /dev/null "http://127.0.0.1:$PORT/index.html?[1-10]"
        done
        stop_agent
        stop_servers
        served=$(wc -l <"$WORK/nginx.access")
        seen=$(grep -c '^req .*lport='"$PORT"' ' "$WORK/ng_gzip.log")
        gz=$(grep -c '^req .*line="GET /big.txt"' "$WORK/ng_gzip.log")
        dav=$(grep -cE '^req .*line="(PROPFIND|PURGE|REPORT|MKCOL|QUERY) /index.html"' "$WORK/ng_gzip.log")
        note "nginx, compressed answers, large headers, other methods: served=$served seen=$seen compressed=$gz other_methods=$dav"
        (( served == 250 && seen == served && gz == 150 && dav == 50 )) \
            && ok "nginx: every request seen with compressed answers, 12 KB of cookies, a 6 KB query and WebDAV methods" \
            || bad "nginx: compressed answers, large headers, other methods: served=$served seen=$seen compressed=$gz other_methods=$dav"
        lost=$(grep '^kernel ' "$WORK/ng_gzip.log" | tail -1 | grep -o '[a-z0-9_]*=[0-9]* (!)' | tr '\n' ' ')
        [[ -z "$lost" ]] \
            && ok "nginx: nothing lost on those" \
            || bad "nginx: lost on those: $lost"
    }
    # HTTP/2 without TLS: nginx writes its frames with writev, several
    # buffers a call, and never one buffer of whole frames. Its direction of
    # a connection once never got in step, and the streams were left open.
    if nginx -V 2>&1 | grep -q http_v2_module && curl --version | grep -q HTTP2; then
        sed -i "s|server {|server { listen 127.0.0.1:$((PORT + 1)) http2; |" "$WORK/nginx.conf"
        spawn nginx -c "$WORK/nginx.conf"
        sleep 0.7
        start_agent "$WORK/ng_h2.log" && {
            h2="http://127.0.0.1:$((PORT + 1))"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/index.html?[1-40]"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/big.txt?[1-20]"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/missing?[1-10]"
            curl -s --http2-prior-knowledge -Z --parallel-max 10 -o /dev/null "$h2/big.txt?p=[1-30]"
            stop_agent
            stop_servers
            seen=$(grep -c '^req .*lport='"$((PORT + 1))"' ' "$WORK/ng_h2.log")
            aborted=$(kernel_counter "$WORK/ng_h2.log" req_aborted)
            note "nginx, HTTP/2: sent=100 seen=$seen aborted=$aborted"
            (( seen == 100 && aborted == 0 )) \
                && ok "nginx, HTTP/2 without TLS: every stream seen to its end" \
                || bad "nginx, HTTP/2 without TLS: sent=100 seen=$seen aborted=$aborted"
            expect_no_loss "nginx, HTTP/2" "$WORK/ng_h2.log" req_h2_lost req_stream_insert_failed
        }
    else
        note "nginx without HTTP/2, or curl without it; skipped"
    fi
    # Behind a load balancer that speaks the PROXY protocol, every connection
    # begins with a header that is not HTTP: a line (version 1) or a binary
    # block (version 2). The first request of each connection comes after
    # it, and where a connection carries one request, that is every request.
    sed -i "s|server {|server { listen 127.0.0.1:$((PORT + 2)) proxy_protocol; |" "$WORK/nginx.conf"
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    start_agent "$WORK/ng_pp.log" && {
        pp="http://127.0.0.1:$((PORT + 2))"
        for i in $(seq 40); do
            curl -s --haproxy-protocol -o /dev/null "$pp/index.html?v1=$i"
        done
        curl -s --haproxy-protocol -o /dev/null "$pp/index.html?kept=[1-20]"
        python3 - "$((PORT + 2))" <<'PY'
import socket, struct, sys
head = (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack(">H", 12)
        + bytes([192, 0, 2, 10, 192, 0, 2, 20]) + struct.pack(">HH", 51234, 443))
for i in range(40):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    # Half of them with the header in a write of its own.
    if i % 2:
        s.sendall(head)
        s.sendall(b"GET /index.html?v2=%d HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n" % i)
    else:
        s.sendall(head + b"GET /index.html?v2=%d HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n" % i)
    while s.recv(65536):
        pass
    s.close()
PY
        stop_agent
        stop_servers
        seen=$(grep -c '^req .*lport='"$((PORT + 2))"' ' "$WORK/ng_pp.log")
        served=$(grep -c 'index.html?\(v1\|v2\|kept\)=' "$WORK/nginx.access")
        note "nginx behind the PROXY protocol: served=$served seen=$seen"
        (( served == 100 && seen == 100 )) \
            && ok "nginx behind the PROXY protocol (versions 1 and 2): the first request of every connection is seen" \
            || bad "nginx behind the PROXY protocol: served=$served seen=$seen"
        expect_no_loss "nginx, PROXY protocol" "$WORK/ng_pp.log" req_parse_desync req_response_unmatched
    }
else
    note "nginx not installed; skipped"
fi

# A run's windows add up to the run, and each says the same requests by
# service, by method and one by one: under a load that goes on past the end
# of the run, which ends between two windows (5 s of 2 s windows) and on one
# (4 s).
for run in 5 4; do
    start_server tpc "$PORT" "$WORK/win.bin"
    load 8 $((run + 12)) 200 /cpu?us=100,/sleep?us=500 &
    LOAD_JOB=$!
    sleep 0.5
    sudo -n "$BIN" --json --list 0 --above 0 --interval 2 --duration "$run" --pid "$SERVER_PID" \
        >"$WORK/win$run.json" 2>"$WORK/win$run.err"
    kill -TERM "$LOAD_JOB" 2>/dev/null
    wait "$LOAD_JOB" 2>/dev/null
    stop_servers
    WIN=$(python3 "$WORKLOADS/windows_check.py" "$WORK/win$run.json" "$PORT")
    note "$WIN"
    wval() { echo "$WIN" | grep -oP "(?<= $1=)[0-9.]+"; }
    want_n=$(( (run + 1) / 2 ))
    [[ "$(wval same)" == 1 ]] && (( $(wval calls) > 1000 )) \
        && ok "a run of ${run}s: windows, total, methods, listed requests and the kernel side's count are the same requests ($(wval calls))" \
        || bad "a run of ${run}s: its figures are not of the same requests: $WIN"
    [[ "$(wval n)" == "$want_n" && "$(wval over_s)" == "$(wval total_over_s)" && "$(wval short)" == $((run % 2)) ]] \
        && ok "a run of ${run}s: $want_n windows that cover it, the last cut short only if the run ended inside it" \
        || bad "a run of ${run}s: windows do not cover it: $WIN"
done
}

# --- [3] attribution ----------------------------------------------------------
want 3 && {
echo
echo "[3] thread time lands on the right request"
# attribution CASE MODE CONNS THINK_US PATHS WHAT...   WHAT: cpu blk down idle client
attribution() {
    local name=$1 mode=$2 conns=$3 think=$4 paths=$5
    shift 5
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    start_server "$mode" "$PORT" "$WORK/a_$name.bin" -b "$BACKEND_PORT"
    start_agent "$WORK/a_$name.log" --pid "$SERVER_PID" || return
    load "$conns" "$DUR" "$think" "$paths"
    stop_agent
    stop_servers
    check "$WORK/a_$name.bin" "$WORK/a_$name.log"
    expect_boundaries "$name"
    le "$(abs "$(val latency_err_pct)")" "$LATENCY_ERR_PCT_MAX" \
        && ok "$name: latency within ${LATENCY_ERR_PCT_MAX}% of the server's ($(val latency_err_pct)%)" \
        || bad "$name: latency off by $(val latency_err_pct)%"
    local what key idle idle_pct
    for what in "$@"; do
        case "$what" in
            cpu | blk)
                [[ "$what" == cpu ]] && key="CPU time" || key="time asleep"
                ge "$(val "${what}_ok_pct")" "$ATTR_OK_PCT_MIN" \
                    && le "$(abs "$(val "${what}_err_pct")")" "$ATTR_ERR_PCT_MAX" \
                    && (( $(val "${what}_n") > 100 )) \
                    && ok "$name: $key per request matches the server's ($(val "${what}_ok_pct")% of $(val "${what}_n"), total $(val "${what}_err_pct")%)" \
                    || bad "$name: $key: ok $(val "${what}_ok_pct")% of $(val "${what}_n"), total $(val "${what}_err_pct")%"
                ;;
            down)
                ge "$(val down_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val down_n) > 100 )) \
                    && (( $(val down_split) == 0 )) \
                    && ok "$name: downstream waits timed by socket match the server's ($(val down_ok_pct)% of $(val down_n))" \
                    || bad "$name: downstream waits: ok $(val down_ok_pct)% of $(val down_n), $(val down_split) counted as several calls"
                ;;
            client) expect_client_waits "$name" 0 ;;
            idle)
                idle=$(truth_idle_us "$WORK/a_$name.bin")
                idle_pct=$(awk -v a="$(val idle_us)" -v b="$idle" 'BEGIN { printf "%.2f", (b > 0 ? a * 100 / b : 0) }')
                note "server idle ${idle}us; charged to requests that never slept $(val idle_us)us (${idle_pct}%)"
                (( idle > 100000 )) && le "$idle_pct" "$IDLE_PCT_MAX" \
                    && ok "$name: idle waits are not charged to requests" \
                    || bad "$name: ${idle_pct}% of the idle time was charged to requests"
                ;;
        esac
    done
    expect_no_loss "$name" "$WORK/a_$name.log" req_parse_desync
    # A thread that handed a request on can still be charged a little for it
    # after the request has finished; that time is dropped and counted.
    local late
    late=$(kernel_counter "$WORK/a_$name.log" req_late_time)
    (( late * 200 <= $(val kernel) )) \
        && ok "$name: time reported after its request finished is rare ($late)" \
        || bad "$name: req_late_time=$late of $(val kernel) requests"
}
# One thread per connection: bound at the read, everything observed directly.
attribution thread-per-conn tpc 4 2000 \
    "/n?size=200&cpu=500,/d?d=2000&size=200&cpu=300,/n?size=200&cpu=1500" cpu blk idle client
# A thread pool: the worker claims its time when it writes the response, and
# its wait on the queue must not come along.
attribution pool pool 4 2000 \
    "/n?size=200&cpu=600,/w?cpu=300&sleep=1000&size=200,/d?d=2000&cpu=300&size=200" cpu blk idle
attribution pool-busy pool 32 0 \
    "/n?size=200&cpu=600,/w?cpu=300&sleep=1000&size=200,/d?d=2000&cpu=300&size=200" cpu blk
# One event loop serving interleaved requests: downstream waits are timed on
# the downstream socket, and work resumed after an answer goes to its request.
attribution event-loop epoll 4 2000 "/n?size=200&cpu=500,/d?d=2000&size=200&cpu=300" cpu down idle
attribution event-loop-busy epoll 16 0 "/n?size=200&cpu=500,/d?d=2000&size=200&cpu=300" cpu down
# The answer to a downstream call comes in three pieces, 1.5 ms apart: the call
# lasts until the last of them is read.
attribution event-loop-pieces epoll 4 2000 \
    "/n?size=200&cpu=500,/d?d=2000&size=200&cpu=300&dchunk=40&dgap=1500" cpu down

# Sleeps the kernel marks itself: waiting for the disk, and stalled on memory.
# expect_stalls CASE KEY WHAT SAMPLES MEAN_US: at least SAMPLES requests, the
# time right on 90% of them and at least MEAN_US each on average, and next to
# none of it left in "other" (100 us per request).
expect_stalls() {
    local name=$1 key=$2 what=$3 samples=$4 mean_us=$5 n us other
    n=$(val "${key}_n"); us=$(val "${key}_us"); other=$(val "${key}_other_us")
    ge "$(val "${key}_ok_pct")" "$ATTR_OK_PCT_MIN" && (( n >= samples && us >= n * mean_us )) \
        && ok "$name: $what per request matches the server's ($(val "${key}_ok_pct")% of $n, $((us / n))us each)" \
        || bad "$name: $what: ok $(val "${key}_ok_pct")% of $n, ${us}us in all"
    (( other <= n * 100 )) \
        && ok "$name: those requests have no unexplained sleep (${other}us)" \
        || bad "$name: ${other}us of sleep on those requests is not explained"
    (( $(val stall_extra_us) <= 1000 )) \
        && ok "$name: no $what on the other requests ($(val stall_extra_us)us)" \
        || bad "$name: $(val stall_extra_us)us of disk or memory time on requests that had none"
}
# Reads that bypass the page cache (the scratch directory must be on a disk).
# The file is written by the first such request, before the agent looks.
start_server tpc "$PORT" "$WORK/a_disk.bin"
curl -s -o /dev/null "http://127.0.0.1:$PORT/warm?io=4"
start_agent "$WORK/a_disk.log" --pid "$SERVER_PID" && {
    load 4 "$DUR" 2000 "/n?size=200&cpu=300,/io?io=4096&size=200,/w?sleep=2000&size=200"
    stop_agent
    stop_servers
    check "$WORK/a_disk.bin" "$WORK/a_disk.log"
    # The request that wrote the file was served before the agent attached.
    expect_boundaries disk 1
    expect_stalls disk io "disk wait" 100 300
    # A plain sleep next to them is still a plain sleep.
    ge "$(val blk_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val blk_n) > 100 )) \
        && ok "disk: other sleeps are not taken for disk waits ($(val blk_ok_pct)% of $(val blk_n))" \
        || bad "disk: time asleep: ok $(val blk_ok_pct)% of $(val blk_n)"
}
# Appends flushed to disk. The kernel marks only part of the wait as one for
# the disk: on ext4 and xfs the wait for the journal commit is a plain sleep.
# Each way of flushing is checked on its own, next to plain sleeps.
flushes=(fsync fdatasync o_dsync syncfs)
for how in 0 1 2 3; do
    name="flush-${flushes[$how]}"
    start_server tpc "$PORT" "$WORK/a_$name.bin"
    start_agent "$WORK/a_$name.log" --pid "$SERVER_PID" || continue
    load 4 "$DUR" 2000 "/n?size=200&cpu=300,/f?fsync=4&how=$how&size=200,/w?sleep=2000&size=200"
    stop_agent
    stop_servers
    check "$WORK/a_$name.bin" "$WORK/a_$name.log"
    expect_boundaries "$name"
    expect_stalls "$name" io "disk wait" 100 50
    ge "$(val blk_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val blk_n) > 100 )) \
        && ok "$name: other sleeps are not taken for disk waits ($(val blk_ok_pct)% of $(val blk_n))" \
        || bad "$name: time asleep: ok $(val blk_ok_pct)% of $(val blk_n)"
done
# The agent attached while the threads flush: programs that mark a thread
# while it is inside a call (a flush, a socket made readable) come in pairs,
# and one attached before its pair once left threads marked for good (their
# sleeps counted as disk ever after; 70% too much disk on a real service).
# The load runs before the agent and on after it.
start_server tpc "$PORT" "$WORK/a_flush-late.bin"
"$WORK/http_load" "$PORT" 4 "$LATE_SECS" 2000 "/n?size=200&cpu=300,/f?fsync=4&size=200,/w?sleep=2000&size=200" >/dev/null 2>&1 &
late_load=$!
sleep 1
start_agent "$WORK/a_flush-late.log" --pid "$SERVER_PID" && {
    late_stop "$DUR" "$late_load"
    stop_agent
    stop_servers
    check "$WORK/a_flush-late.bin" "$WORK/a_flush-late.log"
    expect_stalls flush-late io "disk wait" 100 50
    ge "$(val blk_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val blk_n) > 100 )) \
        && ok "flush-late: other sleeps are not taken for disk waits ($(val blk_ok_pct)% of $(val blk_n))" \
        || bad "flush-late: time asleep: ok $(val blk_ok_pct)% of $(val blk_n)"
} || wait "$late_load"
# A cgroup held just below what its one busy thread needs: the kernel
# throttles the thread while it allocates. The delay grows with the square of
# the excess, so the limit is set 2% under the need (some 100 ms per request).
# With swap the kernel reclaims instead, on the thread's CPU, and throttles
# next to never (a WSL2 VM: 29 ms a request, against 270 ms without); the
# pages it swaps out are then waited for by requests that touch no memory.
# So the cgroup gets no swap.
MEM_KB=65536
MEM_CG="/sys/fs/cgroup/blame-m4-$$"
if sudo -n mkdir "$MEM_CG" 2>/dev/null && [[ -e "$MEM_CG/memory.high" ]]; then
    [[ -e "$MEM_CG/memory.swap.max" ]] && echo 0 | sudo -n tee "$MEM_CG/memory.swap.max" >/dev/null
    start_server tpc "$PORT" "$WORK/a_mem.bin"
    echo "$SERVER_PID" | sudo -n tee "$MEM_CG/cgroup.procs" >/dev/null
    curl -s -o /dev/null "http://127.0.0.1:$PORT/warm?mem=1024"
    sleep 0.2
    mem_high=$(( ($(cat "$MEM_CG/memory.current") + MEM_KB * 1024) * 1000 / 1022 ))
    start_agent "$WORK/a_mem.log" --pid "$SERVER_PID" && {
        echo "$mem_high" | sudo -n tee "$MEM_CG/memory.high" >/dev/null
        load 1 "$DUR" 2000 "/n?size=200&cpu=300,/m?mem=$MEM_KB&size=200"
        stop_agent
        stop_servers
        check "$WORK/a_mem.bin" "$WORK/a_mem.log"
        expect_stalls memory mem "memory stall" 10 10000
    }
    stop_servers
    sudo -n rmdir "$MEM_CG" 2>/dev/null
else
    note "no cgroup v2 memory controller; memory stall case skipped"
fi

# The time a request's CPU spent handling interrupts is a part of its own,
# not in its time on a CPU. Against the kernel's own tracepoints, summed per
# thread by bpftrace: a thread of this server is on a CPU for requests only.
# bpftrace is started once the agent is attached: with the same one first on
# every event, what each counts of the other's programs is the same at both
# ends of a stretch. Every thread must agree. Stretches of 200 us and more
# are left out of that on both sides and compared by their number: on a
# virtual machine the two tools do not time those alike (workloads/irq_check.py).
if command -v bpftrace >/dev/null; then
    start_server tpc "$PORT" "$WORK/a_irq.bin"
    start_agent "$WORK/a_irq.log" --pid "$SERVER_PID" && {
        sudo -n bpftrace "$SCN_DIR/../tools/irq_oracle.bt" "$SERVER_PID" >"$WORK/a_irq.oracle" 2>"$WORK/a_irq.oracle.err" &
        for _ in $(seq 100); do
            grep -q 'Attaching' "$WORK/a_irq.oracle" "$WORK/a_irq.oracle.err" 2>/dev/null && break
            sleep 0.1
        done
        sleep 1
        load 16 "$DUR" 0 "/n?size=200&cpu=500"
        sleep 0.3
        sudo -n pkill -INT -x bpftrace
        for _ in $(seq 50); do pgrep -x bpftrace >/dev/null || break; sleep 0.1; done
        stop_agent
        stop_servers
        run_checker IRQ "$WORKLOADS/irq_check.py" "$WORK/a_irq.log" "$WORK/a_irq.oracle"
        iv() { echo "$IRQ " | grep -oP "(?<=\b$1=)-?[0-9.]+"; }
        note "$IRQ"
        (( $(iv requests) > 1000 && $(iv oracle_us) > 1000 )) && le "$(abs "$(iv err_pct)")" 10 \
            && (( $(iv threads_ok) == $(iv threads) )) \
            && ok "interrupt time is the kernel's on every thread ($(iv irq_us)us against $(iv oracle_us)us, $(iv err_pct)%; $(iv threads) threads within 10%)" \
            || bad "interrupt time: $IRQ"
        (( $(iv long_reqs) <= 2 * $(iv oracle_long) + 10 && $(iv oracle_long) <= 2 * $(iv long_reqs) + 10 )) \
            && ok "long interrupts are as many as the kernel's ($(iv long_reqs) requests, $(iv oracle_long) stretches)" \
            || bad "long interrupts: $IRQ"
        (( $(iv parts_off) == 0 )) \
            && ok "every request's parts add up to its time, interrupts in between or not ($(iv requests))" \
            || bad "requests whose parts do not add up: $(iv parts_off) of $(iv requests)"
    }
    stop_servers
else
    note "no bpftrace; interrupt time not compared"
fi

# A request handed from the thread that reads it, through threads that only
# pass it on, to the one that answers: that one was idle until then, 200 ms
# and more, and none of that is the request's. And a body that leaves by
# splice, which the server never writes: the request ends all the same.
for hops in 1 2 3; do
    spawn python3 "$WORKLOADS/http_relay.py" serve "$PORT" "chain:$hops"
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/relay$hops.log" --pid "$SERVER_PID" || continue
    python3 "$WORKLOADS/http_relay.py" load "$PORT" 15 200 3000
    stop_agent
    stop_servers
    RELAY=$(python3 "$WORKLOADS/http_relay.py" check "$WORK/relay$hops.log" "$PORT" 15 3000)
    note "$RELAY"
    [[ "$RELAY" == "relay seen=15 over=0 cpu_low=0" ]] \
        && ok "handed on through $hops threads: the request has the answering thread's 3 ms, and none of its idle wait" \
        || bad "handed on through $hops threads: $RELAY"
    # The reading thread sleeps past the request's end, which another thread
    # wrote: idle, not late with time for it.
    expect_no_loss "handed on through $hops threads" "$WORK/relay$hops.log" req_late_time
done
spawn python3 "$WORKLOADS/http_relay.py" serve "$PORT" splice
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/splice.log" --pid "$SERVER_PID" && {
    python3 "$WORKLOADS/http_relay.py" load "$PORT" 200 0 0
    stop_agent
    stop_servers
    RELAY=$(python3 "$WORKLOADS/http_relay.py" check "$WORK/splice.log" "$PORT" 200 0)
    note "$RELAY"
    [[ "$RELAY" == "relay seen=200 over=0 cpu_low=0" ]] \
        && ok "a body sent with splice: every request seen" \
        || bad "a body sent with splice: $RELAY"
    expect_no_loss splice "$WORK/splice.log" req_parse_desync req_queue_full req_response_unmatched
}
# A response with no length, which ends when the server closes: the request's
# end is the last write, known to be the last only at the close. Its thread's
# time is the request's all the same.
spawn python3 "$WORKLOADS/http_relay.py" serve "$PORT" eof
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/eof.log" --pid "$SERVER_PID" && {
    python3 "$WORKLOADS/http_relay.py" loadeof "$PORT" 100 3000
    stop_agent
    stop_servers
    RELAY=$(python3 "$WORKLOADS/http_relay.py" check "$WORK/eof.log" "$PORT" 100 3000)
    note "$RELAY"
    [[ "$RELAY" == "relay seen=100 over=0 cpu_low=0" ]] \
        && ok "a response ended by closing: every request has its thread's 3 ms" \
        || bad "a response ended by closing: $RELAY"
    expect_no_loss "ended by closing" "$WORK/eof.log" req_late_time req_parse_desync req_response_unmatched
}
}

# --- [4] limits ---------------------------------------------------------------
want 4 && {
echo
echo "[4] what cannot be followed is counted; the rest stays correct"
start_server epoll "$PORT" "$WORK/l_pipe.bin"
start_agent "$WORK/l_pipe.log" --pid "$SERVER_PID" && {
    client pipe32 320 2
    client keepalive 100 2
    stop_agent
    stop_servers
    check "$WORK/l_pipe.bin" "$WORK/l_pipe.log"
    full=$(kernel_counter "$WORK/l_pipe.log" req_queue_full)
    (( full > 0 )) && grep -q 'req_queue_full=[0-9]* (!)' "$WORK/l_pipe.log" \
        && ok "more than 16 pipelined requests: the overflow is counted and flagged ($full)" \
        || bad "req_queue_full=$full"
    still_right && [[ "$(val kernel)" -ge 260 ]] \
        && ok "every request still reported is paired correctly ($(val kernel) of $(val truth))" \
        || bad "kernel=$(val kernel) paired=$(val paired) spurious=$(val spurious)"
}
start_server tpc "$PORT" "$WORK/l_tab.bin"
start_agent "$WORK/l_tab.log" --pid "$SERVER_PID" --max-requests 2 && {
    load 4 2 0 "/n?size=200&cpu=300"
    stop_agent
    stop_servers
    check "$WORK/l_tab.bin" "$WORK/l_tab.log"
    failed=$(kernel_counter "$WORK/l_tab.log" req_insert_failed)
    (( failed > 0 )) && grep -q 'req_insert_failed=[0-9]* (!)' "$WORK/l_tab.log" \
        && ok "a full request table is counted and flagged ($failed)" \
        || bad "req_insert_failed=$failed"
    still_right && [[ "$(val kernel)" -gt 0 ]] \
        && ok "every request still reported is paired correctly ($(val kernel) of $(val truth))" \
        || bad "kernel=$(val kernel) paired=$(val paired) spurious=$(val spurious)"
}
# The agent stopped while requests go on: the kernel side keeps running and
# the ring buffer overflows. Each request is one record, so what was dropped
# and what was reported make up what the server served.
start_server tpc "$PORT" "$WORK/l_ring.bin"
start_agent "$WORK/l_ring.log" --pid "$SERVER_PID" && {
    agent_pid=$(live_agents | head -1)
    sudo -n kill -STOP "$agent_pid"
    # Enough requests to fill the ring buffer several times over, not so
    # many a second that the server's own clock readings fall behind.
    load 4 4 200 "/n?size=200"
    # sudo stops with its child: continue both, or nobody reaps the agent.
    resume_agents
    stop_agent
    stop_servers
    check "$WORK/l_ring.bin" "$WORK/l_ring.log"
    full=$(kernel_counter "$WORK/l_ring.log" ringbuf_full)
    note "served=$(val truth) reported=$(val kernel) ringbuf_full=$full"
    (( full > 0 )) && grep -q 'ringbuf_full=[0-9]* (!)' "$WORK/l_ring.log" \
        && ok "a stopped agent: the dropped records are counted and flagged ($full)" \
        || bad "a stopped agent: ringbuf_full=$full"
    isnum "$full" && (( $(val kernel) + full == $(val truth) )) \
        && ok "reported and dropped make up every request served ($(val kernel) + $full = $(val truth))" \
        || bad "reported $(val kernel) + dropped $full != served $(val truth)"
    still_right \
        && ok "every request still reported is paired correctly ($(val kernel) of $(val truth))" \
        || bad "kernel=$(val kernel) paired=$(val paired) spurious=$(val spurious)"
}
}

# A HEAD among the requests that could not be queued: where its response ends
# is not known, so the connection is given up rather than guessed at.
want 4 && {
start_server epoll "$PORT" "$WORK/l_head.bin"
start_agent "$WORK/l_head.log" --pid "$SERVER_PID" && {
    client pipehead 320 2
    client keepalive 100 2
    stop_agent
    stop_servers
    check "$WORK/l_head.bin" "$WORK/l_head.log"
    desync=$(kernel_counter "$WORK/l_head.log" req_parse_desync)
    (( desync > 0 )) \
        && ok "a HEAD left out of a full queue gives the connection up, counted ($desync)" \
        || bad "pipelined HEAD overflow: req_parse_desync=$desync"
    still_right && [[ "$(val kernel)" -ge 100 ]] \
        && ok "every request still reported is paired correctly ($(val kernel) of $(val truth))" \
        || bad "kernel=$(val kernel) paired=$(val paired) spurious=$(val spurious)"
}

# Trace ids in HTTP/1.1 requests: in one read, split across reads (also
# inside the id), in names of other case, pipelined, after a body's length;
# none where there is none or the value is not one.
spawn python3 "$WORKLOADS/http_trace.py" serve "$PORT"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/tr.log" --pid "$SERVER_PID" && {
    python3 "$WORKLOADS/http_trace.py" client "$PORT" 8 > "$WORK/tr.expected"
    stop_agent
    stop_servers
    TR=$(python3 "$WORKLOADS/http_trace.py" check "$WORK/tr.expected" "$WORK/tr.log")
    note "$TR"
    trace_n() { echo "$TR" | grep -oP "(?<=\b$1=)[0-9]+"; }
    (( $(trace_n expected) > 100 && $(trace_n unreported) == 0 && $(trace_n right) == $(trace_n with_id) && $(trace_n wrong) == 0 )) \
        && ok "HTTP/1.1: every request's trace id is reported, however its headers arrived ($(trace_n right) of $(trace_n with_id))" \
        || bad "HTTP/1.1 trace ids: $TR"
    (( $(trace_n unexpected) == 0 && $(trace_n missing) == 0 )) \
        && ok "HTTP/1.1: none for requests without one or with a value that is not one" \
        || bad "HTTP/1.1 trace ids: $TR"
}

# HTTP/1.1 requests summed up by route, slow or not: none of them is slow
# enough to list, all are counted, ids in paths put together.
spawn python3 "$WORKLOADS/http_trace.py" serve "$PORT"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
sudo -n "$BIN" --json --above 1000 --interval 0 --pid "$SERVER_PID" >"$WORK/rt.json" 2>"$WORK/rt.err" &
AGENT_JOB=$!
for _ in $(seq 100); do grep -qs '"type":"process"' "$WORK/rt.json" && break; sleep 0.1; done
python3 "$WORKLOADS/http_trace.py" routes "$PORT" 8 > "$WORK/rt.expected"
stop_agent
stop_servers
RT=$(python3 "$WORKLOADS/http_trace.py" check-routes "$WORK/rt.expected" "$WORK/rt.json")
note "$RT"
listed=$(grep -c '"type":"call"' "$WORK/rt.json")
rtv() { echo "$RT" | grep -oP "(?<=\b$1=)[0-9]+"; }
(( $(rtv expected) == 5 && $(rtv right) == 5 && $(rtv extra) == 0 && listed == 0 )) \
    && ok "HTTP/1.1: every request summed up under its route, ids put together, none listed ($(rtv right) routes)" \
    || bad "HTTP/1.1 routes: $RT, listed $listed"

# Peeking reads, a header block of exactly the bytes parsed per call, and a
# protocol upgrade, against a server written for them.
spawn python3 "$WORKLOADS/http_quirks.py" serve "$PORT"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/q.log" --pid "$SERVER_PID" && {
    expected=$(python3 "$WORKLOADS/http_quirks.py" client "$PORT" 20)
    stop_agent
    stop_servers
    note "$expected"
    want_req=$(echo "$expected" | grep -oP '(?<=requests=)[0-9]+')
    want_up=$(echo "$expected" | grep -oP '(?<=upgrades=)[0-9]+')
    q_all=$(grep -c '^req .*line="GET /q/' "$WORK/q.log")
    q_unique=$(grep -oP '^req .*line="\KGET /q/[^"]*' "$WORK/q.log" | sort -u | wc -l)
    hdr=$(grep -c '^req .*status=200 .*line="GET /hdr4096"' "$WORK/q.log")
    up=$(grep -c '^req .*status=101 .*line="GET /up"' "$WORK/q.log")
    fake=$(grep -c 'line="GET /fake' "$WORK/q.log")
    note "q=$q_all unique=$q_unique hdr4096=$hdr up=$up fake=$fake"
    (( q_all == want_req - 2 * want_up && q_unique == q_all )) \
        && ok "a server that peeks before reading: every request seen once ($q_all)" \
        || bad "peeking server: $q_all requests reported, $q_unique distinct, $((want_req - 2 * want_up)) sent"
    (( hdr == want_up )) \
        && ok "a 4096-byte response header block in one call is followed ($hdr)" \
        || bad "4096-byte header responses reported: $hdr of $want_up"
    upgraded=$(kernel_counter "$WORK/q.log" req_upgraded)
    (( up == want_up && fake == 0 && upgraded == want_up )) \
        && ok "an upgraded connection: the upgrade request ends at 101, nothing after it is parsed" \
        || bad "upgrade: reported=$up req_upgraded=$upgraded requests inside the upgraded stream=$fake"
    expect_no_loss quirks "$WORK/q.log" req_parse_desync req_aborted req_response_unmatched
    [[ "$(kernel_counter "$WORK/q.log" in_flight)" == "0" ]] \
        && ok "quirks: no request left in flight" \
        || bad "quirks: in_flight=$(kernel_counter "$WORK/q.log" in_flight)"
}

# Downstream connections that carry more than one call at a time: one request
# pipelining three calls, and a connection shared by every thread.
spawn python3 "$WORKLOADS/http_down.py" backend "$BACKEND_PORT"
sleep 0.3
spawn python3 "$WORKLOADS/http_down.py" serve "$PORT" "$BACKEND_PORT"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/dn.log" --pid "$SERVER_PID" && {
    expected=$(python3 "$WORKLOADS/http_down.py" client "$PORT" 100)
    stop_agent
    stop_servers
    note "$expected"
    # Per path: requests, and those whose downstream figures are as they should be.
    down_stats=$(awk '/^req / {
        delete f
        for (i = 2; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
        lat = f["end_ns"] - f["start_ns"]; wait = f["down_wait_ns"]
        if ($0 ~ /line="GET \/pipe"/) {
            pipe++
            if (f["down_calls"] == 1 && wait >= 5500000 && wait <= lat &&
                f["down_service_ns"] >= 1500000 && f["down_service_ns"] <= 4000000 &&
                f["down_transfer_ns"] >= 3000000) pipe_ok++
        } else if ($0 ~ /line="GET \/shared"/) {
            shared++
            if (wait <= lat + 100000) shared_ok++
            if (f["down_calls"] > 0) shared_timed++
        }
    } END { printf "pipe=%d pipe_ok=%d shared=%d shared_ok=%d shared_timed=%d", pipe, pipe_ok, shared, shared_ok, shared_timed }' "$WORK/dn.log")
    note "$down_stats"
    dval() { echo "$down_stats" | grep -oP "(?<=\b$1=)[0-9]+"; }
    (( $(dval pipe) == 100 && $(dval pipe_ok) >= 95 )) \
        && ok "three pipelined downstream calls are timed as one, to the last answer ($(dval pipe_ok) of $(dval pipe))" \
        || bad "pipelined downstream calls: $(dval pipe_ok) of $(dval pipe) right"
    mixed=$(kernel_counter "$WORK/dn.log" req_down_mixed)
    (( $(dval shared) == 400 && $(dval shared_ok) == 400 && $(dval shared_timed) == 0 && mixed > 0 )) \
        && ok "calls of several requests overlapping on one connection are counted, not timed (req_down_mixed=$mixed, $(dval shared_timed) of $(dval shared) timed)" \
        || bad "shared downstream connection: req_down_mixed=$mixed, $(dval shared_ok) of $(dval shared) requests with a possible wait, $(dval shared_timed) timed"
    expect_no_loss downstream "$WORK/dn.log" req_parse_desync req_aborted req_response_unmatched
}
}

# --- [5] late attach ----------------------------------------------------------
want 5 && {
echo
echo "[5] attaching to a server that is already busy"
for mode in tpc epoll; do
    start_server "$mode" "$PORT" "$WORK/late_$mode.bin"
    "$WORK/http_load" "$PORT" 4 "$LATE_SECS" 500 "/n?size=3000&cpu=200" >/dev/null 2>&1 &
    LOAD_JOB=$!
    sleep 1.5
    start_agent "$WORK/late_$mode.log" --pid "$SERVER_PID" || { kill "$LOAD_JOB" 2>/dev/null; continue; }
    attached=$(boot_ns)
    late_stop "$DUR" "$LOAD_JOB"
    stop_agent
    stop_servers
    # Each connection is picked up at its first request after attaching.
    check "$WORK/late_$mode.bin" "$WORK/late_$mode.log" --after-ns $((attached + 200000000))
    expect_boundaries "$mode, from 0.2 s after attaching" 4
    resync=$(kernel_counter "$WORK/late_$mode.log" req_parse_resync)
    (( resync >= 4 )) \
        && ok "$mode: the open connections were picked up at a message start ($resync)" \
        || bad "$mode: req_parse_resync=$resync"
done
# Requests in the middle of their 3 ms sleep when the agent attaches make their
# downstream call after it, for a request it never saw. Each connection's later
# calls must still be timed (a call no request owned once stayed open for good).
start_server tpc "$BACKEND_PORT" "$WORK/late_be.bin"
start_server tpc "$PORT" "$WORK/late_down.bin" -b "$BACKEND_PORT"
"$WORK/http_load" "$PORT" 8 "$LATE_SECS" 500 "/d?sleep=3000&d=1000&size=200" >/dev/null 2>&1 &
LOAD_JOB=$!
sleep 1.5
start_agent "$WORK/late_down.log" --pid "$SERVER_PID" && {
    attached=$(boot_ns)
    late_stop "$DUR" "$LOAD_JOB"
    stop_agent
    stop_servers
    check "$WORK/late_down.bin" "$WORK/late_down.log" --after-ns $((attached + 200000000))
    # The server logs each of its threads' sleeps, the downstream wait among them.
    ge "$(val paired_pct)" "$PAIRED_PCT_MIN" \
        && ok "after attaching mid-call, every request after the cut-off is seen ($(val paired_pct)% of $(val truth))" \
        || bad "after attaching mid-call: $(val paired_pct)% of $(val truth) requests seen"
    ge "$(val blk_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val blk_n) > 100 )) \
        && ok "after attaching mid-call, downstream waits still count as the request's ($(val blk_ok_pct)% of $(val blk_n) right)" \
        || bad "after attaching mid-call: time asleep ok $(val blk_ok_pct)% of $(val blk_n), total $(val blk_err_pct)%"
}

# Threads that were asleep when the agent started and are all woken by one
# timer interrupt: each is first seen there, being woken, and every one must
# be (the kernel has few spare pieces to make a thread's storage from inside
# an interrupt: without having been given theirs beforehand, all but one of
# these went without, and their wakeups were not seen).
spawn python3 "$WORKLOADS/sleepers.py" 64 4
sleepers=${_TRACKED[-1]}
sleep 1
sudo -n "$BIN" --json --above 0 --list 0 --interval 0 --pid "$sleepers" \
    >"$WORK/sleepers.json" 2>"$WORK/sleepers.err" &
AGENT_JOB=$!
sleep 5
stop_agent
stop_servers
lost=$(grep -o '"lost":{[^}]*}' "$WORK/sleepers.json" | tail -1)
[[ "$lost" == '"lost":{}' ]] \
    && ok "threads asleep at the start, woken together by one interrupt, are all followed" \
    || bad "threads asleep at the start, woken together by one interrupt: ${lost:-no summary}"
# The same for threads born while the agent attaches, one every 20 ms: some
# after it has looked at the threads there are and before the program that
# sees new ones is on, asleep like the rest when the interrupt comes (without
# a second look once the programs are on, 23 to 40 of them went without).
spawn python3 "$WORKLOADS/sleepers.py" 2000 12 20
sleepers=${_TRACKED[-1]}
sleep 1
sudo -n "$BIN" --json --above 0 --list 0 --interval 0 --pid "$sleepers" \
    >"$WORK/born.json" 2>"$WORK/born.err" &
AGENT_JOB=$!
sleep 14
stop_agent
stop_servers
lost=$(grep -o '"lost":{[^}]*}' "$WORK/born.json" | tail -1)
[[ "$lost" == '"lost":{}' ]] \
    && ok "threads born while the agent attaches, woken together by one interrupt, are all followed" \
    || bad "threads born while the agent attaches, woken together by one interrupt: ${lost:-no summary}"
}

# --- [6] discovery ------------------------------------------------------------
want 6 && {
echo
echo "[6] servers are found without being named"
start_server tpc "$PORT" "$WORK/d_before.bin"
BEFORE_PID=$SERVER_PID
start_agent "$WORK/d.log" && {
    start_server tpc $((PORT + 1)) "$WORK/d_after.bin"
    AFTER_PID=$SERVER_PID
    load 2 2 1000 "/n?size=200&cpu=200" &
    LOAD_JOB=$!
    "$WORK/http_load" $((PORT + 1)) 2 2 1000 "/n?size=200&cpu=200" >/dev/null 2>&1
    wait "$LOAD_JOB"
    stop_agent
    stop_servers
    before=$(grep -c "^req .* pid=$BEFORE_PID " "$WORK/d.log")
    after=$(grep -c "^req .* pid=$AFTER_PID " "$WORK/d.log")
    note "requests: listening before the agent started=$before, started afterwards=$after"
    (( before > 100 )) && ok "a server already listening is traced" || bad "before=$before"
    (( after > 100 )) && ok "a server started later is traced from its first accept" || bad "after=$after"
}
}

# --- [7] no residue -----------------------------------------------------------
want 7 && {
echo
echo "[7] no residue after SIGKILL"
before=$(bpf_prog_ids)
maps_before=$(bpf_map_ids)
sudo -n "$BIN" >"$WORK/kill.log" 2>&1 &
AGENT_JOB=$!
for _ in $(seq 100); do
    grep -q 'blame: attached' "$WORK/kill.log" 2>/dev/null && break
    sleep 0.1
done
[[ "$(bpf_prog_ids)" != "$before" ]] \
    && ok "programs are loaded while the agent runs" \
    || bad "no new programs appeared while the agent was running"
for pid in $(live_agents); do sudo -n kill -KILL "$pid" 2>/dev/null; done
wait "$AGENT_JOB" 2>/dev/null
AGENT_JOB=""
sleep 0.5   # let the kernel reclaim the fds the dead process held
leaked=$(comm -13 <(echo "$before") <(bpf_prog_ids) | grep -c .)
(( leaked == 0 )) && ok "no orphaned programs" || bad "$leaked program(s) survived SIGKILL"
leaked=$(comm -13 <(echo "$maps_before") <(bpf_map_ids) | grep -c .)
(( leaked == 0 )) && ok "no orphaned maps" || bad "$leaked map(s) survived SIGKILL"
}

# --- [8] runtimes -------------------------------------------------------------
want 8 && {
echo
echo "[8] goroutines and tokio tasks"
# Requests that compute, and ones that compute, call downstream and compute
# again: the goroutine or task parks on the downstream socket meanwhile, and
# its thread serves others. They compute milliseconds, so that the tolerance
# is a tenth of it and not 100 us: a request's CPU has its time in the kernel,
# the probes' own among it, which these servers' figures (their spins) have
# not, and on the dev VM that drifts from some 15 us a request to 100 us.
RT_PATHS="/n?size=200&cpu=2000,/c?size=200&cpu=6000,/d?size=200&cpu=1200&d=2000&cpu2=2400"
# Computing right before and after a timer: the unit parks and resumes with
# no system call nearby, so where it stopped and started is not visible.
RT_TIMER_PATHS="/n?size=200&cpu=2000,/s?size=200&cpu=1200&sleep=2000&cpu2=1600"

# rt_run CASE SERVER CONNS THINK_US PATHS [agent options]: one load against
# SERVER (two scheduler threads) with a backend; the result lands in CHECK.
rt_run() {
    local name=$1 server=$2 conns=$3 think=$4 paths=$5
    shift 5
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn "$server" "$PORT" "$WORK/r_$name.bin" -b "$BACKEND_PORT" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/r_$name.log" --pid "$SERVER_PID" "$@" || return 1
    load "$conns" "$DUR" "$think" "$paths"
    stop_agent
    stop_servers
    check "$WORK/r_$name.bin" "$WORK/r_$name.log"
}

# rt_attributed CASE: boundaries, latency, CPU, downstream calls and time
# parked all match the server's own figures.
rt_attributed() {
    local name=$1 reads bad_reads
    # One freeze of the dev VM mistimes every request in flight on the server
    # side, a whole connection count of them, so only the share is held to.
    (( $(val truth) == $(val kernel) && $(val truth) > 0 )) \
        && ok "$name: every request seen once ($(val kernel))" \
        || bad "$name: server served $(val truth), agent reported $(val kernel)"
    ge "$(val paired_pct)" "$PAIRED_PCT_MIN" \
        && ok "$name: starts and ends match the server's ($(val paired_pct)%)" \
        || bad "$name: paired $(val paired_pct)%, spurious $(val spurious)"
    le "$(abs "$(val latency_err_pct)")" "$LATENCY_ERR_PCT_MAX" \
        && ok "$name: latency within ${LATENCY_ERR_PCT_MAX}% of the server's ($(val latency_err_pct)%)" \
        || bad "$name: latency off by $(val latency_err_pct)%"
    ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
        && (( $(val cpu_n) > 100 )) \
        && ok "$name: CPU time per request matches the server's ($(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%)" \
        || bad "$name: CPU time: ok $(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%"
    ge "$(val down_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val down_n) > 100 && $(val down_split) == 0 )) \
        && ok "$name: downstream calls are timed for the right request ($(val down_ok_pct)% of $(val down_n))" \
        || bad "$name: downstream calls: ok $(val down_ok_pct)% of $(val down_n), missed $(val down_missed)"
    ge "$(val park_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val park_n) > 100 )) \
        && ok "$name: time parked in the runtime is what no thread accounts for ($(val park_ok_pct)% of $(val park_n))" \
        || bad "$name: time parked: ok $(val park_ok_pct)% of $(val park_n)"
    reads=$(kernel_counter "$WORK/r_$name.log" unit_read); reads=${reads:-0}
    bad_reads=$(kernel_counter "$WORK/r_$name.log" unit_read_inconsistent); bad_reads=${bad_reads:-0}
    if [[ $name == tokio* ]]; then
        # Probes on task polls say which task runs: tokio's state is not read.
        (( reads == 0 )) \
            && ok "$name: which task runs is told by probes, not read from the runtime" \
            || bad "$name: unit_read=$reads although probes tell which task runs"
    else
        (( reads > 1000 && bad_reads == 0 )) \
            && ok "$name: the runtime's memory names its threads wherever its scheduler ran ($reads reads)" \
            || bad "$name: unit_read=$reads unit_read_inconsistent=$bad_reads"
    fi
}

# rt_suite NAME SERVER LEVEL: everything, for one server.
rt_suite() {
    local rt=$1 server=$2 level=$3 unseen
    rt_run "$rt" "$server" 8 2000 "$RT_PATHS" && {
        grep -qE "^blame: pid $SERVER_PID: .*: $level; spawned .* followed.*; why .* followed\b" "$WORK/r_$rt.log" \
            && ok "$rt: recognised ($(grep -oP "^blame: pid $SERVER_PID: \K.*" "$WORK/r_$rt.log"))" \
            || bad "$rt: not recognised: $(grep '^blame: pid' "$WORK/r_$rt.log")"
        rt_attributed "$rt"
    }
    # Every scheduler thread busy: units queue for threads and move between them.
    rt_run "$rt-busy" "$server" 32 0 "$RT_PATHS" && rt_attributed "$rt-busy"
    # Why units and not threads: a handler that waits for the goroutines or
    # tasks it spawned, which run on its thread meanwhile. By unit its CPU is
    # its own; by thread theirs is added to it. The handler computes 3 ms, so
    # that the tolerance is 300 us: its time in the kernel, the probes' own
    # among it, is counted as its CPU but is not in the server's figure, and
    # on the dev VM drifts from some 15 us a request to 100 us at times.
    local kids="/k?size=200&cpu=2000&kids=3&kcpu=1500&cpu2=1000"
    rt_run "$rt-kids" "$server" 32 0 "$kids" && {
        ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val cpu_n) > 100 )) \
            && ok "$rt: a handler waiting for what it spawned has its own CPU by unit ($(val cpu_ok_pct)% of $(val cpu_n) right)" \
            || bad "$rt: by unit, a handler waiting for what it spawned: CPU ok $(val cpu_ok_pct)%, total $(val cpu_err_pct)%"
    }
    rt_run "$rt-kids-by-thread" "$server" 32 0 "$kids" --threads-only && {
        le "$(val cpu_ok_pct)" 60 && (( $(val cpu_n) > 100 )) \
            && ok "$rt: by thread, the same load is wrong: the spawned units' CPU is the handler's ($(val cpu_ok_pct)% right, total $(val cpu_err_pct)%)" \
            || bad "$rt: by thread the handler's CPU is still right ($(val cpu_ok_pct)%): the load does not tell the two apart"
    }
    rt_run "$rt-timer" "$server" 32 0 "$RT_TIMER_PATHS" && {
        # CPU the agent could not place is counted where it reads which unit
        # a thread runs (Go); with a probe at every switch (tokio) there is
        # none to count, and the counter is not printed.
        unseen=$(kernel_counter "$WORK/r_$rt-timer.log" unit_cpu_unseen_ns)
        note "unit_cpu_unseen_ns=${unseen:-not counted}"
        unseen_ok=0
        if [[ -n "$unseen" ]]; then
            (( unseen < 10000000 )) && unseen_ok=1
        elif [[ $rt != go ]]; then
            unseen_ok=1
        fi
        # Probes say where the runtime switches goroutines or tasks: the CPU
        # around the timer wait is placed, and placed right.
        ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" 5 \
            && (( $(val cpu_n) > 100 && unseen_ok )) \
            && ok "$rt: CPU around a timer wait goes to the right request ($(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%, $([[ -n "$unseen" ]] && echo "${unseen}ns not placed" || echo "unplaced CPU not counted for $rt"))" \
            || bad "$rt: timer case: ok $(val cpu_ok_pct)%, total $(val cpu_err_pct)%, unit_cpu_unseen_ns=$unseen"
    }
}

GO_CMD="${GO:-$(command -v go || true)}"
if [[ -n "$GO_CMD" ]]; then
    (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/go_truth" .) \
        && rt_suite go "$WORK/go_truth" goroutine-level \
        || bad "go: the test server did not build"
    # The call made with net/http's client: the handler waits on a channel,
    # one goroutine of the connection writes the request and another reads
    # the answer, for whichever request has the connection. The call is the
    # request's all the same: its handler woke the one that wrote it.
    [[ -x "$WORK/go_truth" ]] && rt_run go-pool "$WORK/go_truth" 8 2000 "/n?size=200&cpu=2000,/p?size=200&cpu=1200&dp=5000&cpu2=2400" && {
        (( $(val truth) == $(val kernel) && $(val truth) > 0 )) \
            && ok "go-pool: every request seen once ($(val kernel))" \
            || bad "go-pool: server served $(val truth), agent reported $(val kernel)"
        ge "$(val down_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val down_n) > 100 && $(val down_split) == 0 )) \
            && ok "go-pool: calls through net/http's pooled client are timed for the right request ($(val down_ok_pct)% of $(val down_n))" \
            || bad "go-pool: pooled downstream calls: ok $(val down_ok_pct)% of $(val down_n), missed $(val down_missed), split $(val down_split)"
        mixed=$(kernel_counter "$WORK/r_go-pool.log" req_down_mixed)
        (( ${mixed:-0} * 50 <= $(val down_n) )) \
            && ok "go-pool: next to none of them mixed with another request's (${mixed:-0})" \
            || bad "go-pool: req_down_mixed=$mixed of $(val down_n) calls"
    }
    # HTTP/2 as net/http serves it: one goroutine reads the connection,
    # another starts a goroutine per request for its handler, others write.
    # The handler's goroutine touches no socket: a probe where it starts
    # points it out. The server logs what each handler did, by trace id.
    # Four requests at a time on four scheduler threads: a handler waits for
    # the goroutine that writes its response, which must not wait for a
    # thread in turn (the server cannot time that wait).
    # go_h2_case NAME BASE [agent options]
    go_h2_case() {
        local name=$1 base=$2 said
        shift 2
        spawn "$WORK/go_truth" "$PORT" "$WORK/r_$name.txt" -p 4 -h2 1
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        start_agent "$WORK/r_$name.log" --pid "$SERVER_PID" "$@" || return 1
        said=$("$WORK/go_truth" h2load "$base://127.0.0.1:$PORT" 2 2 "$DUR" \
            "/n?size=200&cpu=2400,/s?size=200&cpu=1200&sleep=3000&cpu2=1200,/c?size=200&cpu=1000&pch=3000,/m?size=200&cpu=1000&pmu=3000,/k?size=200&cpu=1500&kids=3&kcpu=1500")
        stop_agent
        stop_servers
        note "$said"
        run_checker CHECK "$WORKLOADS/goh2_check.py" "$WORK/r_$name.txt" "$WORK/r_$name.log" || return 1
        note "$CHECK"
        grep -q "^blame: pid $SERVER_PID: .*net/http's HTTP/2 handlers followed" "$WORK/r_$name.log" \
            && ok "$name: says it follows the handlers of net/http's HTTP/2" \
            || bad "$name: $(grep "^blame: pid $SERVER_PID" "$WORK/r_$name.log")"
        (( $(val truth) > 500 && $(val once) == $(val truth) )) && ge "$(val timed_pct)" 99 \
            && ok "$name: every request is reported once with its time followed ($(val once), $(val timed_pct)%)" \
            || bad "$name: served $(val truth), reported once $(val once), $(val timed_pct)% of them with their time"
        ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
            && ok "$name: the handler's CPU matches the server's ($(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%)" \
            || bad "$name: handler CPU: ok $(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%"
        ge "$(val sleep_ok_pct)" "$ATTR_OK_PCT_MIN" && ge "$(val chan_ok_pct)" "$ATTR_OK_PCT_MIN" \
            && ge "$(val sync_ok_pct)" "$ATTR_OK_PCT_MIN" \
            && (( $(val sleep_n) > 100 && $(val chan_n) > 100 && $(val sync_n) > 100 )) \
            && ok "$name: why the handler waited matches (sleep $(val sleep_ok_pct)%, channel $(val chan_ok_pct)%, mutex $(val sync_ok_pct)%)" \
            || bad "$name: waits: sleep $(val sleep_ok_pct)% of $(val sleep_n), channel $(val chan_ok_pct)% of $(val chan_n), mutex $(val sync_ok_pct)% of $(val sync_n)"
        ge "$(val kids_exact_pct)" 99 && ge "$(val kid_cpu_ok_pct)" "$ATTR_OK_PCT_MIN" \
            && le "$(abs "$(val kid_cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" && (( $(val kids_n) > 100 )) \
            && ok "$name: the goroutines a handler spawned are its request's ($(val kids_exact_pct)% counted, CPU $(val kid_cpu_ok_pct)%, total $(val kid_cpu_err_pct)%)" \
            || bad "$name: spawned: $(val kids_exact_pct)% of $(val kids_n) counted, CPU ok $(val kid_cpu_ok_pct)%, total $(val kid_cpu_err_pct)%"
    }
    # Attached while the load runs, its connections open. The server reads a
    # frame's header and its payload in two reads, so no read of it is whole
    # frames: the connection gets in step over several reads. What its header
    # blocks say is known as far as it can be: the client's table from before
    # is not, and a trace id goes under a name from it for good, but a field
    # with only its name missing still tells the request is no gRPC call, so
    # its status says how it went.
    # go_h2_late NAME BASE [agent options]
    go_h2_late() {
        local name=$1 base=$2 load reqs calls okd timed
        shift 2
        spawn "$WORK/go_truth" "$PORT" "$WORK/r_$name.txt" -p 4 -h2 1
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        "$WORK/go_truth" h2load "$base://127.0.0.1:$PORT" 2 2 "$((DUR + 12))" \
            "/n?size=200&cpu=2400,/s?size=200&cpu=1200&sleep=3000&cpu2=1200" >/dev/null 2>&1 &
        load=$!
        sleep 1
        if ! start_agent "$WORK/r_$name.log" --pid "$SERVER_PID" "$@"; then
            kill "$load" 2>/dev/null
            return 1
        fi
        wait "$load"
        stop_agent
        stop_servers
        reqs=$(grep -c '^req ' "$WORK/r_$name.log")
        # The run's totals by method, added up.
        calls=$(grep '^method ' "$WORK/r_$name.log" | grep -oP '(?<= calls=)[0-9]+' | paste -sd+ | bc)
        okd=$(grep '^method ' "$WORK/r_$name.log" | grep -oP '(?<= ok=)[0-9]+' | paste -sd+ | bc)
        timed=$(grep '^method ' "$WORK/r_$name.log" | grep -oP '(?<= timed=)[0-9]+' | paste -sd+ | bc)
        note "requests=$reqs calls=$calls ok=$okd timed=$timed"
        (( reqs > 500 && ${timed:-0} == ${calls:-0} )) \
            && ok "$name: requests on connections that were open are reported with their time ($reqs)" \
            || bad "$name: $reqs requests reported on connections that were open, $timed of $calls with their time"
        (( ${calls:-0} > 500 && ${okd:-0} * 10 >= ${calls:-0} * 9 )) \
            && ok "$name: and with how they were answered ($okd of $calls)" \
            || bad "$name: $okd of $calls requests on connections that were open have a known answer"
    }
    # No CPU to spare: sixty-four requests at a time that only compute, on
    # four scheduler threads. A handler waits for the goroutine that serves
    # its connection to write its response, which writes one stream's frames
    # after another's, each by a goroutine of its own that has to wait for a
    # thread like everything else: the handler's wait is for a CPU, through
    # them, more than for a channel.
    go_h2_busy() {
        local name=$1 n cpu chan other
        spawn "$WORK/go_truth" "$PORT" "$WORK/r_$name.txt" -p 4 -h2 1
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        start_agent "$WORK/r_$name.log" --pid "$SERVER_PID" || return 1
        "$WORK/go_truth" h2load "http://127.0.0.1:$PORT" 2 32 "$DUR" "/n?size=200&cpu=2400" >/dev/null 2>&1
        stop_agent
        stop_servers
        read -r n cpu chan other <<<"$(wait_shares "$WORK/r_$name.log")"
        note "$name: requests=$n waiting for a CPU $cpu%, for a channel $chan%, not known $other%"
        (( n > 500 && cpu > chan )) \
            && ok "$name: with no CPU to spare a handler's wait for its response to be written is a wait for a CPU ($cpu%, channel $chan%, $n requests)" \
            || bad "$name: $n requests: $cpu% of their wait is for a CPU, $chan% for a channel"
    }
    # Of the time before the handler first ran, its waits for a thread: from
    # when it was spawned, every time it was runnable, to when it ran (with
    # no CPU to spare most of the time before it; the rest, the goroutine
    # reading the connection had not got to it). Against bpftrace timing the
    # same goroutine in the runtime (tools/go_sched_oracle.sh).
    go_h2_split() {
        local name=$1 minor off got
        minor=$("$GO_CMD" env GOVERSION | grep -oP '(?<=go1\.)[0-9]+')
        case $minor in 23|24) off=160 ;; *) off=152 ;; esac
        spawn "$WORK/go_truth" "$PORT" "$WORK/r_$name.txt" -p 4 -h2 1
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        start_agent "$WORK/r_$name.log" --pid "$SERVER_PID" || return 1
        sudo -n "$SCN_DIR/../tools/go_sched_oracle.sh" "$WORK/go_truth" "$off" >"$WORK/r_$name.oracle" 2>"$WORK/r_$name.oracle.err" &
        for _ in $(seq 100); do
            grep -q 'Attaching' "$WORK/r_$name.oracle" "$WORK/r_$name.oracle.err" 2>/dev/null && break
            sleep 0.1
        done
        sleep 1
        "$WORK/go_truth" h2load "http://127.0.0.1:$PORT" 2 16 "$DUR" "/n?size=200&cpu=8000" >/dev/null 2>&1
        sudo -n pkill -INT -x bpftrace
        for _ in $(seq 50); do pgrep -x bpftrace >/dev/null || break; sleep 0.1; done
        stop_agent
        stop_servers
        run_checker got "$WORKLOADS/h2_split_check.py" "$WORK/r_$name.txt" "$WORK/r_$name.oracle" "$WORK/r_$name.log"
        sv() { echo "$got " | grep -oP "(?<=\b$1=)-?[0-9.]+"; }
        note "$name: $got"
        (( $(sv requests) > 300 && $(sv unknown) == 0 && $(sv compared) > 100 && $(sv over) == 0 )) && ge "$(sv within)" 99 \
            && ok "$name: the handler's waits for a thread before it ran are the runtime's ($(sv blame_us)us against $(sv oracle_us)us, $(sv within)% within 5%, $(sv compared) requests)" \
            || bad "$name: before_handler_runnable_ns: $got"
    }
    if [[ -x "$WORK/go_truth" && "$("$WORK/go_truth" h2load 2>&1)" == usage* ]]; then
        go_h2_case go-h2 http
        go_h2_late go-h2-late http
        go_h2_busy go-h2-busy
        if command -v bpftrace >/dev/null; then
            go_h2_split go-h2-split
        else
            note "no bpftrace; the handler's waits before it ran not compared"
        fi
        if [[ -n "$HAVE_TLS" ]]; then
            tls_on
            go_h2_case go-h2-tls https
            tls_off
        fi
    else
        note "the Go toolchain is older than 1.24: net/http's HTTP/2 server is skipped"
    fi
else
    note "no Go toolchain (set GO or put go on PATH); the Go server is skipped"
fi

# Over TLS, read from Go's crypto/tls (--tls): the same figures as without.
# Every Write and the handshake make a socket call that shows the connection.
if [[ -n "$GO_CMD" && -x "$WORK/go_truth" && -n "$HAVE_TLS" ]]; then
    tls_on
    rt_run go-tls "$WORK/go_truth" 8 2000 "$RT_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*TLS read from Go's crypto/tls" "$WORK/r_go-tls.log" \
            && ok "go-tls: the server's crypto/tls is read" \
            || bad "go-tls: $(grep "^blame: pid $SERVER_PID" "$WORK/r_go-tls.log")"
        rt_attributed go-tls
        expect_no_loss go-tls "$WORK/r_go-tls.log" tls_no_socket tls_unread
    }
    rt_run go-tls-busy "$WORK/go_truth" 32 0 "$RT_PATHS" && rt_attributed go-tls-busy
    tls_off
fi

TT_TARGET="$(dirname "$(dirname "$BIN")")/tokio_truth"
tt_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$TT_TARGET"; }
{ tt_build --offline 2>/dev/null || tt_build; } \
    && rt_suite tokio "$TT_TARGET/release/tokio_truth" task-level \
    || bad "tokio: the test server did not build"

# The call made on a pooled connection, as hyper's client makes it: a task
# of its own has the connection, and is woken by the request that lets go of
# one answer and by the next that sends its call. tokio schedules it once
# for both, so who woke it is the request before: the call is known to be
# the request's by whom its answer is handed to.
[[ -x "$TT_TARGET/release/tokio_truth" ]] \
    && rt_run tokio-pool "$TT_TARGET/release/tokio_truth" 8 2000 "/n?size=200&cpu=2000,/p?size=200&cpu=1200&dp=5000&cpu2=2400" && {
        (( $(val truth) == $(val kernel) && $(val truth) > 0 )) \
            && ok "tokio-pool: every request seen once ($(val kernel))" \
            || bad "tokio-pool: server served $(val truth), agent reported $(val kernel)"
        ge "$(val down_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val down_n) > 100 && $(val down_split) == 0 )) \
            && ok "tokio-pool: calls on a pooled connection are timed for the right request ($(val down_ok_pct)% of $(val down_n))" \
            || bad "tokio-pool: pooled downstream calls: ok $(val down_ok_pct)% of $(val down_n), missed $(val down_missed), split $(val down_split)"
    }

# A response whose head is written as many buffers of one call (a writev
# of more iovecs than are looked at up front): each is fetched as the parser
# comes to it.
[[ -x "$TT_TARGET/release/tokio_truth" ]] \
    && rt_run tokio-pieces "$TT_TARGET/release/tokio_truth" 8 2000 "/n?size=200&cpu=300&pieces=12,/n?size=3000&cpu=300&pieces=40" && {
        (( $(val truth) == $(val kernel) && $(val truth) > 100 )) \
            && ok "tokio-pieces: every request seen once, with response heads in many buffers ($(val kernel))" \
            || bad "tokio-pieces: server served $(val truth), agent reported $(val kernel)"
        expect_no_loss tokio-pieces "$WORK/r_tokio-pieces.log" req_parse_desync req_iov_truncated
    }

# The same server over rustls (tokio-rustls, built with its `tls` feature).
if [[ -n "$HAVE_TLS" ]]; then
    ttt_build() { cargo build --release --quiet --features tls "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$TT_TARGET-tls"; }
    if { ttt_build --offline 2>/dev/null || ttt_build; }; then
        tls_on
        rt_run tokio-tls "$TT_TARGET-tls/release/tokio_truth" 8 2000 "$RT_PATHS" && {
            grep -q "^blame: pid $SERVER_PID: .*TLS read from rustls" "$WORK/r_tokio-tls.log" \
                && ok "tokio-tls: the server's rustls is read" \
                || bad "tokio-tls: $(grep "^blame: pid $SERVER_PID" "$WORK/r_tokio-tls.log")"
            rt_attributed tokio-tls
            expect_no_loss tokio-tls "$WORK/r_tokio-tls.log" tls_no_socket tls_unread tls_call_unread
        }
        # rustls gives what it sends, and says how much it took, in other
        # places from one build to the next: an older rustls, which returns
        # the count in a register, and one built for size, which is told
        # where to put its result in a register of its own.
        for build in old small; do
            ttr_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth_rustls/$build/Cargo.toml" --target-dir "$TT_TARGET-tls-$build"; }
            if { ttr_build --offline 2>/dev/null || ttr_build; }; then
                rt_run "tokio-tls-$build" "$TT_TARGET-tls-$build/release/tokio_truth" 8 2000 "$RT_PATHS" && {
                    grep -q "^blame: pid $SERVER_PID: .*TLS read from rustls" "$WORK/r_tokio-tls-$build.log" \
                        && ok "tokio-tls-$build: the server's rustls is read" \
                        || bad "tokio-tls-$build: $(grep "^blame: pid $SERVER_PID" "$WORK/r_tokio-tls-$build.log")"
                    rt_attributed "tokio-tls-$build"
                    expect_no_loss "tokio-tls-$build" "$WORK/r_tokio-tls-$build.log" tls_no_socket tls_unread tls_call_unread req_aborted
                }
            else
                bad "tokio-tls-$build: the test server did not build"
            fi
        done
        rt_run tokio-tls-busy "$TT_TARGET-tls/release/tokio_truth" 32 0 "$RT_PATHS" && rt_attributed tokio-tls-busy
        # rustls is handed lists of many buffers (the head in twelve, in
        # forty), and more than it takes at once: its buffer of records
        # holds some 64 KiB, and the rest is offered again. Only what it took
        # was sent.
        rt_run tokio-tls-big "$TT_TARGET-tls/release/tokio_truth" 8 2000 \
            "/n?size=200&cpu=300&pieces=12,/n?size=200000&cpu=300,/n?size=70000&cpu=300&pieces=40" && {
            (( $(val truth) == $(val kernel) && $(val truth) > 100 )) \
                && ok "tokio-tls-big: every request seen once, with responses in many buffers and over 64 KiB ($(val kernel))" \
                || bad "tokio-tls-big: server served $(val truth), agent reported $(val kernel)"
            ge "$(val paired_pct)" "$PAIRED_PCT_MIN" \
                && ok "tokio-tls-big: starts and ends match the server's ($(val paired_pct)%)" \
                || bad "tokio-tls-big: paired $(val paired_pct)%, spurious $(val spurious)"
            expect_no_loss tokio-tls-big "$WORK/r_tokio-tls-big.log" tls_no_socket tls_call_unread req_parse_desync req_aborted
        }
        # A connection's first request has waited since its own bytes came,
        # not since the handshake's: thirty connections of one request each.
        if command -v curl >/dev/null 2>&1; then
            spawn "$TT_TARGET-tls/release/tokio_truth" "$PORT" "$WORK/r_tokio-tls-first.bin" -p 2
            SERVER_PID="${_TRACKED[-1]}"
            sleep 0.5
            start_agent "$WORK/r_tokio-tls-first.log" --pid "$SERVER_PID" && {
                for _ in $(seq 30); do
                    curl -sk --http1.1 -o /dev/null "https://127.0.0.1:$PORT/n?size=200"
                done
                stop_agent
                stop_servers
                # Median of start - ready, in us; a handshake takes a millisecond and more.
                first_q=$(grep '^req ' "$WORK/r_tokio-tls-first.log" | awk '{
                        s = r = 0
                        for (i = 1; i <= NF; i++) {
                            if ($i ~ /^start_ns=/) s = substr($i, 10)
                            if ($i ~ /^ready_ns=/) r = substr($i, 10)
                        }
                        if (r > 0) print int((s - r) / 1000)
                    }' | sort -n | awk '{ v[NR] = $1 } END { print (NR >= 25 ? v[int((NR + 1) / 2)] : "?") }')
                isnum "$first_q" && (( first_q < 600 )) \
                    && ok "tokio-tls-first: a connection's first request has been queued since its own bytes arrived (median ${first_q} us)" \
                    || bad "tokio-tls-first: median queued time of the first requests is ${first_q} us (the handshake's?)"
            }
        fi
        # A client that reads slowly: the server's socket fills up, and what
        # rustls took waits for a later write, by a task that may be run by
        # another thread by then.
        if command -v curl >/dev/null 2>&1; then
            spawn "$TT_TARGET-tls/release/tokio_truth" "$PORT" "$WORK/r_tokio-tls-slow.bin" -p 2
            SERVER_PID="${_TRACKED[-1]}"
            sleep 0.5
            start_agent "$WORK/r_tokio-tls-slow.log" --pid "$SERVER_PID" && {
                slow="https://127.0.0.1:$PORT/n?size=1048576"
                for _ in 1 2 3 4; do
                    curl -sk --http1.1 --limit-rate 1500K -o /dev/null -o /dev/null -o /dev/null \
                        "$slow" "$slow" "https://127.0.0.1:$PORT/n?size=200" &
                done
                wait_jobs=$(jobs -p | tail -4)
                # shellcheck disable=SC2086 # the four curls
                wait $wait_jobs 2>/dev/null
                sleep 0.5
                stop_agent
                stop_servers
                slow_n=$(grep -c '^req ' "$WORK/r_tokio-tls-slow.log")
                (( slow_n == 12 )) \
                    && ok "tokio-tls-slow: every response to a client that reads slowly is seen (12)" \
                    || bad "tokio-tls-slow: 12 requests, the agent reported $slow_n"
                expect_no_loss tokio-tls-slow "$WORK/r_tokio-tls-slow.log" tls_no_socket tls_call_unread req_parse_desync req_aborted
            }
        fi
        tls_off
    else
        bad "tokio-tls: the test server did not build"
    fi
fi

# A server that starts after the agent is found when it accepts a connection,
# and looked at within a second; from then on it is attributed by unit.
RT_LATE="$TT_TARGET/release/tokio_truth"
[[ -x "$RT_LATE" ]] && {
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    start_agent "$WORK/r_late.log" && {
        spawn "$RT_LATE" "$PORT" "$WORK/r_late.bin" -b "$BACKEND_PORT" -p 2
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        load 4 1 2000 "/n?size=200&cpu=300"
        sleep 1.2
        late_from=$(boot_ns)
        load 32 "$DUR" 0 "$RT_PATHS"
        stop_agent
        stop_servers
        check "$WORK/r_late.bin" "$WORK/r_late.log" --after-ns "$late_from"
        grep -qE "^blame: pid $SERVER_PID: .*: task-level(;.*)?\$" "$WORK/r_late.log" \
            && ge "$(val paired_pct)" "$PAIRED_PCT_MIN" \
            && ge "$(val down_ok_pct)" "$ATTR_OK_PCT_MIN" && ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" \
            && (( $(val down_n) > 100 )) \
            && ok "a server started after the agent is recognised and attributed by task (seen $(val paired_pct)%, CPU $(val cpu_ok_pct)%, downstream $(val down_ok_pct)%)" \
            || bad "late server: $(grep "^blame: pid $SERVER_PID" "$WORK/r_late.log") seen $(val paired_pct)%, CPU $(val cpu_ok_pct)% downstream $(val down_ok_pct)% of $(val down_n)"
    }
}
}

# --- [9] HTTP/2 ---------------------------------------------------------------
want 9 && {
echo
echo "[9] HTTP/2 streams against a server that speaks it frame by frame"
h2val() { echo "$H2 " | grep -oP "(?<=\\b$1=)[0-9]+"; }
# h2_case NAME CHUNK [CLIENT [TOL_US]]: every shape of request and answer (or
# what CLIENT sends); the server reads CHUNK bytes at a time. TOL_US: how far
# a start or end may be from the server's.
h2_case() {
    local name=$1 chunk=$2 said
    spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_$name.srv" "$chunk"
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/h2_$name.log" --pid "$SERVER_PID" || return
    said=$(python3 "$WORKLOADS/h2_quirks.py" "${3:-client}" "$PORT")
    stop_agent
    stop_servers
    run_checker H2 "$WORKLOADS/h2_check.py" "$WORK/h2_$name.srv" "$WORK/h2_$name.log" --tol-us "${4:-300}"
    note "$said"
    note "$H2"
    (( $(h2val streams) >= 290 && $(h2val missing) == 0 && $(h2val extra) == 0 )) \
        && ok "$name: every stream the server answered is reported once ($(h2val answered))" \
        || bad "$name: missing=$(h2val missing) extra=$(h2val extra) of $(h2val answered)"
    # One freeze of the dev VM mistimes the streams in flight; a handful at most.
    (( $(h2val mistimed) * 50 <= $(h2val answered) )) \
        && ok "$name: their starts and ends match the server's ($(h2val paired) of $(h2val answered))" \
        || bad "$name: $(h2val mistimed) of $(h2val answered) streams mistimed"
    local resets
    resets=$(kernel_counter "$WORK/h2_$name.log" req_reset)
    (( $(h2val reset) > 20 && $(h2val reset_reported) == $(h2val reset) && $(h2val misflagged) == 0 \
        && resets == $(h2val reset) )) \
        && ok "$name: streams reset by either side are reported as reset, and no others ($resets)" \
        || bad "$name: reset=$(h2val reset) reported=$(h2val reset_reported) misflagged=$(h2val misflagged) req_reset=$resets"
    [[ "$(kernel_counter "$WORK/h2_$name.log" req_aborted)" == "0" ]] \
        && ok "$name: nothing is aborted" \
        || bad "$name: req_aborted=$(kernel_counter "$WORK/h2_$name.log" req_aborted)"
    expect_no_loss "$name" "$WORK/h2_$name.log" req_h2_lost req_stream_insert_failed req_insert_failed ringbuf_full
    [[ "$(kernel_counter "$WORK/h2_$name.log" in_flight)" == "0" ]] \
        && ok "$name: no stream left in flight" \
        || bad "$name: in_flight=$(kernel_counter "$WORK/h2_$name.log" in_flight)"
}
h2_case whole-frames 4096
# Seven bytes a read: every frame header straddles two reads.
h2_case split-headers 7
# Hundreds of streams opened in one read, then reset in one write and
# answered in another, while 40 others wait for their answers: more stream
# events in a call than are acted on at a time. The server's stamps come
# after the agent dealt with those calls (about 2 us a stream), hence 2 ms.
h2_case storm 65536 storm 2000

# Connections that are already open, with streams in flight, when the agent
# attaches: each direction gets in step at a call that is frames from end to
# end, and from then on streams are followed.
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_late.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
# Long enough to outlast the agent's start (about 2 s) by a few seconds.
python3 "$WORKLOADS/h2_quirks.py" steady "$PORT" 7 >/dev/null &
steady=$!
sleep 1
start_agent "$WORK/h2_late.log" --pid "$SERVER_PID" && {
    sleep 0.5
    late_from=$(boot_ns)
    wait "$steady"
    stop_agent
    stop_servers
    run_checker H2 "$WORKLOADS/h2_check.py" "$WORK/h2_late.srv" "$WORK/h2_late.log" --after-ns "$late_from"
    note "$H2"
    (( $(h2val answered) > 500 && $(h2val missing) == 0 && $(h2val extra) == 0 \
        && $(h2val mistimed) * 50 <= $(h2val answered) )) \
        && ok "connections open before the agent: streams are followed once in step ($(h2val paired) of $(h2val answered))" \
        || bad "late attach: $H2"
    expect_no_loss late "$WORK/h2_late.log" req_h2_lost
}
wait "$steady" 2>/dev/null

# Attached before a body that is a frame of its own, read alone: the
# connection gets in step at it, takes it for a stream with an id near the
# top whose header block goes on, and loses step at the next frame. What it
# took for frames was not, the stream id with it: the streams after are
# followed once it is in step again. (They were not: no stream with a lower
# id could open on the connection again.)
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_decoy.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
python3 "$WORKLOADS/h2_quirks.py" decoy "$PORT" 3 >/dev/null &
decoy=$!
start_agent "$WORK/h2_decoy.log" --pid "$SERVER_PID" && {
    sleep 0.5
    decoy_from=$(boot_ns)
    kill -USR1 "$decoy"
    wait "$decoy"
    stop_agent
    stop_servers
    run_checker H2 "$WORKLOADS/h2_check.py" "$WORK/h2_decoy.srv" "$WORK/h2_decoy.log" --after-ns "$decoy_from"
    note "$H2"
    (( $(h2val answered) > 300 && $(h2val missing) == 0 )) \
        && ok "a body taken for frames: the streams after it are followed once in step again ($(h2val paired) of $(h2val answered))" \
        || bad "decoy body: $H2"
}
kill "$decoy" 2>/dev/null
wait "$decoy" 2>/dev/null

# Attached inside a header block: the first read is the CONTINUATION that
# ends it and frames after it. That is in step, and the rest of a block
# whose HEADERS went by before is passed over, not taken for frames that
# make no sense. (It was: the connection lost step there, and every
# stream open on it with it.)
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_orphan.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
python3 "$WORKLOADS/h2_quirks.py" orphan "$PORT" 2 >/dev/null &
decoy=$!
start_agent "$WORK/h2_orphan.log" --pid "$SERVER_PID" && {
    sleep 0.5
    orphan_from=$(boot_ns)
    kill -USR1 "$decoy"
    wait "$decoy"
    stop_agent
    stop_servers
    run_checker H2 "$WORKLOADS/h2_check.py" "$WORK/h2_orphan.srv" "$WORK/h2_orphan.log" --after-ns "$orphan_from"
    note "$H2"
    (( $(h2val answered) > 200 && $(h2val missing) == 0 )) \
        && ok "attached inside a header block: in step at its last piece ($(h2val paired) of $(h2val answered))" \
        || bad "attached inside a header block: $H2"
    expect_no_loss orphan "$WORK/h2_orphan.log" req_h2_lost
}
kill "$decoy" 2>/dev/null
wait "$decoy" 2>/dev/null

# A header block's first or last frame may carry none of it: the block
# still ends where END_HEADERS says, and the table has what it added.
# (Frames with nothing in them were not passed on: the end of a block whose
# last frame was empty was never seen, and the next streams were named by
# a table that lacked it: wrongly.)
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_hpack.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
start_agent "$WORK/h2_hpack.log" --pid "$SERVER_PID" && {
    python3 "$WORKLOADS/h2_quirks.py" hpack "$PORT" >/dev/null
    stop_agent
    stop_servers
    read -r n right wrong <<<"$(python3 - "$WORK/h2_hpack.log" <<'PY'
import sys
n = right = wrong = 0
for line in open(sys.argv[1], errors="replace"):
    if not line.startswith("req "):
        continue
    f = dict(p.split("=", 1) for p in line.split() if "=" in p and not p.startswith("line="))
    sid = int(f["stream"])
    want = {1: "/a/One", 3: "/b/Two"}.get(sid, "/b/Two" if sid % 4 == 1 else "/a/One")
    n += 1
    right += f["path"] == "GET?" + want
    wrong += f["path"] not in ("-", "GET?" + want)
print(n, right, wrong)
PY
)"
    (( n >= 120 && right == n && wrong == 0 )) \
        && ok "header blocks with an empty first or last frame: every stream named by the table ($right of $n)" \
        || bad "header blocks with an empty first or last frame: $n streams, $right named rightly, $wrong wrongly"
}

# Picked up at a body that is frames, read alone: the connection gets in
# step there (nothing tells it from frames), and the block in it is not
# believed: it names no stream, and what it adds to a table is not taken
# for the connection's. (It was: stream 1 was named by it, and so was
# stream 5, by the entry the real table has /a/One at.)
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_poison.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
python3 "$WORKLOADS/h2_quirks.py" poison "$PORT" >/dev/null &
decoy=$!
start_agent "$WORK/h2_poison.log" --pid "$SERVER_PID" && {
    sleep 0.5
    kill -USR1 "$decoy"
    wait "$decoy"
    stop_agent
    stop_servers
    read -r n right wrong <<<"$(python3 - "$WORK/h2_poison.log" <<'PY'
import sys
n = right = wrong = 0
for line in open(sys.argv[1], errors="replace"):
    if not line.startswith("req "):
        continue
    f = dict(p.split("=", 1) for p in line.split() if "=" in p and not p.startswith("line="))
    sid = int(f["stream"])
    want = "/a/One" if sid in (1, 5) else "/b/Two"
    n += 1
    right += f["path"] == "GET?" + want
    wrong += f["path"] not in ("-", "GET?" + want)
print(n, right, wrong)
PY
)"
    (( n >= 120 && wrong == 0 && right >= n - 2 )) \
        && ok "picked up at a body that is frames: its block names nothing, the table is not filled by it ($right of $n named, none wrongly)" \
        || bad "picked up at a body that is frames: $n streams, $right named rightly, $wrong wrongly"
}
kill "$decoy" 2>/dev/null
wait "$decoy" 2>/dev/null

# The table for people.
spawn python3 "$WORKLOADS/h2_quirks.py" serve "$PORT" "$WORK/h2_text.srv"
SERVER_PID="${_TRACKED[-1]}"
sleep 0.5
sudo -n "$BIN" --above 15 --interval 0 --pid "$SERVER_PID" >"$WORK/h2_text.log" 2>&1 &
AGENT_JOB=$!
for _ in $(seq 100); do grep -q 'blame: attached' "$WORK/h2_text.log" 2>/dev/null && break; sleep 0.1; done
python3 "$WORKLOADS/h2_quirks.py" client "$PORT" >/dev/null
stop_agent
stop_servers
grep -qE "^  [0-9:.]+  [0-9.]+ms  HTTP/2 stream [0-9]+ on :$PORT  " "$WORK/h2_text.log" \
    && grep -q 'its handler was not followed: no time breakdown' "$WORK/h2_text.log" \
    && ok "a slow stream is shown as one, and says what it does not have" \
    || bad "no HTTP/2 stream line: $(grep -m3 'HTTP/2' "$WORK/h2_text.log")"
}

# --- [10] gRPC ----------------------------------------------------------------
want 10 && {
echo
echo "[10] gRPC calls against servers that log what they did (grpc-go, tonic)"
gval() { echo "$GRPC " | grep -oP "(?<=\b$1=)[-+]?[0-9.]+"; }
# Calls the client gives up on after 20 ms are part of every load ("T").
GRPC_PARAMS="1500,0,0,0;1000,2000,1500,0;500,500,500,0;3000,0,0,0;1000,0,0,5"
# grpc_run NAME CLIENT_ARGS... -- SERVER...: the server, the agent on it, the
# load; the comparison lands in GRPC. The server is given PORT LOGFILE 2.
grpc_run() {
    local name=$1 args=()
    shift
    while [[ "$1" != "--" ]]; do args+=("$1"); shift; done
    shift
    spawn "$@" "$PORT" "$WORK/g_$name.srv" 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/g_$name.log" --pid "$SERVER_PID" || return 1
    "$WORK/grpc_client" "$PORT" 4 8 "$DUR" "${args[@]}" >"$WORK/g_$name.cli"
    stop_agent
    stop_servers
    run_checker GRPC "$WORKLOADS/grpc_check.py" "$WORK/g_$name.srv" "$WORK/g_$name.log" "$WORK/g_$name.cli"
    note "$(grep -m1 "^blame: pid $SERVER_PID" "$WORK/g_$name.log")"
    note "$GRPC"
}
# handler_parts NAME: the time before a call's handler first ran and after
# it last left: it first ran no later than the server's handler started, and
# last left no earlier than it returned. A call whose handler switch the
# agent missed has its CPU wrong as well (checked apart); the others, all.
handler_parts() {
    (( $(gval timed_cpu_ok) > 1000 && $(gval parts_ok_cpu_ok) == $(gval timed_cpu_ok) )) \
        && ok "$1: the time before its handler first ran and after it last left is within the server's ($(gval before_us)us and $(gval after_us)us on average, $(gval timed_cpu_ok) calls)" \
        || bad "$1: handler_timed=$(gval handler_timed) of $(gval followed), parts ok $(gval parts_ok_cpu_ok) of $(gval timed_cpu_ok) (all: before $(gval before_ok), after $(gval after_ok))"
}
# grpc_case NAME CLIENT_ARGS... -- SERVER...: every call is
# reported once, as what it was, with the time of the handler that ran it.
grpc_case() {
    local name=$1
    shift
    grpc_run "$name" "$@" || return
    grep -q "^blame: pid $SERVER_PID: .*handlers followed" "$WORK/g_$name.log" \
        && ok "$name: the server is recognised and its handlers are followed" \
        || bad "$name: $(grep -m1 "^blame: pid $SERVER_PID" "$WORK/g_$name.log")"
    (( $(gval served) > 1000 && $(gval by_trace) == $(gval served) && $(gval named) == $(gval reported) \
       && $(gval dup_trace) == 0 && $(gval trace_wrong) == 0 )) \
        && ok "$name: every call the server handled is reported once, with its trace id ($(gval served))" \
        || bad "$name: served=$(gval served) by_trace=$(gval by_trace) reported=$(gval reported) named=$(gval named) reported twice=$(gval dup_trace) trace ids of no call=$(gval trace_wrong)"
    (( $(gval path_ok) == $(gval joined) && $(gval statuses) > 1000 && $(gval status_ok) == $(gval statuses) )) \
        && ok "$name: with the method the server ran and the status it answered" \
        || bad "$name: path_ok=$(gval path_ok) of $(gval joined), status_ok=$(gval status_ok) of $(gval statuses)"
    # Calls the client gave up on: reset, or answered as cancelled, 20 ms in.
    (( $(gval timeouts) > 200 && $(gval timeout_ok) * 100 >= $(gval timeouts) * 99 && $(gval resets) > 100 )) \
        && ok "$name: calls the client gave up on are reported as that ($(gval timeout_ok) of $(gval timeouts), $(gval resets) reset)" \
        || bad "$name: timeouts=$(gval timeouts) timeout_ok=$(gval timeout_ok) resets=$(gval resets)"
    (( $(gval statuses) > 0 && $(gval followed) == $(gval statuses) )) \
        && ok "$name: time is attributed to the calls that were answered ($(gval followed) of $(gval statuses))" \
        || bad "$name: followed=$(gval followed) of $(gval statuses)"
    (( $(gval followed) > 0 && $(gval unit_ok) == $(gval followed) && $(gval inside) == $(gval followed) )) \
        && ok "$name: to the unit that ran each, which ran between the reported start and end" \
        || bad "$name: unit_ok=$(gval unit_ok) inside=$(gval inside) of $(gval followed)"
    # Before the handler first ran and after it last left: it first ran no
    # later than the server's handler started, and last left no earlier than
    # it returned. A call whose handler switch the agent missed has its CPU
    # wrong as well (checked below); those apart, for every call.
    if (( $(gval handler_timed) == $(gval followed) )); then
        handler_parts "$name"
    else
        bad "$name: before/after handler known for $(gval handler_timed) of $(gval followed) followed calls"
    fi

    # The server's figure includes time its threads were preempted, which
    # the agent reports as run-queue time: the total may be short by that.
    ge "$(gval cpu_ok_pct)" 95 && le "$(gval cpu_err_pct)" 5 \
        && ge "$(awk -v e="$(gval cpu_err_pct)" -v r="$(gval runq_pct)" 'BEGIN { print e + r }')" -5 \
        && ok "$name: CPU time matches the server's ($(gval cpu_ok_pct)% of calls, total $(gval cpu_err_pct)%, run queue $(gval runq_pct)%)" \
        || bad "$name: CPU time: ok $(gval cpu_ok_pct)%, total $(gval cpu_err_pct)%, run queue $(gval runq_pct)%"
    # The summary by method: every call counted under its method, by how it
    # ended, and adding up to the requests listed one by one.
    (( $(gval m_paths) > 0 && $(gval m_calls_ok) == $(gval m_paths) && $(gval m_ends_ok) == $(gval m_paths) \
        && $(gval m_listed_ok) == $(gval m_paths) )) \
        && ok "$name: the summary by method has every call, under its method, by how it ended ($(gval m_paths) methods)" \
        || bad "$name: methods=$(gval m_paths) calls_ok=$(gval m_calls_ok) ends_ok=$(gval m_ends_ok) listed_ok=$(gval m_listed_ok)"
    expect_no_loss "$name" "$WORK/g_$name.log" grpc_handoff_unmatched req_h2_lost ringbuf_full req_aborted
}

# counter_now NAME: the agent's kernel counter NAME (as in bpf/blame.h) now,
# summed over CPUs; the agent must be the only one running.
counter_now() {
    local idx
    idx=$(grep -oP "^\s*$1 = \K[0-9]+(?=,)" "$SCN_DIR/../../src/bpf/blame.h") || return 1
    sudo -n bpftool -j map lookup name COUNTERS key "$idx" 0 0 0 \
        | python3 -c 'import json, sys; print(sum(v["value"] for v in json.load(sys.stdin)["formatted"]["values"]))'
}

# grpc_late NAME CLIENT_ARGS... -- SERVER...: the load starts first, the
# agent a second later, on connections that are already open.
grpc_late() {
    local name=$1 args=() load
    shift
    while [[ "$1" != "--" ]]; do args+=("$1"); shift; done
    shift
    spawn "$@" "$PORT" "$WORK/g_$name.srv" 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    "$WORK/grpc_client" "$PORT" 4 8 "$LATE_SECS" "${args[@]}" >"$WORK/g_$name.cli" &
    load=$!
    sleep 1
    start_agent "$WORK/g_$name.log" --pid "$SERVER_PID" || { kill "$load" 2>/dev/null; wait "$load"; return 1; }
    # When the agent was seen to say it is attached: no earlier than it was.
    local attached
    attached=$(python3 -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))')
    # SNAP_COUNTER (a counter's name in bpf/blame.h): its value a second
    # after attaching, in g_NAME.snap, to tell what came after apart.
    local snap=
    if [[ -n "${SNAP_COUNTER:-}" ]]; then
        (sleep 1; counter_now "$SNAP_COUNTER" >"$WORK/g_$name.snap") &
        snap=$!
    fi
    late_stop $((DUR + 2)) "$load"
    [[ -n "$snap" ]] && wait "$snap"
    stop_agent
    stop_servers
    export GRPC_ATTACHED_NS=$attached
    run_checker GRPC "$WORKLOADS/grpc_check.py" "$WORK/g_$name.srv" "$WORK/g_$name.log" "$WORK/g_$name.cli"
    unset GRPC_ATTACHED_NS
    note "$GRPC"
}

if [[ -n "${GO_CMD:=${GO:-$(command -v go || true)}}" ]] \
    && (cd "$SCN_DIR/../tools/grpc_go_truth" \
        && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_go" ./server \
        && GOTOOLCHAIN=local "$GO_CMD" build -trimpath -ldflags="-s -w" -o "$WORK/grpc_go_stripped" ./server \
        && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_client" ./client) 2>"$WORK/grpc_build.log"; then
    grpc_case go "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go"
    # Without symbols the functions are found in Go's own table.
    grpc_case go-stripped "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go_stripped"
    # Handlers run on a fixed set of goroutines instead of one each.
    grpc_case go-workers "U,BI,T" "$GRPC_PARAMS" -- env WORKERS=8 "$WORK/grpc_go"
    # Over TLS, read from crypto/tls (--tls): the same.
    if [[ -n "$HAVE_TLS" ]]; then
        tls_on
        grpc_case go-tls "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go"
        expect_no_loss go-tls "$WORK/g_go-tls.log" tls_no_socket tls_unread
        tls_off
    fi

    # The summary does not depend on what is listed: with a threshold no call
    # reaches, nothing is listed and every call is still counted. As a table,
    # it has a row per method.
    for mode in kv ""; do
        # One set of files per mode, so a failure leaves its own behind.
        q="$WORK/g_quiet${mode:+_kv}"
        spawn "$WORK/grpc_go" "$PORT" "$q.srv" 2
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        if [[ -n "$mode" ]]; then
            blame_kv "$q.log" --above 60000 --interval 0 --pid "$SERVER_PID"
        else
            sudo -n "$BIN" --above 60000 --interval 0 --pid "$SERVER_PID" >"$q.log" 2>&1 &
            AGENT_JOB=$!
        fi
        for _ in $(seq 100); do grep -q 'blame: attached' "$q.log" 2>/dev/null && break; sleep 0.1; done
        "$WORK/grpc_client" "$PORT" 4 8 "$DUR" "U,SS,CS,BI,T" "$GRPC_PARAMS" >"$q.cli"
        stop_agent
        stop_servers
        if [[ -n "$mode" ]]; then
            run_checker GRPC "$WORKLOADS/grpc_check.py" "$q.srv" "$q.log" "$q.cli"
            note "$GRPC"
            (( $(gval reported) == 0 && $(gval m_paths) == 4 && $(gval m_calls_ok) == 4 && $(gval m_ends_ok) == 4 )) \
                && ok "nothing slow enough to list: the summary by method is complete all the same" \
                || bad "quiet: reported=$(gval reported) methods=$(gval m_paths) calls_ok=$(gval m_calls_ok) ends_ok=$(gval m_ends_ok)"
        else
            grep -qE '^  service +method +calls +errors +reset +p50 +p99 +max +on_cpu +irq +runq +disk +fileservice +memory +downstream +client +other +off_thread +before +after +parked +not_seen$' "$q.log" \
                && (( $(grep -cE '^  \S+ +/x\.S/(U|SS|CS|BI) +[0-9]+ +[0-9]+ +[0-9]+ ' "$q.log") == 4 )) \
                && ok "the summary for people is a table with a row per method" \
                || bad "no method table: $(grep -m3 -A3 'method' "$q.log")"
        fi
    done

    # --json: the same findings as records, one JSON object a line and
    # nothing else on standard output. Every call is slow here (--above 0),
    # so only the 50 slowest are listed, at the end.
    spawn "$WORK/grpc_go" "$PORT" "$WORK/g_json.srv" 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    sudo -n "$BIN" --json --above 0 --interval 1 --pid "$SERVER_PID" >"$WORK/g_json.log" 2>"$WORK/g_json.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do grep -q '"type":"process"' "$WORK/g_json.log" 2>/dev/null && break; sleep 0.1; done
    "$WORK/grpc_client" "$PORT" 4 8 "$DUR" "U,SS,CS,BI,T" "$GRPC_PARAMS" >"$WORK/g_json.cli"
    stop_agent
    stop_servers
    "$BIN" --json-fields >"$WORK/g_json.fields"
    run_checker GRPC "$WORKLOADS/grpc_json_check.py" "$WORK/g_json.srv" "$WORK/g_json.log" "$WORK/g_json.cli" "$WORK/g_json.fields"
    note "$GRPC"
    (( $(gval lines) > 20 && $(gval bad) == 0 && $(gval framed) == 1 )) && [[ ! -s "$WORK/g_json.err" ]] \
        && ok "json: every line of output is a record of a known type, from start to the final health ($(gval lines))" \
        || bad "json: lines=$(gval lines) bad=$(gval bad) framed=$(gval framed) stderr=$(head -c 200 "$WORK/g_json.err")"
    (( $(gval calls) == 50 && $(gval slowest) == 1 && $(gval slow) == $(gval total_calls) && $(gval slow) > 1000 )) \
        && ok "json: of $(gval slow) slow calls the 50 slowest are listed, slowest first" \
        || bad "json: calls=$(gval calls) slowest=$(gval slowest) slow=$(gval slow) total_calls=$(gval total_calls)"
    (( $(gval m_paths) == 4 && $(gval m_calls_ok) == 4 && $(gval m_ends_ok) == 4 )) \
        && ok "json: the summary by method agrees with the server and the client" \
        || bad "json: methods=$(gval m_paths) calls_ok=$(gval m_calls_ok) ends_ok=$(gval m_ends_ok)"
    (( $(gval followed) == 1 && $(gval lost) == 0 && $(gval undescribed) == 0 )) \
        && ok "json: it says what was found out about the process and that nothing was lost; --json-fields describes every field" \
        || bad "json: followed=$(gval followed) lost=$(gval lost) $(echo "$GRPC" | grep -o 'undescribed=.*')"

    # Connections opened before the agent. What their header tables held is
    # not known, so the header blocks cannot be decoded; the process has
    # decoded them, and the probes in it give the method, the trace id and
    # the status (all but the calls whose headers were read before the
    # probes were attached). Whatever is named is right, and handlers are
    # followed. Calls are matched by trace id, or by client port and
    # stream id where there is none.
    # go_late_checks NAME: what is checked of a go-late case.
    go_late_checks() {
        # Not joined: the calls in flight when the probes were attached, whose
        # headers were read before. 32 streams are in flight at a time; three
        # times that is allowed, whatever the number of calls. Not counted
        # among them: calls the client gave up on before the server handled
        # them, which no handler's record joins (50 to 60 a run, all through it).
        local before=$(( $(gval reported) - $(gval joined) - $(gval unhandled_given_up) ))
        (( $(gval reported) > 1000 && before <= 96 )) \
            && ok "$1: calls on connections older than the agent are reported ($(gval reported), $before from before the probes, $(gval unhandled_given_up) given up on before a handler ran)" \
            || bad "$1: reported=$(gval reported) joined=$(gval joined) given up on unhandled=$(gval unhandled_given_up)"
        (( $(gval paths) * 100 >= $(gval joined) * 99 && $(gval path_ok) == $(gval paths) )) \
            && ok "$1: nearly all get their method ($(gval paths) of $(gval joined)), none a wrong one" \
            || bad "$1: paths=$(gval paths) path_ok=$(gval path_ok) of $(gval joined)"
        # Calls whose headers were read before the probes were on have no
        # trace id; how many depends on how long attaching takes. Every call
        # that started after the agent said it was attached has one, but a
        # call the client gave up on before the server read its headers
        # (then read after the request was over), counted apart.
        (( $(gval late_calls) > 1000 && $(gval late_no_trace) == 0 && $(gval trace_wrong) == 0 )) \
            && ok "$1: every call begun after attaching has its trace id ($(gval late_calls), but $(gval read_after_end) given up on before the server read them; of all $(gval with_trace) of $(gval reported)), none a wrong one" \
            || bad "$1: late_calls=$(gval late_calls) late_no_trace=$(gval late_no_trace) read_after_end=$(gval read_after_end) trace_wrong=$(gval trace_wrong)"
        (( $(gval statuses) * 100 >= $(gval answered) * 97 && $(gval statuses) == $(gval status_ok) )) \
            && ok "$1: nearly all answered calls have their status ($(gval statuses) of $(gval answered)), all the server's" \
            || bad "$1: statuses=$(gval statuses) status_ok=$(gval status_ok) answered=$(gval answered)"
        (( $(gval followed) > 1000 && $(gval unit_ok) == $(gval followed) && $(gval inside) == $(gval followed) \
            && ($(gval joined) - $(gval resets) - $(gval followed)) * 100 <= $(gval joined) )) \
            && ok "$1: their handlers are followed ($(gval followed) of $(minus "$(gval joined)" "$(gval resets)") answered)" \
            || bad "$1: followed=$(gval followed) unit_ok=$(gval unit_ok) inside=$(gval inside) joined=$(gval joined) resets=$(gval resets)"
        ge "$(gval cpu_ok_pct)" 95 && le "$(gval cpu_err_pct)" 5 \
            && ge "$(awk -v e="$(gval cpu_err_pct)" -v r="$(gval runq_pct)" 'BEGIN { print e + r }')" -5 \
            && ok "$1: CPU time matches the server's ($(gval cpu_ok_pct)% of calls, total $(gval cpu_err_pct)%)" \
            || bad "$1: CPU time: ok $(gval cpu_ok_pct)%, total $(gval cpu_err_pct)%, run queue $(gval runq_pct)%"
        # Every call begun after attaching has the two parts.
        if (( $(gval late_followed) > 1000 && $(gval late_untimed) == 0 )); then
            handler_parts "$1"
        else
            bad "$1: late_followed=$(gval late_followed) late_untimed=$(gval late_untimed)"
        fi
        expect_no_loss "$1" "$WORK/g_$1.log" grpc_handoff_unmatched req_h2_lost
    }
    grpc_late go-late "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go" && go_late_checks go-late
    # Over TLS: the connections' sessions are placed by the socket calls the
    # first Reads and Writes after attaching make.
    if [[ -n "$HAVE_TLS" ]]; then
        tls_on
        SNAP_COUNTER=TLS_NO_SOCKET grpc_late go-tls-late "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go" && {
            go_late_checks go-tls-late
            expect_no_loss go-tls-late "$WORK/g_go-tls-late.log" tls_unread
            # A Read served from what the session took in before, with no
            # socket call, until one of its calls makes one: how many depends
            # on what was buffered at attach, counted. Once each connection has
            # made one (a second after attaching, under this load), none.
            nosock=$(kernel_counter "$WORK/g_go-tls-late.log" tls_no_socket)
            early=$(cat "$WORK/g_go-tls-late.snap" 2>/dev/null)
            isnum "$nosock" && isnum "$early" && (( nosock == early )) \
                && ok "go-tls-late: calls of sessions older than the agent before their socket was seen: $nosock, all in the first second, counted" \
                || bad "go-tls-late: tls_no_socket=$nosock, ${early:-?} of them in the first second"
        }
        tls_off
    fi

    # The same, from a client that sends no trace header: every call has the
    # same headers, so HPACK never spells the method out again and the header
    # blocks of an older connection give no method at all. Only the process
    # can say it (and the status, which the server's table holds).
    NO_TRACEPARENT=1 grpc_late go-late-notrace "U,SS" "$GRPC_PARAMS" -- "$WORK/grpc_go" && {
        wrong=$(grep '^req ' "$WORK/g_go-late-notrace.log" | grep -v ' path=-' | grep -vc ' path=/x\.S/\(U\|SS\) ')
        (( $(gval reported) > 1000 && $(gval named) * 100 >= $(gval reported) * 99 && wrong == 0 )) \
            && ok "go-late-notrace: the method of every call is known ($(gval named) of $(gval reported)), none a wrong one" \
            || bad "go-late-notrace: reported=$(gval reported) named=$(gval named) wrong=$wrong"
        (( $(gval statuses) * 100 >= $(gval answered) * 97 && $(gval statuses) == $(gval status_ok) )) \
            && ok "go-late-notrace: nearly all answered calls have their status ($(gval statuses) of $(gval answered)), all the server's" \
            || bad "go-late-notrace: statuses=$(gval statuses) status_ok=$(gval status_ok) answered=$(gval answered)"
    }

    GT_TARGET="$(dirname "$(dirname "$BIN")")/tonic_truth"
    gt_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tonic_truth/Cargo.toml" --target-dir "$GT_TARGET"; }
    if { gt_build --offline 2>/dev/null || gt_build 2>>"$WORK/grpc_build.log"; }; then
        grpc_case tonic "U,U,U,T" "$GRPC_PARAMS" hello -- "$GT_TARGET/release/tonic_truth"
        # Streaming calls too (service x.S, as the Go server has it): a call's
        # answers are a stream its handler's task is polled for.
        grpc_case tonic-stream "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$GT_TARGET/release/tonic_truth"
        # tonic_first NAME CONNECTIONS CALLS_EACH: calls that last as long
        # as the load, and the first the server has.
        tonic_first() {
            local n=$(( $2 * $3 ))
            spawn "$GT_TARGET/release/tonic_truth" "$PORT" "$WORK/g_$1.srv" 2
            SERVER_PID="${_TRACKED[-1]}"
            sleep 0.5
            start_agent "$WORK/g_$1.log" --pid "$SERVER_PID" || return
            GRPC_GAP_MS=50 "$WORK/grpc_client" "$PORT" "$2" "$3" 3 "BI,CS" "1500,0,0,0" >"$WORK/g_$1.cli"
            stop_agent
            stop_servers
            run_checker GRPC "$WORKLOADS/grpc_check.py" "$WORK/g_$1.srv" "$WORK/g_$1.log" "$WORK/g_$1.cli"
            note "$GRPC"
            (( $(gval served) == n && $(gval by_trace) == n && $(gval status_ok) == n )) \
                && ok "$1: every long call is reported once, with its status ($(gval served))" \
                || bad "$1: served=$(gval served) by_trace=$(gval by_trace) status_ok=$(gval status_ok)"
            (( $(gval followed) == n && $(gval unit_ok) == n && $(gval inside) == n && $(gval handler_timed) == n )) \
                && ok "$1: time is attributed to each, to the task that ran it, from when it first ran" \
                || bad "$1: followed=$(gval followed) unit_ok=$(gval unit_ok) inside=$(gval inside) handler_timed=$(gval handler_timed) of $(gval served)"
            ge "$(gval cpu_ok_pct)" 95 && le "$(abs "$(gval cpu_err_pct)")" 5 \
                && ok "$1: CPU time matches the server's ($(gval cpu_ok_pct)% of calls, total $(gval cpu_err_pct)%)" \
                || bad "$1: CPU time: ok $(gval cpu_ok_pct)%, total $(gval cpu_err_pct)%"
            expect_no_loss "$1" "$WORK/g_$1.log" grpc_handoff_unmatched req_h2_lost ringbuf_full req_aborted
        }
        # Two on each of eight connections; and one on each of sixteen,
        # where every call is stream 1 of its connection.
        tonic_first tonic-long 8 2
        tonic_first tonic-one 16 1
        # Six workers and sixteen calls that only pass messages, one every
        # 50 ms: a task woken while it runs is put back to be run again, and
        # another worker may poll it before the first is out of its poll.
        # Its next wait, for the next message, is still that: a call whose
        # wait for a message was taken as a wait for its turn stood 50 ms
        # above the others.
        spawn "$GT_TARGET/release/tonic_truth" "$PORT" "$WORK/g_tonic-wide.srv" 6
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        if start_agent "$WORK/g_tonic-wide.log" --pid "$SERVER_PID"; then
            GRPC_GAP_MS=50 "$WORK/grpc_client" "$PORT" 16 1 10 "BI,CS" "0,0,0,0" >"$WORK/g_tonic-wide.cli"
            stop_agent
            stop_servers
            read -r wide_n wide_med wide_max < <(python3 - "$WORK/g_tonic-wide.log" <<'PY'
import re, sys
v = sorted(int(m.group(1)) // 1000 for l in open(sys.argv[1], errors="replace") if l.startswith("req ")
           and " observed_ns=0 " not in l for m in [re.search(r" parked_runnable_ns=(\d+)", l)] if m)
print(len(v), v[len(v) // 2] if v else 0, v[-1] if v else 0)
PY
            )
            (( wide_n == 16 && wide_max - wide_med < 25000 )) \
                && ok "tonic-wide: no call's wait for a message is taken as a wait for its turn (runnable: median ${wide_med}us, most ${wide_max}us, $wide_n calls)" \
                || bad "tonic-wide: runnable median ${wide_med}us, most ${wide_max}us, $wide_n calls"
            expect_no_loss tonic-wide "$WORK/g_tonic-wide.log" grpc_handoff_unmatched req_h2_lost ringbuf_full req_aborted
        fi
        # Requests the server refuses as it decodes them, between calls in
        # the same read: no task is spawned for those, and the calls around
        # them are still their own tasks'.
        spawn "$GT_TARGET/release/tonic_truth" "$PORT" "$WORK/g_tonic-refused.srv" 2
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        if start_agent "$WORK/g_tonic-refused.log" --pid "$SERVER_PID"; then
            refused=$(python3 "$WORKLOADS/grpc_malformed.py" "$PORT" 4 100)
            stop_agent
            stop_servers
            run_checker GRPC "$WORKLOADS/grpc_check.py" "$WORK/g_tonic-refused.srv" "$WORK/g_tonic-refused.log"
            note "$refused; $GRPC"
            [[ "$refused" == "sent=800 answered=800 refused=400" ]] \
                && (( $(gval served) == 800 && $(gval by_trace) == 800 && $(gval status_ok) == 800 && $(gval resets) == 400 )) \
                && ok "tonic-refused: every call is reported once, with its status, and every refused request as reset ($(gval served), $(gval resets))" \
                || bad "tonic-refused: $refused served=$(gval served) by_trace=$(gval by_trace) status_ok=$(gval status_ok) resets=$(gval resets)"
            (( $(gval followed) == 800 && $(gval unit_ok) == 800 && $(gval inside) == 800 && $(gval timed) == 800 )) \
                && ok "tonic-refused: time is attributed to each call, to the task that ran it, and to no refused request" \
                || bad "tonic-refused: followed=$(gval followed) unit_ok=$(gval unit_ok) inside=$(gval inside) timed=$(gval timed) of $(gval served)"
            ge "$(gval cpu_ok_pct)" 95 && le "$(abs "$(gval cpu_err_pct)")" 5 \
                && ok "tonic-refused: CPU time matches the server's ($(gval cpu_ok_pct)% of calls, total $(gval cpu_err_pct)%)" \
                || bad "tonic-refused: CPU time: ok $(gval cpu_ok_pct)%, total $(gval cpu_err_pct)%"
            expect_no_loss tonic-refused "$WORK/g_tonic-refused.log" grpc_handoff_unmatched req_h2_lost ringbuf_full
        fi
        # A front in tokio whose requests call out (src/front.rs). Over the
        # HTTP/2 connection all its requests share, the task that owns the
        # connection is woken for every call to send as well as for every
        # answer, and often leaves without having touched the socket: a long
        # call's wait is for its answer all the same, from when the call was
        # written, while short calls come and go beside it. (Taken from that
        # task's own waits for the socket alone, it was a third of it, with
        # the other requests' waits for their clients in its place; and by
        # the wakes alone, one long call in three to seven fell short by
        # half: a task that is awake takes what it is handed without being
        # woken, so the call was written with nobody known to have asked for
        # it. What is still short: the calls made before the connection is
        # there.) And not
        # what came before the call: a helper that computes first, then
        # reads the answer off its own connection and wakes the handler,
        # made the handler wait for the answer only as long as the call took.
        spawn "$GT_TARGET/release/tonic_truth" "$BACKEND_PORT" "$WORK/front.back"
        spawn "$GT_TARGET/release/tonic_truth" front "$PORT" "$BACKEND_PORT" "$WORK/front.front" 4
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        if start_agent "$WORK/front.log" --pid "$SERVER_PID"; then
            # One load: a second one would give its requests the first one's trace ids.
            HTTP_LOAD_TRACE=1 load 16 "$DUR" 2000 "/c?d=300,/c?d=300,/c?d=300,/c?d=80000,/k?pre=5000&d=5000"
            stop_agent
            stop_servers
            run_checker CHECK "$WORKLOADS/front_check.py" "$WORK/front.front" "$WORK/front.log"
            if [[ -n "$CHECK" ]]; then
                note "$CHECK"
                (( $(val c_n) > 500 )) && ge "$(val c_down_pct)" 93 \
                    && ok "tokio-front: a call over the shared connection is a wait for its answer ($(val c_down_pct)% of $(val c_call_us)us, $(val c_n) requests)" \
                    || bad "tokio-front: waker_down $(val c_down_pct)% of the calls' $(val c_call_us)us, $(val c_n) requests (wanted 93%)"
                (( $(val c_long_n) > 100 && $(val c_long_low) * 20 <= $(val c_long_n) )) \
                    && ok "tokio-front: a long call beside short ones is counted whole ($(val c_long_low) of $(val c_long_n) under 80%)" \
                    || bad "tokio-front: $(val c_long_low) of $(val c_long_n) long calls have under 80% of the call as the wait for its answer"
                (( $(val k_n) > 200 )) && ge "$(val k_down_pct)" 85 \
                    && ok "tokio-front: so is a helper's call that wakes the handler ($(val k_down_pct)% of $(val k_call_us)us, $(val k_n) requests)" \
                    || bad "tokio-front: a helper's call: waker_down $(val k_down_pct)% of $(val k_call_us)us, $(val k_n) requests (wanted 85%)"
                (( $(val c_n) > 500 && $(val k_n) > 200 && $(val c_over) + $(val k_over) == 0 )) \
                    && ok "tokio-front: none of it is more than the call took (the helper computed $(val k_pre_us)us first)" \
                    || bad "tokio-front: $(val c_over) and $(val k_over) requests counted more than their call took"
            fi
        fi
        # Over TLS, read from rustls (--tls): the same.
        if [[ -n "$HAVE_TLS" ]]; then
            tls_on
            grpc_case tonic-tls "U,U,U,T" "$GRPC_PARAMS" hello -- "$GT_TARGET/release/tonic_truth"
            expect_no_loss tonic-tls "$WORK/g_tonic-tls.log" tls_no_socket tls_unread
            tls_off
        fi

        # The same for tonic. Its server does not let a handler see the
        # stream id, so calls cannot be matched one by one: the server has a
        # single method, and every name given must be that one.
        # tonic_late_checks NAME: what is checked of a tonic-late case.
        tonic_late_checks() {
            wrong=$(grep '^req ' "$WORK/g_$1.log" | grep -v ' path=-' | grep -vc ' path=/helloworld.Greeter/SayHello ')
            (( $(gval reported) > 1000 && $(gval named) * 100 >= $(gval reported) * 95 && wrong == 0 )) \
                && ok "$1: most calls get their method ($(gval named) of $(gval reported)), none a wrong one" \
                || bad "$1: reported=$(gval reported) named=$(gval named) wrong=$wrong"
            (( $(gval timed) * 100 >= ($(gval reported) - $(gval resets)) * 95 )) \
                && ok "$1: their handlers are followed ($(gval timed) with time, $(gval resets) reset)" \
                || bad "$1: timed=$(gval timed) reported=$(gval reported) resets=$(gval resets)"
            (( $(gval late_calls) > 1000 && $(gval late_no_trace) == 0 && $(gval trace_wrong) == 0 )) \
                && ok "$1: every call begun after attaching has its trace id ($(gval late_calls), but $(gval read_after_end) given up on before the server read them; of all $(gval with_trace) of $(gval reported)), none a wrong one" \
                || bad "$1: late_calls=$(gval late_calls) late_no_trace=$(gval late_no_trace) read_after_end=$(gval read_after_end) trace_wrong=$(gval trace_wrong)"
            # Calls the server read before the agent was attached may have
            # been handed to their tasks before it too: those have no
            # status (nor time). Counted apart; every other has.
            (( $(gval answered_after) > 1000 && $(gval statuses_after) == $(gval answered_after) \
                && $(gval statuses) == $(gval status_ok) )) \
                && ok "$1: every answered call read after attaching has its status ($(gval statuses_after); $(gval before_attach) read before), all the server's" \
                || bad "$1: statuses_after=$(gval statuses_after) answered_after=$(gval answered_after) before_attach=$(gval before_attach) statuses=$(gval statuses) status_ok=$(gval status_ok)"
            # The status is read in the task that serves the call, as its
            # time is: a call has both or neither.
            (( $(gval status_untimed) == 0 && $(gval timed_no_status) == 0 )) \
                && ok "$1: a call has its status exactly when its handler is followed ($(( $(gval answered) - $(gval statuses) )) have neither)" \
                || bad "$1: status_untimed=$(gval status_untimed) timed_no_status=$(gval timed_no_status)"
            # Every call begun after attaching has the two parts.
            if (( $(gval late_followed) > 1000 && $(gval late_untimed) == 0 )); then
                handler_parts "$1"
            else
                bad "$1: late_followed=$(gval late_followed) late_untimed=$(gval late_untimed)"
            fi
            expect_no_loss "$1" "$WORK/g_$1.log" grpc_handoff_unmatched req_h2_lost h2_process_unread
        }
        grpc_late tonic-late "U,U,U,T" "$GRPC_PARAMS" hello -- "$GT_TARGET/release/tonic_truth" && tonic_late_checks tonic-late
        if [[ -n "$HAVE_TLS" ]]; then
            tls_on
            grpc_late tonic-tls-late "U,U,U,T" "$GRPC_PARAMS" hello -- "$GT_TARGET/release/tonic_truth" && {
                tonic_late_checks tonic-tls-late
                expect_no_loss tonic-tls-late "$WORK/g_tonic-tls-late.log" tls_no_socket tls_unread
            }
            tls_off
        fi
        # No trace header: the method is the only thing the process has to say.
        NO_TRACEPARENT=1 grpc_late tonic-late-notrace "U,U" "$GRPC_PARAMS" hello -- "$GT_TARGET/release/tonic_truth" && {
            wrong=$(grep '^req ' "$WORK/g_tonic-late-notrace.log" | grep -v ' path=-' | grep -vc ' path=/helloworld.Greeter/SayHello ')
            (( $(gval reported) > 1000 && $(gval named) * 100 >= $(gval reported) * 99 && wrong == 0 )) \
                && ok "tonic-late-notrace: the method of every call is known ($(gval named) of $(gval reported)), none a wrong one" \
                || bad "tonic-late-notrace: reported=$(gval reported) named=$(gval named) wrong=$wrong"
        }
    else
        note "the tonic server did not build (it needs its crates: network on the first build); skipped"
        note "$(tail -2 "$WORK/grpc_build.log")"
    fi
else
    note "the gRPC servers need a Go toolchain and grpc-go (set GO; network on the first build); skipped"
    [[ -s "$WORK/grpc_build.log" ]] && note "$(tail -2 "$WORK/grpc_build.log")"
fi
}

# --- [11] spawned units ------------------------------------------------------
want 11 && {
echo
echo "[11] goroutines and tasks a request spawns"
# Plain requests; ones that spawn three units that compute; two that each
# spawn one more; two that write to disk and flush; and one that leaves a
# unit behind that works only after the response. Handlers and spawned units
# compute milliseconds, as in [8]: the servers log only their own spins, and
# what else is on the request's CPU (the framework's work around them, time
# in the kernel, the probes' own cost) has to stay within the tolerance.
SP_PATHS="/n?size=200&cpu=2400,/k?size=200&cpu=2000&kids=3&kcpu=1600&cpu2=1200,/k2?size=200&cpu=2000&kids=2&kcpu=1200&knest=1,/kf?size=200&cpu=2000&kids=2&kcpu=1000&kfsync=4,/b?size=200&cpu=2400&bg=2000"

# sp_run CASE SERVER FRAMEWORK_SPAWNS CONNS THINK_US [agent options]: the
# result lands in CHECK.
sp_run() {
    local name=$1 server=$2 own=$3 conns=$4 think=$5
    shift 5
    spawn ${SP_ENV:+env $SP_ENV} "$server" "$PORT" "$WORK/s_$name.bin" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/s_$name.log" --pid "$SERVER_PID" "$@" || return 1
    load "$conns" "$DUR" "$think" "$SP_PATHS"
    stop_agent
    stop_servers
    check "$WORK/s_$name.bin" "$WORK/s_$name.log" --framework-spawns "$own"
}

# sp_attributed CASE WHAT: the request itself as before, and its spawned
# units: how many, their CPU and their disk waits, against the server's.
sp_attributed() {
    local name=$1 what=$2 late
    (( $(val truth) == $(val kernel) && $(val truth) > 0 )) && ge "$(val paired_pct)" "$PAIRED_PCT_MIN" \
        && ok "$name: every request seen once, starts and ends match ($(val kernel), $(val paired_pct)%)" \
        || bad "$name: served $(val truth), reported $(val kernel), paired $(val paired_pct)%"
    ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
        && ok "$name: the handler's own CPU still matches ($(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%)" \
        || bad "$name: handler CPU: ok $(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%"
    ge "$(val spawn_count_exact_pct)" 99 && (( $(val spawn_n) > 100 )) \
        && ok "$name: the $what each request spawned are all found ($(val spawn_count_exact_pct)% of $(val spawn_n) exact, short on $(val spawn_count_under), at most $(val spawn_count_over_max) extra)" \
        || bad "$name: $what spawned: exact $(val spawn_count_exact_pct)% of $(val spawn_n), short on $(val spawn_count_under), up to $(val spawn_count_over_max) extra"
    ge "$(val spawn_cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val spawn_cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
        && ok "$name: their CPU matches the server's ($(val spawn_cpu_ok_pct)% of $(val spawn_cpu_n), total $(val spawn_cpu_err_pct)%)" \
        || bad "$name: their CPU: ok $(val spawn_cpu_ok_pct)% of $(val spawn_cpu_n), total $(val spawn_cpu_err_pct)%"
    ge "$(val spawn_io_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val spawn_io_n) > 100 && $(val spawn_io_other_us) <= $(val spawn_io_n) * 100 )) \
        && ok "$name: their disk waits match the server's ($(val spawn_io_ok_pct)% of $(val spawn_io_n), $(val spawn_io_other_us)us left in other)" \
        || bad "$name: their disk waits: ok $(val spawn_io_ok_pct)% of $(val spawn_io_n), $(val spawn_io_other_us)us in other"
    # Bar the framework's own unit, which does next to nothing.
    ge "$(val spawn_plain_exact_pct)" 99 && (( $(val spawn_extra_us) <= $(val spawn_plain_n) )) \
        && ok "$name: requests that spawn nothing have no spawned units of their own ($(val spawn_plain_exact_pct)% of $(val spawn_plain_n), $(val spawn_extra_us)us)" \
        || bad "$name: on requests that spawned nothing: exact $(val spawn_plain_exact_pct)% of $(val spawn_plain_n), $(val spawn_extra_us)us"
    # A unit that works only after the response (500 us each) gives the
    # request nothing.
    (( $(val spawn_after_n) > 100 && $(val spawn_after_us) <= $(val spawn_after_n) )) \
        && ok "$name: work left running after the response is not the request's ($(val spawn_after_us)us on $(val spawn_after_n) requests)" \
        || bad "$name: $(val spawn_after_us)us of after-the-response work on $(val spawn_after_n) requests"
}

# sp_suite RT SERVER FRAMEWORK_SPAWNS WHAT NOTE
sp_suite() {
    local rt=$1 server=$2 own=$3 what=$4 says=$5
    sp_run "$rt" "$server" "$own" 8 2000 && {
        grep -q "^blame: pid $SERVER_PID: .*; $says" "$WORK/s_$rt.log" \
            && ok "$rt: says it follows them ($(grep -oP "^blame: pid $SERVER_PID: \K.*" "$WORK/s_$rt.log"))" \
            || bad "$rt: $(grep '^blame: pid' "$WORK/s_$rt.log")"
        sp_attributed "$rt" "$what"
    }
    # Busy, Go's garbage collector takes the scheduler threads from the
    # spawned goroutines now and then, for up to tens of milliseconds: the
    # goroutine is on no CPU and in no run queue, the agent rightly gives it
    # nothing, but the server times its spin by the clock. Seen: their CPU
    # total -3 to -12% with the collector on, +0.5 to +0.9% with it off, the
    # gap all in a few requests 20-46 ms short. So the collector is off here.
    SP_ENV="GOGC=off" sp_run "$rt-busy" "$server" "$own" 32 0 && sp_attributed "$rt-busy" "$what"
}

SP_GO="${GO:-$(command -v go || true)}"
if [[ -n "$SP_GO" ]]; then
    (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$SP_GO" build -o "$WORK/go_truth" .) \
        && sp_suite go "$WORK/go_truth" 1 goroutines "spawned goroutines followed" \
        || bad "go: the test server did not build"
else
    note "no Go toolchain (set GO or put go on PATH); the Go server is skipped"
fi
SP_TT="$(dirname "$(dirname "$BIN")")/tokio_truth"
sp_tt_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$SP_TT"; }
# tokio also runs closures on its blocking pool (spawn_blocking: tokio::fs
# does all its work so), which are tasks of their own spawned another way.
{ sp_tt_build --offline 2>/dev/null || sp_tt_build; } \
    && SP_PATHS="$SP_PATHS,/bk?size=200&cpu=2000&blk=2&bcpu=1200&bfsync=4" \
        sp_suite tokio "$SP_TT/release/tokio_truth" 0 tasks "spawned tasks followed" \
    || bad "tokio: the test server did not build"

# Units that have ended leave nothing behind. Four requests sleep while eight
# connections spawn four units a request beside them, a few hundred thousand
# in all and more than the agent's tables hold: were the records of units
# that are over left in them, the ones pushed out would be those untouched
# longest, the sleeping requests' own, and their wait would be known to
# nobody when it ends. tokio again with tasks let go of as they are spawned,
# which tokio frees inside their last poll, and requests whose wait is a
# worker's (it sleeps): that worker's records are the ones untouched longest
# then. (What told such a task was over was read after that poll, from
# memory given back by then: a third of them stayed, and the requests' wait
# was put down to the worker task, not its timer.)
SP_LONG_US=8000000
# sp_many NAME SERVER [LONG_PATH LOAD_PATH]
sp_many() {
    local rt=$1 server=$2 long=${3:-/l?size=64&sleep=$SP_LONG_US} churn=${4:-/k?size=64&kids=4} pids=() got
    spawn "$server" "$PORT" "$WORK/m_$rt.bin" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/m_$rt.log" --pid "$SERVER_PID" || return 1
    for _ in 1 2 3 4; do
        curl -s -o /dev/null --max-time 30 "http://127.0.0.1:$PORT$long" &
        pids+=($!)
    done
    sleep 0.3
    load 8 6 0 "$churn"
    wait "${pids[@]}" 2>/dev/null
    stop_agent
    stop_servers
    got=$(python3 - "$WORKLOADS" "$WORK/m_$rt.log" "$SP_LONG_US" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import http_check
reqs = http_check.load_kernel(sys.argv[2])
want = int(sys.argv[3]) * 1000
long = [r for r in reqs if r["end_ns"] - r["start_ns"] >= want]
units = sum(r.get("helpers", 0) for r in reqs)
slept = sum(r.get("parked_sleep_ns", 0) + r.get("parked_waker_sleep_ns", 0) for r in long)
print(len(long), units, 100 * slept // (want * len(long)) if long else 0)
PY
    )
    note "$rt-many: long requests, units spawned beside them, share of the sleep known: $got"
    read -r n units pct <<<"$got"
    (( n == 4 && units > 100000 && pct >= 99 )) \
        && ok "$rt-many: requests asleep while $units units came and went still know what they waited for ($pct% of $n)" \
        || bad "$rt-many: $n long requests, $units units beside them, $pct% of their sleep known"
}
[[ -x "$WORK/go_truth" ]] && sp_many go "$WORK/go_truth"
[[ -x "$SP_TT/release/tokio_truth" ]] && sp_many tokio "$SP_TT/release/tokio_truth"
[[ -x "$SP_TT/release/tokio_truth" ]] \
    && sp_many tokio-detached "$SP_TT/release/tokio_truth" "/w?size=64&wsleep=$SP_LONG_US" "/k?size=64&dkids=4"
# And with tasks let go of by a runtime's shutdown, outside any poll of
# theirs (the request's own runtime, dropped on the blocking pool). (Which
# task was over was looked up by the kernel's process number, not the one
# blame sees inside its PID namespace: none was found, and they stayed.)
[[ -x "$SP_TT/release/tokio_truth" ]] \
    && sp_many tokio-shutdown "$SP_TT/release/tokio_truth" "/w?size=64&wsleep=$SP_LONG_US" "/k?size=64&rtkids=4"

# No CPU to spare: requests that only compute, more of them than threads.
# What they wait for is a thread, whichever way that comes about.
# tokio: a task that gives up its thread (yield_now, a used-up budget) leaves
# its waker with the runtime, which wakes it when the worker next looks at
# its drivers, many polls of other tasks later: it waits for its turn from
# the moment it leaves, not for something unknown until then. With --where,
# all of that is its wait to be run, not a wait at the place it yielded.
if [[ -x "$SP_TT/release/tokio_truth" ]]; then
    spawn "$SP_TT/release/tokio_truth" "$PORT" "$WORK/y_tokio.bin" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if start_agent "$WORK/y_tokio.log" --pid "$SERVER_PID" --where; then
        load 16 "$DUR" 0 "/y?size=64&cpu=2400&yields=1"
        stop_agent
        stop_servers
        read -r n cpu chan other <<<"$(wait_shares "$WORK/y_tokio.log")"
        note "tokio-yield: requests=$n waiting for a CPU $cpu%, for a channel or a task $chan%, not known $other%"
        (( n > 500 && cpu >= 90 && other <= 2 )) \
            && ok "tokio-yield: a task that gave up its thread waits for its turn ($cpu% of the wait of $n requests)" \
            || bad "tokio-yield: $n requests: $cpu% of their wait is for a CPU, $other% for nothing known"
        read -r n off run <<<"$(to_run_share "$WORK/y_tokio.log")"
        (( n > 500 && run >= 90 )) \
            && ok "tokio-yield-where: a task that yielded waits to be run from when it left ($run% of ${off}ms over $n requests)" \
            || bad "tokio-yield-where: $n requests: $run% of their ${off}ms off their thread waiting to be run"
    fi
    # Where it waited (--where): a task woken while it ran (one that wakes
    # itself and returns Pending, as yield_now does outside tokio) waited
    # nowhere, but for its turn from when it left: no wake follows that
    # would say so. (It was put at no place, and not as waiting to be run.)
    spawn "$SP_TT/release/tokio_truth" "$PORT" "$WORK/sw_tokio.bin" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if start_agent "$WORK/sw_tokio.log" --pid "$SERVER_PID" --where; then
        load 16 "$DUR" 0 "/y?size=64&cpu=2400&swakes=1"
        stop_agent
        stop_servers
        read -r n off run <<<"$(to_run_share "$WORK/sw_tokio.log")"
        (( n > 500 && run >= 90 )) \
            && ok "tokio-selfwake: a task woken while it ran waits for its turn, at no place ($run% of ${off}ms over $n requests)" \
            || bad "tokio-selfwake: $n requests: $run% of their ${off}ms off their thread waiting to be run"
    fi
fi
}

# --- [12] file services -------------------------------------------------------
want 12 && {
echo
echo "[12] waits for a file service (NFS, FUSE, virtiofs) are not disk waits"
# A directory on a file service: BLAME_FSVC_DIR, else this checkout if it is
# on one (a shared folder in a VM).
is_fsvc() { case "$(stat -f -c %t "$1" 2>/dev/null)" in 6969|65735546|ff534d42|fe534d42|1021997|c36400) return 0;; esac; return 1; }
FSVC_DIR="${BLAME_FSVC_DIR:-}"
[[ -z "$FSVC_DIR" ]] && is_fsvc "$SCN_DIR" && FSVC_DIR="$SCN_DIR"
# fs_case NAME DIR PATHS [CONNS THINK_US]: a server whose files are in DIR;
# the result lands in CHECK.
fs_case() {
    local name=$1 dir=$2 paths=$3 conns=${4:-4} think=${5:-2000}
    start_server tpc "$PORT" "$dir/f_$name.bin"
    curl -s -o /dev/null "http://127.0.0.1:$PORT/warm?io=4"
    start_agent "$WORK/f_$name.log" --pid "$SERVER_PID" || return 1
    load "$conns" "$DUR" "$think" "/n?size=200&cpu=300,$paths,/w?sleep=2000&size=200"
    stop_agent
    stop_servers
    [[ "$dir" != "$WORK" ]] && cp "$dir/f_$name.bin" "$WORK/f_$name.bin"
    check "$WORK/f_$name.bin" "$WORK/f_$name.log"
}
# fs_expect NAME KEY WHAT: the waits the server logged are reported as KEY
# (fsvc or io), and none as the other.
fs_expect() {
    local name=$1 key=$2 what=$3 n other wrong
    n=$(val "${key}_n"); other=$(val "${key}_other_us")
    if [[ $key == fsvc ]]; then wrong=$(val fsvc_disk_us); else wrong=$(val io_fsvc_us); fi
    ge "$(val "${key}_ok_pct")" "$ATTR_OK_PCT_MIN" && (( n > 100 )) \
        && ok "$name: $what per request matches the server's ($(val "${key}_ok_pct")% of $n, $(isnum "$(val "${key}_us")" && echo $(( $(val "${key}_us") / n )) || echo "?")us each)" \
        || bad "$name: $what: ok $(val "${key}_ok_pct")% of $n"
    (( other <= n * 100 && wrong <= n * 100 )) \
        && ok "$name: none of it left in other (${other}us) or taken for the wrong store (${wrong}us)" \
        || bad "$name: ${other}us left in other, ${wrong}us taken for the wrong store"
    (( $(val stall_extra_us) <= 1000 )) \
        && ok "$name: no store waits on the other requests ($(val stall_extra_us)us)" \
        || bad "$name: $(val stall_extra_us)us of store waits on requests that had none"
}
# fs_lock NAME: of the file-service wait, none was for a lock: every thread
# has a file of its own. fs_lock NAME shared: most of it was, the file's lock
# held by another thread writing or flushing it (seen: 96.9%; in a Go server
# 95-97%, against kernel stacks in a lock's slow path within 1.1%). That is
# FUSE's (virtiofs): it holds the file's i_rwsem while it flushes. NFS
# flushes without it, and an fsync waits for the writeback of every page of
# the file, the other threads' too (WSL2's 6.6 with NFS 4.2: 87 of 99
# kernel stacks of 32 such threads in folio_wait_writeback, none in a lock's
# slow path); its share of lock is shown, not checked.
fs_lock() {
    local name=$1 n lock total
    n=$(val fsvc_n); lock=$(val fsvc_lock_us); total=$(val fsvc_us)
    if [[ ${2:-} == shared && "$(stat -f -c %t "$FSVC_DIR")" != 65735546 ]]; then
        note "$name: lock ${lock}us of ${total}us: not FUSE, whose flush holds the file's lock; not checked"
    elif [[ ${2:-} == shared ]]; then
        (( n > 100 && lock * 100 >= total * 90 )) \
            && ok "$name: most of it was for the file's lock ($(( lock / 1000 ))ms of $(( total / 1000 ))ms)" \
            || bad "$name: lock ${lock}us of ${total}us"
    else
        (( lock <= n * 100 )) \
            && ok "$name: none of it taken for a lock (${lock}us)" \
            || bad "$name: ${lock}us taken for a lock, of ${total}us"
    fi
}
FS_CASES=("flush:/f?fsync=4&size=200" "dsync:/f?fsync=4&how=2&size=200" "read:/r?rd=256&size=200"
          "mmap:/m?mm=256&size=200" "direct:/d?io=256&size=200" "stat:/s?st=20&size=200")
if [[ -n "$FSVC_DIR" ]]; then
    FSVC_TMP="$(mktemp -d "$FSVC_DIR/.blame-fsvc.XXXXXX")"
    chmod 755 "$FSVC_TMP"
    note "file service: $FSVC_DIR ($(stat -f -c %T "$FSVC_DIR"))"
    for c in "${FS_CASES[@]}"; do
        fs_case "fsvc-${c%%:*}" "$FSVC_TMP" "${c#*:}" \
            && { fs_expect "fsvc-${c%%:*}" fsvc "file-service wait"; fs_lock "fsvc-${c%%:*}"; }
    done
    # Writes and flushes of one file by every thread: most of the wait is for
    # the file's lock, held by a thread that waits for the service, and is
    # shown as such.
    fs_case fsvc-shared "$FSVC_TMP" "/f?fsync=4&shared=1&size=200" 32 0 \
        && { fs_expect fsvc-shared fsvc "file-service wait, on a file all threads write"
             fs_lock fsvc-shared shared; }
    rm -rf "$FSVC_TMP"
else
    note "no directory on a file service (set BLAME_FSVC_DIR); file-service cases skipped"
fi
# The same reads and faults on a local disk stay disk waits.
for c in "read:/r?rd=256&size=200" "mmap:/m?mm=256&size=200"; do
    fs_case "local-${c%%:*}" "$WORK" "${c#*:}" && fs_expect "local-${c%%:*}" io "disk wait"
done
}

# --- [13] why a goroutine is off its thread -------------------------------------
want 13 && {
echo
echo "[13] why a request's goroutine or task was on no thread (Go, tokio)"
# Each kind of wait the server logs: a channel a timer closes, a mutex a
# timer unlocks, a sleep, a call to the backend; plain requests beside them.
PK_PATHS="/n?size=200&cpu=600,/c?size=200&cpu=500&pch=1500,/m?size=200&cpu=500&pmu=1500,/s?size=200&cpu=500&sleep=1500,/d?size=200&cpu=500&d=1500"
# pk_run CASE SERVER PROCS CONNS THINK_US PATHS: the result lands in CHECK.
pk_run() {
    local name=$1 server=$2 procs=$3 conns=$4 think=$5 paths=$6
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn ${SP_ENV:+env $SP_ENV} "$server" "$PORT" "$WORK/p_$name.bin" -b "$BACKEND_PORT" -p "$procs"
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/p_$name.log" --pid "$SERVER_PID" || return 1
    load "$conns" "$DUR" "$think" "$paths"
    stop_agent
    stop_servers
    check "$WORK/p_$name.bin" "$WORK/p_$name.log"
}
# pk_expect CASE [KINDS]: every kind of wait matches what the server logged,
# and next to nothing is put under a kind the server did not wait on.
pk_expect() {
    local name=$1 kinds=${2:-"channel sync sleep network"} kind
    for kind in $kinds; do
        ge "$(val "why_${kind}_ok_pct")" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val "why_${kind}_err_pct")")" "$ATTR_ERR_PCT_MAX" \
            && (( $(val "why_${kind}_n") > 100 )) \
            && ok "$name: time parked on $kind matches the server's ($(val "why_${kind}_ok_pct")% of $(val "why_${kind}_n"), total $(val "why_${kind}_err_pct")%)" \
            || bad "$name: $kind: ok $(val "why_${kind}_ok_pct")% of $(val "why_${kind}_n"), total $(val "why_${kind}_err_pct")%"
    done
    (( $(val why_wrong_us) <= $(val kernel) * 10 )) \
        && ok "$name: next to none put under a kind the server did not wait on ($(val why_wrong_us)us over $(val kernel) requests)" \
        || bad "$name: $(val why_wrong_us)us put under a kind the server did not wait on ($(val kernel) requests)"
}
# What the handler waits for is another goroutine or task, started with the
# server, and that one is asleep on a timer, flushing a file to disk, or
# waiting for the backend: the handler's wait is on a channel or a task, and of
# it, what the one it waited for waited for is shown apart (waker_sleep,
# waker_disk, waker_down). A lower bound, never more than the server says.
BH_PATHS="/n?size=200&cpu=600,/w?size=200&cpu=300&wsleep=1500,/w?size=200&cpu=300&wdisk=64,/w?size=200&cpu=300&wdown=1500"
# bh_expect CASE OWN: OWN is the kind the handler's own wait has (channel, task).
bh_expect() {
    local name=$1 own=$2 kind
    ge "$(val "why_${own}_ok_pct")" "$ATTR_OK_PCT_MIN" && (( $(val "why_${own}_n") > 100 )) \
        && ok "$name: the handler's wait, with what is taken out of it, is still the server's ($(val "why_${own}_ok_pct")% of $(val "why_${own}_n"))" \
        || bad "$name: $own: ok $(val "why_${own}_ok_pct")% of $(val "why_${own}_n"), total $(val "why_${own}_err_pct")%"
    for kind in sleep disk down; do
        ge "$(val "behind_${kind}_ok_pct")" "$BEHIND_OK_PCT_MIN" && (( $(val "behind_${kind}_n") > 50 )) \
            && ok "$name: what it waited for was waiting for: $kind matches the server's ($(val "behind_${kind}_ok_pct")% of $(val "behind_${kind}_n"), total $(val "behind_${kind}_err_pct")%)" \
            || bad "$name: behind, $kind: ok $(val "behind_${kind}_ok_pct")% of $(val "behind_${kind}_n"), total $(val "behind_${kind}_err_pct")%"
    done
    (( $(val behind_over) * 100 <= $(val kernel) && $(val behind_wrong_us) <= $(val kernel) * 10 )) \
        && ok "$name: never more than the server says ($(val behind_over) over), next to none where there was no such wait ($(val behind_wrong_us)us over $(val kernel) requests)" \
        || bad "$name: behind: $(val behind_over) over the server's, $(val behind_wrong_us)us where there was no such wait ($(val kernel) requests)"
    (( $(val park_sum_n) > 100 && $(val park_sum_over) == 0 )) \
        && ok "$name: the reasons never add up to more than the time off every thread ($(val park_sum_n) requests)" \
        || bad "$name: the reasons add up to more than the time off thread on $(val park_sum_over) of $(val park_sum_n)"
}
# A server short of CPU: two processes spin on the one CPU it runs on.
# Its handler calls a backend that takes 500 us itself; once the answer
# is there, the thread that wakes the goroutine or task waits for that CPU.
# That is its process's lack of CPU (waker_cpu), not the network's: the
# network's part stays near what the backend took, and what goes to
# waker_cpu is never more than the server waited past it.
hog_case() {
    local name=$1 server=$2 hog_cpu=$(( $(nproc) - 1 ))
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn taskset -c "$hog_cpu" "$server" "$PORT" "$WORK/p_$name.bin" -b "$BACKEND_PORT" -p 1
    SERVER_PID="${_TRACKED[-1]}"
    spawn taskset -c "$hog_cpu" sh -c 'while :; do :; done'
    spawn taskset -c "$hog_cpu" sh -c 'while :; do :; done'
    sleep 0.5
    if start_agent "$WORK/p_$name.log" --pid "$SERVER_PID"; then
        load 4 "$DUR" 2000 "/d?size=200&cpu=200&d=500"
        stop_agent
        stop_servers
        NET_FLOOR_US=500 check "$WORK/p_$name.bin" "$WORK/p_$name.log" && {
            pk_expect "$name" network
            # What stays the network's past the backend's 500 us: the wake-up
            # and, once woken, the wait to be run (as for every reason),
            # not what the waker waited for a CPU.
            (( $(val chain_n) > 100 && ($(val chain_net_us) - 500) * 3 <= $(val chain_truth_us) - 500 )) \
                && ok "$name: the network's part is near what the backend took ($(val chain_net_us)us of $(val chain_truth_us)us waited, 500us the backend's)" \
                || bad "$name: network $(val chain_net_us)us of $(val chain_truth_us)us waited (backend 500us), $(val chain_n) calls"
            (( $(val chain_waker_us) * 2 >= $(val chain_truth_us) - 800 && $(val chain_over) * 1000 <= $(val chain_n) )) \
                && ok "$name: the rest is what woke it waiting for a CPU ($(val chain_waker_us)us), never more than was waited ($(val chain_over) of $(val chain_n) over)" \
                || bad "$name: waker_cpu $(val chain_waker_us)us of $(val chain_truth_us)us waited; over the wait: $(val chain_over) of $(val chain_n)"
        }
    else
        stop_servers
    fi
}
# tokio: what woke the task tells what it waited for; the server logs what
# it awaited: tasks it spawned, the blocking pool, a timer, the backend.
TK_PATHS="/n?size=200&cpu=600,/s?size=200&cpu=300&sleep=1500,/d?size=200&cpu=300&d=1500,/k?size=200&cpu=300&kids=2&kcpu=800,/bk?size=200&cpu=300&blk=2&bcpu=800"
TK_TT="$(dirname "$(dirname "$BIN")")/tokio_truth"
tk_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$TK_TT"; }
# A channel's memory is given back when it is done with, and the next one
# made may be where it was. The worker kept apart (wpin) waits on a channel
# of its own until its sender goes, and drops it; the handler then makes one
# of the same kind, there, and sends on it before its receiver ran: who
# registered there last is not who listens there now. The worker, idle,
# calls the backend for no request every 3 ms (-t); the handler, asleep
# 20 ms after, makes no call. (Taken by the address alone, every such
# request was given the worker's next call.)
reuse_case() {
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn "$TK_TT/release/tokio_truth" "$PORT" "$WORK/p_tokio-reuse.bin" -b "$BACKEND_PORT" -p 0 -t 3000
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if start_agent "$WORK/p_tokio-reuse.log" --pid "$SERVER_PID"; then
        load 1 "$DUR" 0 "/r?size=64&wpin=1&wreuse=20000"
        stop_agent
        stop_servers
        run_checker CHECK "$WORKLOADS/calls_check.py" "$WORK/p_tokio-reuse.log" 15000
        if [[ -n "$CHECK" ]]; then
            note "$CHECK"
            (( $(val long) > 100 && $(val long_with_calls) == 0 )) \
                && ok "tokio-reuse: a channel made where another was is not its old listener's ($(val long) requests, none given the worker's calls)" \
                || bad "tokio-reuse: $(val long_with_calls) of $(val long) requests given calls they did not make"
        fi
    else
        stop_servers
    fi
}
if { tk_build --offline 2>/dev/null || tk_build; }; then
    pk_run tokio "$TK_TT/release/tokio_truth" 2 8 2000 "$TK_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*; why tasks wait followed" "$WORK/p_tokio.log" \
            && ok "tokio: says it follows why tasks wait" \
            || bad "tokio: $(grep '^blame: pid' "$WORK/p_tokio.log")"
        pk_expect tokio "task blocking sleep network"
    }
    pk_run tokio-busy "$TK_TT/release/tokio_truth" 2 32 0 "$TK_PATHS" && pk_expect tokio-busy "task blocking sleep network"
    # The current-thread runtime puts woken tasks back through another
    # function; every task runs on one thread.
    pk_run tokio-ct "$TK_TT/release/tokio_truth" 0 8 2000 "$TK_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*; why tasks wait followed (by what woke them, on multi-thread and current-thread runtimes)" "$WORK/p_tokio-ct.log" \
            && ok "tokio-ct: says it follows why tasks wait on current-thread runtimes too" \
            || bad "tokio-ct: $(grep '^blame: pid' "$WORK/p_tokio-ct.log")"
        pk_expect tokio-ct "task blocking sleep network"
    }
    hog_case tokio-hogs "$TK_TT/release/tokio_truth"
    pk_run tokio-behind "$TK_TT/release/tokio_truth" 2 8 2000 "$BH_PATHS" && bh_expect tokio-behind task
    reuse_case
else
    bad "tokio: the test server did not build"
fi
# The same server built as release builds of big projects are (fat LTO, one
# codegen unit, as Qdrant): functions merged or inlined, drop glue spelling
# the scheduler's paths. Its spawns are still seen, and why its tasks wait.
TK_LTO="$(dirname "$(dirname "$BIN")")/tokio_truth_lto"
tk_lto_build() {
    CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
        cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$TK_LTO"
}
if { tk_lto_build --offline 2>/dev/null || tk_lto_build; }; then
    pk_run tokio-lto "$TK_LTO/release/tokio_truth" 2 8 2000 "$TK_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*; why tasks wait followed" "$WORK/p_tokio-lto.log" \
            && ok "tokio-lto: says it follows why tasks wait" \
            || bad "tokio-lto: $(grep '^blame: pid' "$WORK/p_tokio-lto.log")"
        pk_expect tokio-lto "task blocking sleep network"
        (( $(val spawn_n) > 100 )) && ge "$(val spawn_count_exact_pct)" 99 \
            && ok "tokio-lto: the tasks each request spawned are all found ($(val spawn_count_exact_pct)% of $(val spawn_n))" \
            || bad "tokio-lto: spawned: exact $(val spawn_count_exact_pct)% of $(val spawn_n)"
    }
else
    bad "tokio-lto: the test server did not build"
fi
PK_GO="${GO:-$(command -v go || true)}"
if [[ -n "$PK_GO" ]]; then
    (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$PK_GO" build -o "$WORK/go_truth" .) || bad "go: the test server did not build"
    pk_run go "$WORK/go_truth" 2 8 2000 "$PK_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*; why goroutines park followed" "$WORK/p_go.log" \
            && ok "go: says it follows why goroutines park" \
            || bad "go: $(grep '^blame: pid' "$WORK/p_go.log")"
        pk_expect go
    }
    pk_run go-busy "$WORK/go_truth" 2 32 0 "$PK_PATHS" && pk_expect go-busy
    pk_run go-behind "$WORK/go_truth" 2 8 2000 "$BH_PATHS" && bh_expect go-behind channel
    # Two goroutines that are both the request's own, both waiting: one
    # started with the server reads the request's body, which the client sends
    # in three parts 1.5 ms apart, and the handler waits on a channel for it.
    # The request waits for the client; each moment off every thread has one
    # reason, and they add up to no more than there was.
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn "$WORK/go_truth" "$PORT" "$WORK/p_go-body.bin" -b "$BACKEND_PORT" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if start_agent "$WORK/p_go-body.log" --pid "$SERVER_PID"; then
        python3 "$WORKLOADS/http_body_load.py" "$PORT" 8 "$DUR" "/b?size=200&cpu=300&rbody=1" 6000 1500 >/dev/null 2>&1
        stop_agent
        stop_servers
        check "$WORK/p_go-body.bin" "$WORK/p_go-body.log" && {
            ge "$(val why_network_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val why_network_n) > 100 )) \
                && ok "go-body: a request whose body another goroutine reads waits for the client ($(val why_network_ok_pct)% of $(val why_network_n), total $(val why_network_err_pct)%)" \
                || bad "go-body: network: ok $(val why_network_ok_pct)% of $(val why_network_n), total $(val why_network_err_pct)%"
            (( $(val park_sum_n) > 100 && $(val park_sum_over) == 0 )) \
                && ok "go-body: the waits of the two goroutines are not both counted ($(val park_sum_n) requests)" \
                || bad "go-body: the reasons add up to more than the time off thread on $(val park_sum_over) of $(val park_sum_n)"
        }
    else
        stop_servers
    fi
    # A handler that is not back when its request ends: it waits on a channel
    # for a goroutine it started, which sleeps and then answers itself (as a
    # streaming handler waits for the goroutine it hands its stream to). The
    # wait is a wait on a channel, not time after a handler that was done;
    # of it, what that goroutine slept is shown apart.
    pk_run go-handoff "$WORK/go_truth" 2 8 2000 "/n?size=200&cpu=600,/h?size=200&cpu=300&hsleep=1500" && {
        ge "$(val why_channel_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val why_channel_n) > 100 )) \
            && ok "go-handoff: a handler still waiting when its request ends waited on a channel ($(val why_channel_ok_pct)% of $(val why_channel_n))" \
            || bad "go-handoff: channel: ok $(val why_channel_ok_pct)% of $(val why_channel_n), total $(val why_channel_err_pct)%"
        ge "$(val behind_sleep_ok_pct)" "$BEHIND_OK_PCT_MIN" && (( $(val behind_sleep_n) > 100 )) \
            && ok "go-handoff: of it, what the goroutine it waited for slept ($(val behind_sleep_ok_pct)% of $(val behind_sleep_n), total $(val behind_sleep_err_pct)%)" \
            || bad "go-handoff: behind, sleep: ok $(val behind_sleep_ok_pct)% of $(val behind_sleep_n), total $(val behind_sleep_err_pct)%"
        (( $(val behind_after_us) <= 100 && $(val park_sum_over) == 0 )) \
            && ok "go-handoff: none of it is time after the handler ($(val behind_after_us)us a request), and the reasons add up to no more than there was" \
            || bad "go-handoff: after_handler $(val behind_after_us)us a request; reasons over the time off thread on $(val park_sum_over)"
    }
    # Requests that allocate, with the collector run often: they help it and
    # wait for its cycles to end on the runtime's own semaphores, with the
    # reason package sync's waits have too. That is the collector's time,
    # not a sync wait the server never made; a mutex the server does wait on
    # beside it stays a sync wait. Also built without inlining (as for a
    # debugger), where the runtime's call is frames further up.
    gc_case() {
        local name=$1 server=$2 gc_us other_us
        SP_ENV="GOGC=5" pk_run "$name" "$server" 2 16 0 \
            "/c?size=200&cpu=300&pch=500&alloc=1024,/s?size=200&cpu=300&sleep=500&alloc=1024,/m?size=200&cpu=300&pmu=500&alloc=1024" \
            || return
        pk_expect "$name" "channel sync sleep"
        read -r gc_us other_us < <(python3 - "$WORK/p_$name.log" <<'PY'
import re, sys
gc = other = 0
for line in open(sys.argv[1]):
    if line.startswith("req "):
        gc += int(re.search(r" parked_gc_ns=(\d+)", line).group(1))
        other += int(re.search(r" parked_other_ns=(\d+)", line).group(1))
print(gc // 1000, other // 1000)
PY
)
        (( gc_us > 100000 && other_us * 100 < gc_us )) \
            && ok "$name: the collector's waits are the collector's (${gc_us}us, ${other_us}us put elsewhere)" \
            || bad "$name: parked_gc ${gc_us}us, parked_other ${other_us}us (wanted the collector's waits as its own)"
    }
    gc_case go-gc "$WORK/go_truth"
    hog_case go-hogs "$WORK/go_truth"
    # The same short of CPU, the backend called over one HTTP/2 connection
    # all requests share (grpc-go's client, then net/http's): one goroutine
    # reads the answers of many calls at once, some of which came earlier.
    # Each request's waker_cpu counts from when its own stream's data
    # arrived, not the read's first or last arrival: it is most of what the
    # request waited past the backend, and never time the backend took.
    # (Cut at the read's last arrival instead, it was 87% for grpc-go and
    # 38% for net/http; at the first, it counts the backend's time.)
    #
    # h2_case NAME MODE LIB PROCS CONNS QUERY MOST -- BACKEND...: PROCS, the
    # front's GOMAXPROCS: 1 on one CPU with two processes spinning on it, or
    # more on two CPUs with two spinning on each (its goroutines change
    # threads, the one reading the connection too). MOST, the share of the
    # wait past the backend waker_cpu + late must explain; "" for none (the
    # backend sends the headers first, and the request's wait between them
    # and the body is its own).
    h2_case() {
        local name=$1 mode=$2 lib=$3 procs=$4 conns=$5 query=$6 most=$7 last=$(( $(nproc) - 1 )) first cpu
        if [[ $# -lt 9 || $8 != -- ]]; then
            bad "$name: h2_case called wrong: $*"
            return
        fi
        shift 8
        first=$(( procs > 1 ? last - 1 : last ))
        spawn taskset -c "0-$(( first - 1 ))" "$@" "$BACKEND_PORT" "$WORK/h_$name.back"
        spawn env GOMAXPROCS="$procs" taskset -c "$first-$last" "$WORK/h2_front" "$mode" "$PORT" "$BACKEND_PORT" "$WORK/h_$name.front"
        SERVER_PID="${_TRACKED[-1]}"
        for cpu in $(seq "$first" "$last"); do
            spawn taskset -c "$cpu" sh -c 'while :; do :; done'
            spawn taskset -c "$cpu" sh -c 'while :; do :; done'
        done
        sleep 0.5
        if ! start_agent "$WORK/h_$name.log" --pid "$SERVER_PID"; then
            stop_servers
            return
        fi
        HTTP_LOAD_TRACE=1 load "$conns" "$DUR" 0 "$query"
        stop_agent
        stop_servers
        grep -q "^blame: pid $SERVER_PID: .*why goroutines park followed (and [^)]*$lib[^)]*HTTP/2 client streams)" "$WORK/h_$name.log" \
            && ok "$name: says it follows $lib's HTTP/2 client streams" \
            || bad "$name: $(grep '^blame: pid' "$WORK/h_$name.log")"
        run_checker CHECK "$WORKLOADS/h2_chain_check.py" "$WORK/h_$name.front" "$WORK/h_$name.back" "$WORK/h_$name.log"
        [[ -n "$CHECK" ]] || return
        note "$CHECK"
        # Every call the front made is a request blame reported, by its trace id.
        (( $(val calls) > 500 && $(val n) * 100 >= $(val calls) * 99 )) \
            && ok "$name: the calls are its requests ($(val n) of $(val calls) joined)" \
            || bad "$name: $(val n) of $(val calls) calls joined to a request"
        if [[ -n "$most" ]]; then
            (( $(val n) > 500 )) && ge "$(val explained_pct)" "$most" \
                && ok "$name: what woke it waiting for a CPU is most of the wait past the backend ($(val explained_pct)% of $(val after_us)us, $(val n) requests)" \
                || bad "$name: waker_cpu + late $(val explained_pct)% of $(val after_us)us past the backend, $(val n) requests"
        fi
        (( $(val n) > 500 && $(val over) * 1000 <= $(val n) )) \
            && ok "$name: none of it is time the backend took ($(val over) of $(val n) over)" \
            || bad "$name: $(val over) of $(val n) requests counted time the backend took"
        (( $(val n) > 500 && $(val early) == 0 )) \
            && ok "$name: no request starts before the client could send it" \
            || bad "$name: $(val early) of $(val n) requests started before the answer before them on their connection"
        # The connection followed from its preface, every read of it walked
        # to its end, every frame the client handled placed (a handful at
        # most). Counters that are not printed fail: they are not zero.
        local followed unsynced unplaced
        followed=$(kernel_counter "$WORK/h_$name.log" h2c_followed)
        unsynced=$(kernel_counter "$WORK/h_$name.log" h2c_unsynced)
        unplaced=$(kernel_counter "$WORK/h_$name.log" h2c_unplaced)
        if [[ -n "${H2_PAST_KEPT:-}" ]]; then
            # More arrivals come after a frame's than are kept: those frames
            # are counted, not given a later arrival as if it were theirs.
            isnum "$followed" && isnum "$unsynced" && isnum "$unplaced" \
                && (( followed > 0 && unsynced == 0 && unplaced * 100 > $(val n) )) \
                && ok "$name: frames whose arrival is no longer kept are counted (h2c_unplaced=$unplaced of $(val n) requests)" \
                || bad "$name: h2c_followed=${followed:-none} h2c_unsynced=${unsynced:-none} h2c_unplaced=${unplaced:-none} of $(val n) requests (wanted many counted)"
            return
        fi
        isnum "$followed" && isnum "$unsynced" && isnum "$unplaced" \
            && (( followed > 0 && unsynced == 0 && unplaced * 100 <= $(val n) )) \
            && ok "$name: every frame's arrival is known (h2c_followed=$followed h2c_unplaced=$unplaced)" \
            || bad "$name: h2c_followed=${followed:-none} h2c_unsynced=${unsynced:-none} h2c_unplaced=${unplaced:-none} of $(val n) requests"
    }
    if (cd "$SCN_DIR/../tools/grpc_go_truth" \
        && GOTOOLCHAIN=local "$PK_GO" build -o "$WORK/h2_front" ./front \
        && GOTOOLCHAIN=local "$PK_GO" build -o "$WORK/h2_grpc_back" ./server) 2>"$WORK/h2_build.log"; then
        h2_case h2-grpc grpc grpc-go 1 16 "/c?cpu=300&d=500" 93 -- "$WORK/h2_grpc_back"
        h2_case h2-http http net/http 1 16 "/c?cpu=300&d=500" 93 -- "$WORK/h2_front" back
        # 128 calls in flight, the headers of each answer sent 3 ms before
        # its body: a read of the connection brings the frames of a hundred
        # streams and more, the body of each in a later read than its headers.
        h2_case h2-http-many http net/http 1 128 "/c?cpu=50&d=500&hd=3000" "" -- "$WORK/h2_front" back
        # 512 in flight: by the time the reader handles a frame, more than
        # the 256 arrivals a connection keeps came after it (128 in flight:
        # up to 195 did). With 16 kept, 80% of the frames above were so, and
        # were given a later arrival without a word.
        H2_PAST_KEPT=1 h2_case h2-http-past-kept http net/http 1 240 "/c?cpu=50&d=500&hd=3000" "" -- "$WORK/h2_front" back
        # Four scheduler threads on two CPUs: the goroutine reading the
        # connection is on another thread when it handles a frame than
        # when it read it, a quarter of the time. (Told by its thread's last
        # read instead of its own, those frames kept the frame before's
        # arrival: 19 and 36 of 11000 requests over with net/http, 3 and 6
        # with grpc-go.) What is explained was 86-90% and 82-86%.
        h2_case h2-grpc-4p grpc grpc-go 4 32 "/c?cpu=300&d=500" 80 -- "$WORK/h2_grpc_back"
        h2_case h2-http-4p http net/http 4 32 "/c?cpu=300&d=500" 75 -- "$WORK/h2_front" back
        # The same, every request making 2 MB of garbage: the collector's
        # cycles end one after the other, and a goroutine that allocates
        # while one ends is stopped until every P has stopped, some of
        # them on threads that wait for a CPU. The goroutine reading the
        # connection is stopped so as well, with answers waiting to be
        # read: waker_gc. (86% explained with it, 56% without.)
        h2_case h2-http-4p-gc http net/http 4 32 "/c?cpu=100&d=500&alloc=2048" 75 -- "$WORK/h2_front" back
    else
        bad "h2: the test servers did not build: $(tail -1 "$WORK/h2_build.log")"
    fi
    if (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$PK_GO" build -gcflags=all=-l -o "$WORK/go_truth_noinline" .); then
        gc_case go-gc-noinline "$WORK/go_truth_noinline"
    else
        bad "go-gc-noinline: the test server did not build"
    fi
    # One scheduler thread and requests that compute 15 ms, past Go's 10 ms
    # time slice: they take turns, and the time off the thread is time
    # waiting to be run again.
    pk_run go-turns "$WORK/go_truth" 1 3 0 "/n?size=200&cpu=15000" && {
        read -r off runnable < <(python3 - "$WORK/p_go-turns.log" <<'PY'
import re, sys
off = run = 0
for line in open(sys.argv[1]):
    if not line.startswith("req "):
        continue
    d = {k: int(v) for k, v in re.findall(r" (\w+)=(-?\d+)", line)}
    on = sum(d[k] for k in ("cpu_ns", "irq_ns", "runq_ns", "blocked_down_ns", "blocked_client_ns", "blocked_io_ns",
                            "blocked_mem_ns", "blocked_fsvc_ns", "blocked_other_ns"))
    off += max(0, d["end_ns"] - d["start_ns"] - on)
    run += d["parked_runnable_ns"]
print(off // 1000, run // 1000)
PY
)
        (( off > 100000 && runnable * 100 >= off * 90 )) \
            && ok "go-turns: time off the thread while others ran is waiting to run (${runnable}us of ${off}us)" \
            || bad "go-turns: off_thread ${off}us, of it waiting to run ${runnable}us"
    }
else
    note "no Go toolchain (set GO or put go on PATH); the Go cases are skipped"
fi
}

# --- [14] OpenMP teams ----------------------------------------------------------
want 14 && {
echo
echo "[14] the threads of an OpenMP team that take up a request's work (GNU libgomp)"
# Requests that open four regions of six threads, each computing 1.5 ms; ones
# that open two of three threads, 0.4 ms each; and plain ones. The server logs
# what the threads other than the handler's computed in the regions, how many
# pieces of work they took up, and how long they waited for a CPU.
OMP_PATHS="/n?size=200&cpu=300&omp=6&ocpu=1500&oreg=4&oq=1,/n?size=200&cpu=300&omp=3&ocpu=400&oreg=2&oq=1,/n?size=200&cpu=800"
# omp_run CASE CONNS HOW [agent options]: HOW is `first` (the agent before the
# load) or `late` (it attaches to a server that is busy). The result, of the
# requests that began once the agent had put its probes in, lands in CHECK.
omp_run() {
    local name=$1 conns=$2 how=$3 from
    shift 3
    spawn ${OMP_ENV:+env $OMP_ENV} "$WORK/http_truth" tpc "$PORT" "$WORK/o_$name.bin"
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.3
    if [[ $how == late ]]; then
        "$WORK/http_load" "$PORT" "$conns" "$LATE_SECS" 0 "$OMP_PATHS" >/dev/null 2>&1 &
        LOAD_JOB=$!
        sleep 1.5
        start_agent "$WORK/o_$name.log" --pid "$SERVER_PID" "$@" || { kill "$LOAD_JOB" 2>/dev/null; return 1; }
        # A region's function gets its probes when a region is first seen to
        # run it, within the agent's next look at what came in (0.2 s).
        from=$(( $(boot_ns) + 700000000 ))
        late_stop "$DUR" "$LOAD_JOB"
    else
        start_agent "$WORK/o_$name.log" --pid "$SERVER_PID" "$@" || return 1
        load "$conns" 1 0 "$OMP_PATHS"
        from=$(boot_ns)
        load "$conns" "$DUR" 0 "$OMP_PATHS"
    fi
    stop_agent
    stop_servers
    check "$WORK/o_$name.bin" "$WORK/o_$name.log" --after-ns "$from"
}
# omp_followed CASE: the handler's own time as before; the team's pieces of
# work counted, their CPU the server's, their wait for a CPU within its bounds.
omp_followed() {
    local name=$1
    ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
        && ok "$name: the handler's own CPU still matches ($(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%)" \
        || bad "$name: handler CPU: ok $(val cpu_ok_pct)% of $(val cpu_n), total $(val cpu_err_pct)%"
    ge "$(val spawn_count_exact_pct)" 99 && (( $(val spawn_n) > 100 )) \
        && ok "$name: the pieces of work the team took up are counted ($(val spawn_count_exact_pct)% of $(val spawn_n) requests exactly)" \
        || bad "$name: pieces: exact on $(val spawn_count_exact_pct)% of $(val spawn_n), fewer on $(val spawn_count_under), at most $(val spawn_count_over_max) too many"
    ge "$(val spawn_cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val spawn_cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
        && ok "$name: the team's CPU matches the server's ($(val spawn_cpu_ok_pct)% of $(val spawn_cpu_n), total $(val spawn_cpu_err_pct)%)" \
        || bad "$name: team CPU: ok $(val spawn_cpu_ok_pct)% of $(val spawn_cpu_n), total $(val spawn_cpu_err_pct)%"
    ge "$(val pool_wait_bounded_pct)" "$ATTR_OK_PCT_MIN" && (( $(val pool_wait_n) > 100 )) \
        && ok "$name: the team's wait for a CPU is within what the server says it can be ($(val pool_wait_bounded_pct)% of $(val pool_wait_n), $(val pool_wait_us)us each)" \
        || bad "$name: team wait for a CPU: within bounds on $(val pool_wait_bounded_pct)% of $(val pool_wait_n), $(val pool_wait_us)us each"
    (( $(val spawn_extra_us) == 0 )) && ge "$(val spawn_plain_exact_pct)" 100 \
        && ok "$name: requests that open no region have no team ($(val spawn_plain_n) of them)" \
        || bad "$name: $(val spawn_extra_us)us of team time on requests that opened no region, count right on $(val spawn_plain_exact_pct)%"
}
if [[ -z "$HAVE_OMP" ]]; then
    note "the compiler has no OpenMP (-fopenmp); the cases are skipped"
else
    # Idle threads of a team spin for a while (the default) ...
    omp_run spin 4 first && omp_followed omp-spin
    # ... or sleep at once.
    OMP_ENV="OMP_WAIT_POLICY=passive" omp_run sleep 4 first && omp_followed omp-sleep
    # The teams were there before the agent: whose a thread is cannot be had
    # from who made it.
    omp_run late 4 late && omp_followed omp-late
    # With --threads-only nothing is followed, and nothing is made up.
    omp_run off 4 first --threads-only && {
        ge "$(val cpu_ok_pct)" "$ATTR_OK_PCT_MIN" && le "$(abs "$(val cpu_err_pct)")" "$ATTR_ERR_PCT_MAX" \
            && (( $(val cpu_n) > 100 )) \
            && ok "omp: with --threads-only the handler's CPU is still its own ($(val cpu_ok_pct)%, total $(val cpu_err_pct)%)" \
            || bad "omp-off: handler CPU: ok $(val cpu_ok_pct)%, total $(val cpu_err_pct)%"
        (( $(val spawn_count_under) == $(val spawn_n) && $(val spawn_n) > 100 && $(val spawn_extra_us) == 0 )) \
            && ok "omp: with --threads-only no request has a team ($(val spawn_n) that opened regions)" \
            || bad "omp-off: $(minus "$(val spawn_n)" "$(val spawn_count_under)") of $(val spawn_n) requests have team time with --threads-only"
    }
fi
}

# --- [15] TLS ---------------------------------------------------------------------
want 15 && {
echo
echo "[15] requests over TLS, read from OpenSSL's calls (--tls)"
# A Python HTTPS server whose handler only sleeps 20 ms, already busy when the
# agent attaches. Each sleep must be seen as one from the first requests on:
# a TLS probe that starts requests before the scheduler hook is on takes
# their whole time for time on a CPU.
if ! command -v openssl >/dev/null; then
    note "no openssl to make a certificate; skipped"
elif ! openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
        -days 1 -subj /CN=localhost >/dev/null 2>&1; then
    bad "tls: could not make a certificate"
else
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    spawn python3 "$WORKLOADS/tls_http.py" load "$PORT" "$LATE_SECS" 8
    sleep 2
    sudo -n "$BIN" --json --tls --above 0 --list 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls.json" 2>"$WORK/tls.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls.json" 2>/dev/null && break
        sleep 0.1
    done
    sleep "$DUR"
    stop_agent
    stop_servers
    run_checker TLS "$WORKLOADS/tls_check.py" "$WORK/tls.json"
    tv() { echo "$TLS " | grep -oP "(?<=\b$1=)[0-9]+"; }
    note "$TLS"
    grep -q '"note":"TLS read from OpenSSL' "$WORK/tls.json" \
        && ok "tls: the process's libssl is followed" \
        || bad "tls: no TLS note for the server: $(grep '"type":"process"' "$WORK/tls.json" | head -1)"
    (( $(tv calls) > 100 && $(tv tls) == $(tv calls) )) \
        && ok "tls: requests read and flagged as over TLS ($(tv calls))" \
        || bad "tls: $(tv calls) requests, $(tv tls) flagged as over TLS"
    (( $(tv early) > 20 && $(tv asleep_short) == 0 )) \
        && ok "tls: every handler's sleep seen as such, from the first second on ($(tv early) in it)" \
        || bad "tls: $(tv asleep_short) requests with their sleep not seen, $(tv early) in the first second"
    (( $(tv lost) == 0 )) \
        && ok "tls: nothing lost" \
        || bad "tls: lost: $(grep -o '"lost":{[^}]*}' "$WORK/tls.json" | tail -1)"

    # Connections opened while the agent attaches: one request each, so some
    # begin in every stretch of it. One whose handshake went by before all
    # the programs were on is not one seen from its start: its bytes must not
    # be read as if they were (ciphertext taken for a message is a desync).
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    spawn python3 "$WORKLOADS/tls_http.py" load "$PORT" "$LATE_SECS" 8 1
    sleep 2
    sudo -n "$BIN" --json --tls --above 0 --list 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls_churn.json" 2>"$WORK/tls_churn.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls_churn.json" 2>/dev/null && break
        sleep 0.1
    done
    sleep "$DUR"
    stop_agent
    stop_servers
    calls=$(grep -c '"type":"call"' "$WORK/tls_churn.json")
    lost=$(grep -o '"lost":{[^}]*}' "$WORK/tls_churn.json" | tail -1)
    (( calls > 100 )) && [[ "${lost:-\"lost\":{\}}" == '"lost":{}' ]] \
        && ok "tls: connections opened while the agent attaches lose nothing ($calls requests, one a connection)" \
        || bad "tls: connections opened while the agent attaches: $calls requests, $lost"

    # Without --tls nothing over TLS is read, and that is not silent: each
    # connection that began with a handshake is counted as unread. (Python's
    # OpenSSL sets the socket up for kernel TLS here, puts no keys in: not
    # taken up by the kernel, still unread.)
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    sudo -n "$BIN" --json --above 0 --list 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls-off.json" 2>"$WORK/tls-off.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls-off.json" 2>/dev/null && break
        sleep 0.1
    done
    opened=$(python3 "$WORKLOADS/tls_http.py" load "$PORT" 2 4 | grep -oP '(?<=connections=)[0-9]+')
    sleep 0.5
    stop_agent
    stop_servers
    unread=$(grep '"scope":"total"' "$WORK/tls-off.json" | grep -oP '(?<="tls_unread":)[0-9]+' | tail -1)
    calls=$(grep -c '"type":"call"' "$WORK/tls-off.json")
    isnum "$opened" && (( opened > 4 && ${unread:-0} == opened && calls == 0 )) \
        && ok "tls: without --tls, every connection over TLS is counted as unread ($unread of $opened), no request made up" \
        || bad "tls: without --tls: tls_unread=${unread:-none} of ${opened:-?} connections, $calls requests"

    # Kernel TLS: from the handshake on, the socket calls carry plaintext,
    # each direction once its keys are in, and the handshake's Finished and
    # session ticket pass through them as records of their own. Every request
    # must be read from them, the first of each connection too, without --tls.
    tls_rx() { grep -oP '(?<=^TlsRxSw)\s+[0-9]+' /proc/net/tls_stat 2>/dev/null | tr -d ' \t'; }
    # Why a reading of the counter is missing, for the note when it is.
    tls_stat_state() {
        if [[ ! -e /proc/net/tls_stat ]]; then echo "/proc/net/tls_stat absent"
        elif [[ ! -r /proc/net/tls_stat ]]; then echo "/proc/net/tls_stat unreadable"
        else echo "TlsRxSw line: '$(grep '^TlsRxSw' /proc/net/tls_stat 2>&1 | tr -s ' \t' ' ')'"; fi
    }
    tls_mod="tls module loaded before"
    if [[ ! -r /proc/net/tls_stat ]]; then
        tls_mod="modprobe tls: $(sudo -n modprobe tls 2>&1; echo "exit $?")"
    fi
    if [[ ! -r /proc/net/tls_stat ]]; then
        note "tls: no kernel TLS ($tls_mod; $(tls_stat_state)); kernel TLS case skipped"
    else
        # As spawn, but its errors kept for the note below.
        KTLS=1 python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key" \
            >/dev/null 2>"$WORK/ktls_server.err" &
        _TRACKED+=("$!")
        tls_server=${_TRACKED[-1]}
        sleep 0.5
        sudo -n "$BIN" --json --above 0 --list 0 --interval 0 --pid "$tls_server" \
            >"$WORK/ktls.json" 2>"$WORK/ktls.err" &
        AGENT_JOB=$!
        for _ in $(seq 100); do
            grep -q '"type":"process"' "$WORK/ktls.json" 2>/dev/null && break
            sleep 0.1
        done
        rx0=$(tls_rx)
        isnum "$rx0" || rx0_state=$(tls_stat_state)
        out=$(python3 "$WORKLOADS/tls_http.py" load "$PORT" 2 4)
        rx1=$(tls_rx)
        isnum "$rx1" || rx1_state=$(tls_stat_state)
        sleep 0.5
        stop_agent
        stop_servers
        opened=$(echo "$out" | grep -oP '(?<=connections=)[0-9]+')
        answered=$(echo "$out" | grep -oP '(?<=requests=)[0-9]+')
        calls=$(grep -c '"type":"call"' "$WORK/ktls.json")
        lost=$(grep '"scope":"total"' "$WORK/ktls.json" | grep -o '"lost":{[^}]*}' | tail -1)
        if ! isnum "$rx0" || ! isnum "$rx1" || (( rx1 - rx0 < opened )); then
            note "tls: the kernel took up ${rx1:-?}-${rx0:-?} of ${opened:-?} connections ($tls_mod; before: ${rx0_state:-read}; after: ${rx1_state:-read}; server: $(tail -c 300 "$WORK/ktls_server.err" 2>/dev/null | tr '\n' ' ')); kernel TLS case skipped"
        else
            isnum "$answered" && (( opened > 4 && calls == answered )) && [[ $lost == '"lost":{}' ]] \
                && ok "tls: over kernel TLS every request is read from the socket calls ($calls of $answered, $opened connections), nothing lost" \
                || bad "tls: over kernel TLS $calls of ${answered:-?} requests seen (${opened:-?} connections), $lost"
        fi
    fi
fi
}

echo
echo "result: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
