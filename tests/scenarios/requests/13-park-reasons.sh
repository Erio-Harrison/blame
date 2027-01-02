# shellcheck shell=bash
# Section 13 of ../requests_acceptance.sh, which sources it.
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
    local name=$1 kinds=${2:-"channel sync sleep downstream"} kind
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
# That is its process's lack of CPU (waker_cpu), not the backend's: the
# backend's part stays near what it took, and what goes to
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
            pk_expect "$name" downstream
            # What stays the backend's past its 500 us: the wake-up and, once
            # woken, the wait to be run (as for every reason), not what the
            # waker waited for a CPU.
            (( $(val chain_n) > 100 && ($(val chain_net_us) - 500) * 3 <= $(val chain_truth_us) - 500 )) \
                && ok "$name: the wait for the backend is near what it took ($(val chain_net_us)us of $(val chain_truth_us)us waited, 500us the backend's)" \
                || bad "$name: downstream $(val chain_net_us)us of $(val chain_truth_us)us waited (backend 500us), $(val chain_n) calls"
            (( $(val chain_waker_us) * 2 >= $(val chain_truth_us) - 800 && $(val chain_over) * 1000 <= $(val chain_n) )) \
                && ok "$name: the rest is what woke it waiting for a CPU ($(val chain_waker_us)us), never more than was waited ($(val chain_over) of $(val chain_n) over)" \
                || bad "$name: waker_cpu $(val chain_waker_us)us of $(val chain_truth_us)us waited; over the wait: $(val chain_over) of $(val chain_n)"
        }
    else
        stop_servers
    fi
}
# A client that does not read: the handler calls a backend that takes 1.5 ms,
# then writes a megabyte its client leaves unread for 30 ms. The two waits
# on a socket are told apart: for the backend's answer (downstream), for the
# client to take the response (client); none of either is the network's.
#
# slow_case NAME SERVER [hogs]: with hogs, the server on one CPU two processes
# spin on. Once the client has made room, the server waits for that CPU to
# go on writing: that part of the wait is its process's lack of CPU (late,
# waker_cpu), not the client's.
slow_case() {
    local name=$1 server=$2 hogs=${3:-} slow cpu=$(( $(nproc) - 1 ))
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    if [[ -n $hogs ]]; then
        spawn taskset -c "$cpu" "$server" "$PORT" "$WORK/p_$name.bin" -b "$BACKEND_PORT" -p 1
        SERVER_PID="${_TRACKED[-1]}"
        spawn taskset -c "$cpu" sh -c 'while :; do :; done'
        spawn taskset -c "$cpu" sh -c 'while :; do :; done'
    else
        spawn "$server" "$PORT" "$WORK/p_$name.bin" -b "$BACKEND_PORT" -p 2
        SERVER_PID="${_TRACKED[-1]}"
    fi
    sleep 0.5
    if start_agent "$WORK/p_$name.log" --pid "$SERVER_PID"; then
        python3 "$WORKLOADS/http_slow_reader.py" "$PORT" 4 30 "/d?size=1048576&d=1500" 30000 >/dev/null 2>&1
        stop_agent
        stop_servers
        run_checker slow "$WORKLOADS/slow_reader_check.py" "$WORK/p_$name.log" "$PORT" 30000 1500
        note "$slow"
        CHECK=$slow
        if [[ -n $hogs ]]; then
            (( $(val requests) == 120 && $(val short_us) * 20 >= $(val client_sum_us) && $(val over) == 0 )) \
                && ok "$name: what the server waited for a CPU once there was room is told apart ($(val short_us)us, $(val client_sum_us)us the client's), never more than the request took" \
                || bad "$name: late + waker_cpu $(val short_us)us next to $(val client_sum_us)us for the client; $(val over) requests with more waits than they took"
            return
        fi
        (( $(val requests) == 120 && $(val client_ok) == 120 )) \
            && ok "$name: a write the client does not read is a wait for the client ($(val client_ok) of $(val requests), median $(val client_us)us of a 30000us pause)" \
            || bad "$name: client: $(val client_ok) of $(val requests) right, median $(val client_us)us of a 30000us pause"
        (( $(val requests) == 120 && $(val down_ok) >= 114 )) \
            && ok "$name: the wait for the backend's answer is apart from it ($(val down_ok) of $(val requests), median $(val down_us)us of 1500us)" \
            || bad "$name: downstream: $(val down_ok) of $(val requests) right, median $(val down_us)us of 1500us"
        (( $(val else_us) <= 1000 )) \
            && ok "$name: neither is put under the network ($(val else_us)us at most)" \
            || bad "$name: $(val else_us)us of a request under network"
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
        pk_expect tokio "task blocking sleep downstream"
    }
    pk_run tokio-busy "$TK_TT/release/tokio_truth" 2 32 0 "$TK_PATHS" && pk_expect tokio-busy "task blocking sleep downstream"
    # The current-thread runtime puts woken tasks back through another
    # function; every task runs on one thread.
    pk_run tokio-ct "$TK_TT/release/tokio_truth" 0 8 2000 "$TK_PATHS" && {
        grep -q "^blame: pid $SERVER_PID: .*; why tasks wait followed (by what woke them, on multi-thread and current-thread runtimes)" "$WORK/p_tokio-ct.log" \
            && ok "tokio-ct: says it follows why tasks wait on current-thread runtimes too" \
            || bad "tokio-ct: $(grep '^blame: pid' "$WORK/p_tokio-ct.log")"
        pk_expect tokio-ct "task blocking sleep downstream"
    }
    hog_case tokio-hogs "$TK_TT/release/tokio_truth"
    slow_case tokio-slow-client "$TK_TT/release/tokio_truth"
    slow_case tokio-slow-client-hogs "$TK_TT/release/tokio_truth" hogs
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
        pk_expect tokio-lto "task blocking sleep downstream"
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
        NET_KIND=client check "$WORK/p_go-body.bin" "$WORK/p_go-body.log" && {
            ge "$(val why_client_ok_pct)" "$ATTR_OK_PCT_MIN" && (( $(val why_client_n) > 100 )) \
                && ok "go-body: a request whose body another goroutine reads waits for the client ($(val why_client_ok_pct)% of $(val why_client_n), total $(val why_client_err_pct)%)" \
                || bad "go-body: client: ok $(val why_client_ok_pct)% of $(val why_client_n), total $(val why_client_err_pct)%"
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
    slow_case go-slow-client "$WORK/go_truth"
    slow_case go-slow-client-hogs "$WORK/go_truth" hogs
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
        if [[ -z "${H2_OWN_CALLS:-}" ]]; then
            for cpu in $(seq "$first" "$last"); do
                spawn taskset -c "$cpu" sh -c 'while :; do :; done'
                spawn taskset -c "$cpu" sh -c 'while :; do :; done'
            done
        fi
        sleep 0.5
        local busy=
        if [[ -n "${H2_BUSY_ATTACH:-}" ]]; then
            "$WORK/http_load" "$PORT" "$conns" 4 0 "$query" >/dev/null 2>&1 &
            busy=$!
            sleep 0.5
        fi
        if ! start_agent "$WORK/h_$name.log" --pid "$SERVER_PID"; then
            stop_servers
            return
        fi
        HTTP_LOAD_TRACE=1 load "$conns" "$DUR" 0 "$query"
        [[ -n "$busy" ]] && wait "$busy"
        stop_agent
        stop_servers
        grep -q "^blame: pid $SERVER_PID: .*why goroutines park followed (and [^)]*$lib[^)]*HTTP/2 client streams)" "$WORK/h_$name.log" \
            && ok "$name: says it follows $lib's HTTP/2 client streams" \
            || bad "$name: $(grep '^blame: pid' "$WORK/h_$name.log")"
        run_checker CHECK "$WORKLOADS/h2_chain_check.py" "$WORK/h_$name.front" "$WORK/h_$name.back" "$WORK/h_$name.log"
        [[ -n "$CHECK" ]] || return
        note "$CHECK"
        if [[ -n "$busy" ]]; then
            # The connection was in use while blame attached: the frames
            # handled before its reads were seen are not counted as frames
            # whose arrival was lost (those of the reads under way when the
            # last program went on still are: a few dozen).
            local late_unplaced
            late_unplaced=$(kernel_counter "$WORK/h_$name.log" h2c_unplaced)
            isnum "$late_unplaced" && (( $(val n) > 500 && late_unplaced * 20 <= $(val n) )) \
                && ok "$name: frames handled while blame attached are not counted as lost (h2c_unplaced=$late_unplaced of $(val n) requests)" \
                || bad "$name: h2c_unplaced=${late_unplaced:-none} of $(val n) requests, the connection in use while blame attached"
            return
        fi
        if [[ -n "${H2_OWN_CALLS:-}" ]]; then
            # Many calls at once on one connection, short ones and long, and
            # CPUs to spare. net/http: the goroutine that writes a call is
            # woken by those of other calls as the connection's locks pass
            # on, and the call it writes is its own request's. grpc-go: one
            # goroutine writes the headers of every call, and whose each is,
            # is said by the goroutine that made it. Each request has its
            # one call, as long as its own backend call took: a short
            # request given a long one's call has waited longer than its
            # front's call took, a long one given a short one's less than
            # its backend did.
            (( $(val n) > 500 && $(val once) * 1000 >= $(val n) * 999 && $(val wait_ok) * 100 >= $(val n) * 99 )) \
                && ok "$name: each request's call is its own ($(val once) of $(val n) one call, $(val wait_ok) within the backend's and the front's times)" \
                || bad "$name: $(val once) of $(val n) requests with one call timed, $(val wait_ok) within the backend's and the front's times"
            return
        fi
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
        # The backend's connection speaks HTTP/2: its writes and reads are
        # frames of many streams, and a call is a stream, timed as its
        # request's one call: from the write of its headers to the end of
        # its answer, no less than the backend took and no more than the
        # front's call.
        (( $(val n) > 500 && $(val once) * 1000 >= $(val n) * 999 && $(val wait_ok) * 100 >= $(val n) * 99 )) \
            && ok "$name: each request's call on the HTTP/2 connection is timed, as long as it took ($(val once) of $(val n) one call, $(val wait_ok) within the backend's and the front's times)" \
            || bad "$name: $(val once) of $(val n) requests with one call timed on the HTTP/2 connection, $(val wait_ok) within the backend's and the front's times"
        if [[ "${AGENT_EXTRA:-}" == *--tls* ]]; then
            # crypto/tls says what a Write wrote when it returns, and this
            # front, short of CPU, returns long after its bytes left: a call
            # is timed from the socket call that sent it. Timed from the
            # return, a few in a thousand waited less than their backend took.
            (( $(val once) > 500 && ($(val once) - $(val wait_ok)) * 1000 <= $(val once) )) \
                && ok "$name: a call is timed from when its bytes left, not from when the library's write returned ($(val wait_ok) of $(val once))" \
                || bad "$name: $(val wait_ok) of $(val once) calls timed within the backend's and the front's times"
        fi
        if (( $(val first_n) > 0 )); then
            (( $(val first_n) > 500 && $(val first_ok) * 100 >= $(val first_n) * 99 )) \
                && ok "$name: the first of its answer is when the backend's headers came ($(val first_ok) of $(val first_n))" \
                || bad "$name: first of the answer: $(val first_ok) of $(val first_n) between the backend's headers sent and the front having them"
        fi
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
        H2_OWN_CALLS=1 h2_case h2-http-own-calls http net/http 4 64 "/c?d=300,/c?d=3000" "" -- "$WORK/h2_front" back
        H2_OWN_CALLS=1 h2_case h2-grpc-own-calls grpc grpc-go 4 64 "/c?d=300,/c?d=3000" "" -- "$WORK/h2_grpc_back"
        # An answer with no body (its headers end the stream), a gRPC status
        # with no message, and streaming calls: each is one call all the same.
        H2_OWN_CALLS=1 h2_case h2-http-no-body http net/http 4 16 "/c?d=300&nobody=1,/c?d=3000&nobody=1" "" -- "$WORK/h2_front" back
        H2_OWN_CALLS=1 h2_case h2-grpc-status-only grpc grpc-go 4 16 "/c?d=300&code=5,/c?d=3000&code=5" "" -- "$WORK/h2_grpc_back"
        H2_OWN_CALLS=1 h2_case h2-grpc-server-stream grpc grpc-go 4 16 "/c?d=300&kind=SS,/c?d=3000&kind=SS" "" -- "$WORK/h2_grpc_back"
        H2_OWN_CALLS=1 h2_case h2-grpc-bidi-stream grpc grpc-go 4 16 "/c?d=300&kind=BI,/c?d=3000&kind=BI" "" -- "$WORK/h2_grpc_back"
        H2_BUSY_ATTACH=1 h2_case h2-grpc-busy-attach grpc grpc-go 1 16 "/c?cpu=300&d=500" "" -- "$WORK/h2_grpc_back"
        # One request at a time: every write on the backend's connection
        # is one request's, and the reads after it look like its answer.
        h2_case h2-http-one http net/http 1 1 "/c?cpu=300&d=500" "" -- "$WORK/h2_front" back
        # The shared HTTP/2 connection over TLS, its plaintext read (--tls):
        # the socket's reads carry records, each frame's data is there when
        # the last byte of its record is, and waker_cpu counts from then
        # as it does without TLS.
        AGENT_EXTRA=--tls h2_case h2-http-tls https2 net/http 1 16 "/c?cpu=300&d=500" 93 -- "$WORK/h2_front" backtls2
        if [[ -s "$WORK/tls.crt" ]]; then
            AGENT_EXTRA=--tls h2_case h2-grpc-tls grpcs grpc-go 1 16 "/c?cpu=300&d=500" 93 -- \
                env TLS_CERT="$WORK/tls.crt" TLS_KEY="$WORK/tls.key" "$WORK/h2_grpc_back"
        else
            bad "h2-grpc-tls: no certificate was made"
        fi
        # When a response began: a server that sends the headers, logs
        # when, and writes the body 2 ms later. The first byte of the
        # response and the first byte of its body are told apart, each
        # where the server's log has it, over HTTP/2 (through the front)
        # and HTTP/1.1 (in chunks), each through a front that calls it so.
        #
        # resp_case NAME FRONT_MODE [QUERY [nobody]]
        resp_case() {
            local name=$1 mode=$2 query=${3:-/c?d=300&hd=2000&size=200} kind=${4:-} resp
            spawn "$WORK/h2_front" back "$BACKEND_PORT" "$WORK/h_$name.back"
            SERVER_PID="${_TRACKED[-1]}"
            spawn "$WORK/h2_front" "$mode" "$PORT" "$BACKEND_PORT" "$WORK/h_$name.front"
            sleep 0.5
            if ! start_agent "$WORK/h_$name.log" --pid "$SERVER_PID"; then
                stop_servers
                return
            fi
            HTTP_LOAD_TRACE=1 load 8 "$DUR" 1000 "$query"
            stop_agent
            stop_servers
            run_checker resp "$WORKLOADS/resp_check.py" "$WORK/h_$name.back" "$WORK/h_$name.log" 2000 ${kind:+"$kind"}
            note "$resp"
            CHECK=$resp
            if [[ -n "$kind" ]]; then
                (( $(val n) > 500 && $(val head_ok) * 100 >= $(val n) * 99 && $(val body_ok) == $(val n) )) \
                    && ok "$name: a response that ends with no body is told to have none ($(val body_ok) of $(val n))" \
                    || bad "$name: no body sent: $(val body_ok) of $(val n) told to have none, $(val head_ok) with the first byte where the headers went"
                (( $(val n) > 500 && $(val last_ok) == $(val n) && $(val gap_ok) * 100 >= $(val n) * 99 )) \
                    && ok "$name: its last write is its end, the longest gap from the headers to it ($(val gap_ok) of $(val n))" \
                    || bad "$name: no body sent: last write right in $(val last_ok), longest gap in $(val gap_ok) of $(val n)"
                return
            fi
            (( $(val n) > 500 && $(val head_ok) * 100 >= $(val n) * 99 )) \
                && ok "$name: the response's first byte is when the server sent its headers ($(val head_ok) of $(val n), median $(val head_us)us in)" \
                || bad "$name: first byte: $(val head_ok) of $(val n) where the server sent its headers"
            (( $(val n) > 500 && $(val body_ok) * 100 >= $(val n) * 99 )) \
                && ok "$name: the first byte of its body is when the server wrote it, 2000us later ($(val body_ok) of $(val n), median $(val body_us)us after)" \
                || bad "$name: first body byte: $(val body_ok) of $(val n) right, median $(val body_us)us after the first byte (2000us the server waited)"
            (( $(val n) > 500 && $(val last_ok) == $(val n) )) \
                && ok "$name: the last write is between the two and the request's end" \
                || bad "$name: last write: $(val last_ok) of $(val n) between the body's first byte and the end"
            (( $(val n) > 500 && $(val gap_ok) * 100 >= $(val n) * 99 )) \
                && ok "$name: the longest time between two writes is the one from the headers to the body ($(val gap_ok) of $(val n))" \
                || bad "$name: longest gap: $(val gap_ok) of $(val n) from the first byte to the body's first"
        }
        resp_case resp-h2 http
        resp_case resp-h1 http1
        # An interim response first (103 Early Hints), the response itself
        # 2 ms later: its first byte is the response's, not the hints', over
        # HTTP/2 as over HTTP/1.1, and the longest gap is not the one
        # between the two.
        resp_case resp-h2-early http "/c?d=300&early=2000&hd=2000&size=200"
        resp_case resp-h1-early http1 "/c?d=300&early=2000&hd=2000&size=200"
        # Headers sent off, and no body after them: over HTTP/2 the stream
        # ends in a DATA frame with nothing in it, which is no body.
        resp_case resp-h2-no-body http "/c?d=300&hd=2000&nb=1" nobody
        resp_case resp-h1-no-body http1 "/c?d=300&hd=2000&nb=1" nobody
        # A backend called over TLS, HTTP/1.1, each call on a connection
        # of its own. The socket calls carry ciphertext, a handshake's
        # turns among it: no call is timed from that. With the library's
        # plaintext read (--tls) each request has its one call, from its
        # write to the last of its answer.
        #
        # down_tls_case NAME none|calls [AGENT OPTION...]
        down_tls_case() {
            local name=$1 want=$2
            shift 2
            spawn "$WORK/h2_front" backtls "$BACKEND_PORT" "$WORK/h_$name.back"
            spawn "$WORK/h2_front" https "$PORT" "$BACKEND_PORT" "$WORK/h_$name.front"
            SERVER_PID="${_TRACKED[-1]}"
            sleep 0.5
            if ! start_agent "$WORK/h_$name.log" --pid "$SERVER_PID" "$@"; then
                stop_servers
                return
            fi
            HTTP_LOAD_TRACE=1 load 8 "$DUR" 0 "/c?cpu=100&d=2000"
            stop_agent
            stop_servers
            run_checker CHECK "$WORKLOADS/h2_chain_check.py" "$WORK/h_$name.front" "$WORK/h_$name.back" "$WORK/h_$name.log"
            [[ -n "$CHECK" ]] || return
            note "$CHECK"
            if [[ $want == none ]]; then
                (( $(val n) > 500 && $(val timed) == 0 )) \
                    && ok "$name: nothing of a TLS connection's ciphertext is timed as a call ($(val n) requests)" \
                    || bad "$name: $(val timed) of $(val n) requests have calls timed from ciphertext"
            else
                (( $(val n) > 500 && $(val once) * 100 >= $(val n) * 99 && $(val wait_ok) * 100 >= $(val once) * 99 )) \
                    && ok "$name: each request's call over TLS is timed once, from the plaintext ($(val once) of $(val n), $(val wait_ok) within the call)" \
                    || bad "$name: $(val once) of $(val n) requests with one call, $(val wait_ok) within the call, $(val timed) timed"
            fi
        }
        down_tls_case down-tls-unread none
        down_tls_case down-tls-read calls --tls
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
