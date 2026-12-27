# shellcheck shell=bash
# Section 3 of ../requests_acceptance.sh, which sources it.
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
