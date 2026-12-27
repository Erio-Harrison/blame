# shellcheck shell=bash
# Section 5 of ../requests_acceptance.sh, which sources it.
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
