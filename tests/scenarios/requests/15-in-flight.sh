# shellcheck shell=bash
# Section 15 of ../requests_acceptance.sh, which sources it.
echo
echo "[15] requests in flight (Go, tokio)"
# Requests that each do one thing for 2.5 s, named by their path, while the
# agent looks every second and tells those that began 200 ms ago or more:
# each is told as it is, with what it is in the middle of; ones of 50 ms
# beside them are never told in flight; one that never ends is told at every
# look and when the agent leaves.
FL_ABOVE_MS=200
FL_LONG_US=2500000
# fl_start CASE SERVER ABOVE_MS: the server and an agent that looks every second.
fl_start() {
    local name=$1 server=$2 above=$3
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    spawn "$server" "$PORT" "$WORK/fl_$name.bin" -b "$BACKEND_PORT" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    sudo -n "$BIN" --json --above "$above" --interval 1 --pid "$SERVER_PID" \
        >"$WORK/fl_$name.json" 2>"$WORK/fl_$name.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"start"' "$WORK/fl_$name.json" 2>/dev/null && return 0
        sleep 0.1
    done
    bad "$name: agent never reported being attached: $(cat "$WORK/fl_$name.err")"
    stop_agent
    stop_servers
    return 1
}
# fl_run CASE SERVER KIND=PARAM...: the records land in $WORK/fl_CASE.json.
fl_run() {
    local name=$1 server=$2 kind stuck_pid
    shift 2
    local clients=()
    fl_start "$name" "$server" "$FL_ABOVE_MS" || return 1
    curl -s -o /dev/null --max-time 60 "http://127.0.0.1:$PORT/fl-stuck?size=64&sleep=60000000" &
    stuck_pid=$!
    load 2 3 2000 "/fl-short?size=64&sleep=50000" &
    clients+=("$!")
    for kind in "$@"; do
        curl -s -o /dev/null --max-time 30 \
            "http://127.0.0.1:$PORT/fl-${kind%%=*}?size=64&${kind#*=}=$FL_LONG_US" &
        clients+=("$!")
    done
    wait "${clients[@]}"
    stop_agent
    kill "$stuck_pid" 2>/dev/null
    wait "$stuck_pid" 2>/dev/null
    stop_servers
}
# Requests that compute for 8 ms from the moment they are read, one after
# another on two connections, every one told (--above 0): whichever a look
# falls on has run since it was read, with no switch yet to say so.
fl_fresh() {
    local name=$1 server=$2
    fl_start "$name" "$server" 0 || return 1
    load 2 "$DUR" 0 "/fl-spin?size=64&cpu=8000"
    stop_agent
    stop_servers
    run_checker CHECK "$WORKLOADS/flight_check.py" "$WORK/fl_$name.json" 0 spin=running
    [[ -n "$CHECK" ]] || return
    note "$CHECK"
    # Two at each look; the odd one is between its read and its handler.
    (( $(val records) >= DUR && $(val open_wrong) * 4 <= $(val records) && $(val open_off_us) <= 1000 )) \
        && ok "$name: a request that has only run since it was read is told as running ($(( $(val records) - $(val open_wrong) )) of $(val records) records, within $(val open_off_us)us of its age)" \
        || bad "$name: $(val open_wrong) of $(val records) records not running, off the age by $(val open_off_us)us"
}
# fl_expect CASE KINDS KIND=STATE[:WHY]...
fl_expect() {
    local name=$1 kinds=$2
    shift 2
    run_checker CHECK "$WORKLOADS/flight_check.py" "$WORK/fl_$name.json" "$FL_ABOVE_MS" "$@"
    [[ -n "$CHECK" ]] || return
    note "$CHECK"
    # Two looks at least fall in each request's 2.5 s.
    (( $(val requests) == kinds && $(val kinds_missing) == 0 && $(val records) >= 2 * kinds )) \
        && ok "$name: every long request is told while in flight ($(val records) records of $(val requests) requests)" \
        || bad "$name: $(val requests) of $kinds requests told in flight, $(val records) records, $(val kinds_missing) kinds missing"
    (( $(val open_wrong) == 0 )) \
        && ok "$name: each is in the middle of what its server has it do ($(val records) records)" \
        || bad "$name: $(val open_wrong) of $(val records) records with another state or reason"
    # The dev VM's freezes are in the age and in the wait alike.
    (( $(val open_off_us) <= 5000 && $(val unseen_us) <= 5000 )) \
        && ok "$name: the open wait or run is the request's age (within $(val open_off_us)us), none of it unaccounted ($(val unseen_us)us)" \
        || bad "$name: open stretch off the request's age by $(val open_off_us)us, unaccounted $(val unseen_us)us"
    (( $(val under_above) == 0 && $(val short) == 0 )) \
        && ok "$name: none told in flight before --above" \
        || bad "$name: $(val under_above) records younger than --above, $(val short) of short requests"
    (( $(val shrunk) == 0 && $(val unseen_over) == 0 )) \
        && ok "$name: no part smaller in a later record, none with more unaccounted than at its end" \
        || bad "$name: $(val shrunk) parts smaller later, $(val unseen_over) records with more unaccounted than at the end"
    (( $(val sum_wrong) == 0 )) \
        && ok "$name: the time off a thread is its parts and the wait it is in (in $(val sum_over) records the parts are more)" \
        || bad "$name: $(val sum_wrong) records whose time off a thread is not its parts and the wait it is in"
    (( $(val no_end) == 0 && $(val ends) == 0 && $(val after_end) == 0 )) \
        && ok "$name: each has its one record when it ends, and none in flight after" \
        || bad "$name: no end record: $(val no_end), more than one: $(val ends), in flight after the end: $(val after_end)"
    # Told at every look of the 3 s and once as the agent leaves.
    (( $(val stuck) >= 3 && $(val stuck_ended) == 0 && $(val stuck_last_ms) >= 3000 )) \
        && ok "$name: a request that never ends is told at every look and at the end ($(val stuck) records, $(val stuck_last_ms)ms old at the last)" \
        || bad "$name: stuck request: $(val stuck) records, $(val stuck_ended) end records, $(val stuck_last_ms)ms old at the last"
}
FL_GO="${GO:-$(command -v go || true)}"
if [[ -n "$FL_GO" ]]; then
    if (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$FL_GO" build -o "$WORK/go_truth" .); then
        fl_run go "$WORK/go_truth" sleep=sleep mutex=pmu chan=pch down=d spin=cpu \
            && fl_expect go 5 sleep=off_thread:sleep mutex=off_thread:sync chan=off_thread:channel \
                down=off_thread:downstream spin=running
        fl_fresh go-fresh "$WORK/go_truth"
    else
        bad "go: the test server did not build"
    fi
else
    note "no Go toolchain: go case skipped"
fi
# tokio: what a task waits for is told by what wakes it, so an open wait has
# no reason yet.
FL_TT="$(dirname "$(dirname "$BIN")")/tokio_truth"
fl_tt_build() { cargo build --release --quiet "$@" --manifest-path "$SCN_DIR/../tools/tokio_truth/Cargo.toml" --target-dir "$FL_TT"; }
if { fl_tt_build --offline 2>/dev/null || fl_tt_build; }; then
    fl_run tokio "$FL_TT/release/tokio_truth" sleep=sleep down=d spin=cpu \
        && fl_expect tokio 3 sleep=off_thread down=off_thread spin=running
    fl_fresh tokio-fresh "$FL_TT/release/tokio_truth"
    # The same server without the names of the functions that wake a task
    # (as a build that inlined them has none): its tasks are followed, why
    # they wait is not, and nothing says when one has left its thread. One
    # asleep is then told with nothing open, not as running since it last ran.
    if command -v nm >/dev/null && command -v objcopy >/dev/null; then
        nm "$FL_TT/release/tokio_truth" | awk '{ print $3 }' \
            | grep -E '13schedule_task|4task8Schedule8schedule|8Schedule9yield_now|6Driver4turn|15process_at_time' \
            | sort -u >"$WORK/fl_wakes.syms"
        objcopy --strip-symbols="$WORK/fl_wakes.syms" "$FL_TT/release/tokio_truth" "$WORK/tokio_nowake"
        if fl_run tokio-nowake "$WORK/tokio_nowake" sleep=sleep down=d; then
            grep -q 'why tasks wait not followed' "$WORK/fl_tokio-nowake.json" \
                && ok "tokio-nowake: tasks are followed, why they wait is not" \
                || bad "tokio-nowake: $(grep -m1 -o '"note":"[^"]*"' "$WORK/fl_tokio-nowake.json")"
            run_checker CHECK "$WORKLOADS/flight_check.py" "$WORK/fl_tokio-nowake.json" "$FL_ABOVE_MS" sleep=- down=-
            if [[ -n "$CHECK" ]]; then
                note "$CHECK"
                (( $(val records) >= 4 && $(val open_wrong) == 0 && $(val shrunk) == 0 )) \
                    && ok "tokio-nowake: a task asleep is told with nothing open, and no part it has not ($(val records) records)" \
                    || bad "tokio-nowake: $(val open_wrong) of $(val records) records told as in the middle of something, $(val shrunk) parts smaller later"
            fi
        fi
    else
        note "no nm or objcopy: tokio-nowake case skipped"
    fi
else
    bad "tokio: the test server did not build"
fi
