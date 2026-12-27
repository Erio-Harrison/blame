# shellcheck shell=bash
# Section 11 of ../requests_acceptance.sh, which sources it.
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
    # The stack of a place (--where) is whole through the task's poll, which
    # has a return probe: where it returns to is named, not the address the
    # kernel put there for the probe.
    spawn "$SP_TT/release/tokio_truth" "$PORT" "$WORK/st_tokio.bin" -p 2
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if start_agent "$WORK/st_tokio.log" --pid "$SERVER_PID" --where; then
        load 4 "$DUR" 2000 "/w?sleep=2000&size=200"
        stop_agent
        stop_servers
        read -r n frames gaps <<<"$(python3 - "$WORKLOADS" "$WORK/st_tokio.log" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import http_check
reqs = [r for r in http_check.load_kernel(sys.argv[2]) if r["stack_frames"] > 0]
print(len(reqs), sum(r["stack_frames"] for r in reqs), sum(r["stack_gaps"] for r in reqs))
PY
)"
        (( n > 100 && frames > n && gaps == 0 )) \
            && ok "tokio-stack: every frame up to the outermost named one has a name ($frames frames of $n requests)" \
            || bad "tokio-stack: $gaps of $frames frames of $n requests are an address between named ones"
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
