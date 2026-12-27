# shellcheck shell=bash
# Section 14 of ../requests_acceptance.sh, which sources it.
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
