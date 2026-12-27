# shellcheck shell=bash
# Section 8 of ../requests_acceptance.sh, which sources it.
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
