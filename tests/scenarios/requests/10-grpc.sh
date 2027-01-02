# shellcheck shell=bash
# Section 10 of ../requests_acceptance.sh, which sources it.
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

# A gRPC server whose handlers call a gRPC backend over one connection all
# of them share, short calls and long side by side: each call of the server
# has its one call of the backend, timed no shorter than the backend's
# handler ran and no longer than the server's own call took (a call given
# another's would be one or the other), as a request over HTTP/1 has.
#
# down_case NAME SERVER
down_case() {
    local name=$1 server=$2
    spawn "$server" "$BACKEND_PORT" "$WORK/d_$name.back"
    spawn env BACKEND="$BACKEND_PORT" "$server" "$PORT" "$WORK/d_$name.srv" 4
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    if ! start_agent "$WORK/d_$name.log" --pid "$SERVER_PID"; then
        stop_servers
        return
    fi
    "$WORK/grpc_client" "$PORT" 8 8 "$DUR" U "0,0,0,0,0,300;0,0,0,0,0,3000" >"$WORK/d_$name.cli"
    stop_agent
    stop_servers
    run_checker CHECK "$WORKLOADS/down_check.py" "$WORK/d_$name.srv" "$WORK/d_$name.back" "$WORK/d_$name.log"
    [[ -n "$CHECK" ]] || return
    note "$CHECK"
    (( $(val n) > 2000 && $(val n) * 100 >= $(val made) * 99 && $(val once) * 1000 >= $(val n) * 999 && $(val ok) * 1000 >= $(val once) * 999 )) \
        && ok "$name: each gRPC call has its one call of the backend, between the backend's time and its own ($(val ok) of $(val n))" \
        || bad "$name: $(val n) of $(val made) calls joined, $(val once) with one call of the backend, $(val ok) of them between the backend's time and the server's"
}

if [[ -n "${GO_CMD:=${GO:-$(command -v go || true)}}" ]] \
    && (cd "$SCN_DIR/../tools/grpc_go_truth" \
        && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_go" ./server \
        && GOTOOLCHAIN=local "$GO_CMD" build -trimpath -ldflags="-s -w" -o "$WORK/grpc_go_stripped" ./server \
        && GOTOOLCHAIN=local "$GO_CMD" build -o "$WORK/grpc_client" ./client) 2>"$WORK/grpc_build.log"; then
    grpc_case go "U,SS,CS,BI,T" "$GRPC_PARAMS" -- "$WORK/grpc_go"
    down_case go-down "$WORK/grpc_go"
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
    # so every one is listed.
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
    (( $(gval every) == 1 && $(gval calls) == $(gval total_calls) && $(gval slow) > 1000 )) \
        && ok "json: each of $(gval slow) slow calls is listed" \
        || bad "json: calls=$(gval calls) every=$(gval every) slow=$(gval slow) total_calls=$(gval total_calls)"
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
        # Every request writes a line through the blocking pool after its
        # call: the task that owns the shared connection is woken by requests
        # that have just waited for the disk, and the wait of another for its
        # answer is not theirs. (Taken in the order of the kinds, the disk
        # came first: one request in six was told it had waited for the disk
        # for most of its call.)
        spawn "$GT_TARGET/release/tonic_truth" "$BACKEND_PORT" "$WORK/audit.back"
        spawn env AUDIT_FILE="$WORK/audit.lines" "$GT_TARGET/release/tonic_truth" front "$PORT" "$BACKEND_PORT" "$WORK/audit.front" 4
        SERVER_PID="${_TRACKED[-1]}"
        sleep 0.5
        if start_agent "$WORK/audit.log" --pid "$SERVER_PID"; then
            HTTP_LOAD_TRACE=1 load 16 "$DUR" 0 "/a?d=2000"
            stop_agent
            stop_servers
            run_checker CHECK "$WORKLOADS/front_check.py" "$WORK/audit.front" "$WORK/audit.log"
            if [[ -n "$CHECK" ]]; then
                note "$CHECK"
                (( $(val a_n) > 500 )) && ge "$(val a_down_pct)" 85 \
                    && ok "tokio-front-audit: a call is a wait for its answer beside writes to the disk ($(val a_down_pct)% of $(val a_call_us)us, $(val a_n) requests)" \
                    || bad "tokio-front-audit: waker_down $(val a_down_pct)% of the calls' $(val a_call_us)us, $(val a_n) requests (wanted 85%)"
                (( $(val a_n) > 500 && $(val a_disk_over) * 50 <= $(val a_n) )) \
                    && ok "tokio-front-audit: the disk is what its own write waited for ($(val a_disk_over) of $(val a_n) over the write's $(val a_audit_us)us)" \
                    || bad "tokio-front-audit: $(val a_disk_over) of $(val a_n) requests were told they waited for the disk more than their write took ($(val a_audit_us)us)"
            fi
        fi
        # Whose call a stream of the shared connection is: each request has
        # its one call, timed no shorter than its own backend took and no
        # longer than its own front's call, with short and long calls side
        # by side, over two connections to two backends (/c2), made through
        # hyper alone (/h), and ended by a status alone, whose answer tonic
        # lets go unread.
        #
        # own_case NAME QUERY [AGENT OPTION...]: BACKEND_CA in the
        # environment has the front call over TLS.
        own_case() {
            local name=$1 query=$2
            shift 2
            spawn "$GT_TARGET/release/tonic_truth" "$BACKEND_PORT" "$WORK/$name.back"
            spawn env -u BACKEND_CA "$GT_TARGET/release/tonic_truth" "$(( BACKEND_PORT + 1 ))" "$WORK/$name.back2"
            spawn env BACKEND2="$(( BACKEND_PORT + 1 ))" "$GT_TARGET/release/tonic_truth" front "$PORT" "$BACKEND_PORT" "$WORK/$name.front" 4
            SERVER_PID="${_TRACKED[-1]}"
            sleep 0.5
            if ! start_agent "$WORK/$name.log" --pid "$SERVER_PID" "$@"; then
                stop_servers
                return
            fi
            HTTP_LOAD_TRACE=1 load 64 "$DUR" 0 "$query"
            stop_agent
            stop_servers
            grep -q "^blame: pid $SERVER_PID: .*HTTP/2 client streams followed" "$WORK/$name.log" \
                && ok "$name: says it follows HTTP/2 client streams" \
                || bad "$name: $(grep '^blame: pid' "$WORK/$name.log")"
            run_checker CHECK "$WORKLOADS/front_check.py" "$WORK/$name.front" "$WORK/$name.log" "$WORK/$name.back" "$WORK/$name.back2"
            [[ -n "$CHECK" ]] || return
            note "$CHECK"
            (( $(val own_n) > 2000 && $(val own_once) == $(val own_n) && $(val own_ok) * 1000 >= $(val own_once) * 999 )) \
                && ok "$name: each request has its one call, its wait between its own backend's time and its own front's ($(val own_ok) of $(val own_n))" \
                || bad "$name: $(val own_once) of $(val own_n) requests with one call, $(val own_ok) of them between the backend's time and the front's"
        }
        down_case tonic-down "$GT_TARGET/release/tonic_truth"
        own_case tonic-own-calls "/c?d=300,/c2?d=3000,/h?d=300,/c?d=3000,/h?d=3000"
        own_case tonic-own-status-only "/c?d=300&code=5,/c?d=3000&code=5,/h?d=300&code=5"
        if [[ -n "$HAVE_TLS" ]]; then
            TLS_CERT="$WORK/tls.crt" TLS_KEY="$WORK/tls.key" BACKEND_CA="$WORK/tls.crt" \
                own_case tonic-own-calls-tls "/c?d=300,/c?d=3000,/c?d=300&code=5" --tls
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
        bad "tonic: the test server did not build (it needs its crates: network on the first build): $(tail -2 "$WORK/grpc_build.log")"
    fi
else
    if [[ -n "$GO_CMD" ]]; then
        bad "grpc: the test servers did not build (they need grpc-go: network on the first build): $(tail -2 "$WORK/grpc_build.log")"
    else
        note "the gRPC servers need a Go toolchain (set GO or put go on PATH); skipped"
    fi
fi
