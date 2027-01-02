# shellcheck shell=bash
# Section 4 of ../requests_acceptance.sh, which sources it.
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

# A HEAD among the requests that could not be queued: where its response ends
# is not known, so the connection is given up rather than guessed at.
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
# What reads the output falls behind: it takes nothing for a second, every
# three, with every call listed. The agent goes on emptying the kernel's
# buffer meanwhile, and no call is lost to it.
{
    start_server tpc "$PORT" "$WORK/sr.bin"
    { sudo -n "$BIN" --json --above 0 --interval 0 --pid "$SERVER_PID" 2>&1 \
        | python3 "$WORKLOADS/stalled_reader.py" 1 3 \
        | python3 -u "$WORKLOADS/blame_kv.py" >"$WORK/sr.log"; } &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q 'blame: attached' "$WORK/sr.log" 2>/dev/null && break
        sleep 0.1
    done
    load 16 8 1500 "/n?size=200&cpu=50"
    stop_agent
    stop_servers
    sr_calls=$(grep -c '^req ' "$WORK/sr.log")
    sr_full=$(kernel_counter "$WORK/sr.log" ringbuf_full)
    sr_done=$(kernel_counter "$WORK/sr.log" req_finished)
    [[ "$sr_full" == 0 ]] && (( sr_calls > 30000 && sr_calls == sr_done )) \
        && ok "a reader of the output that stalls loses no call ($sr_calls listed of $sr_done, ringbuf_full=0)" \
        || bad "a stalled reader: $sr_calls calls listed of ${sr_done:-none} finished, ringbuf_full=${sr_full:-none}"
}
# What the output is written to takes no more (a full disk: /dev/full says
# so at every write): the run says why, on the standard error, and ends as
# failed, by itself. Once it dropped every record without a word and ended
# well when it was stopped.
if [[ -c /dev/full ]]; then
    start_server tpc "$PORT" "$WORK/of.bin"
    sudo -n sh -c "exec '$BIN' --json --above 0 --interval 0 --pid $SERVER_PID >/dev/full 2>'$WORK/of.err'" &
    of_job=$!
    for _ in $(seq 200); do
        kill -0 "$of_job" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$of_job" 2>/dev/null; then
        for pid in $(live_agents); do sudo -n kill -INT "$pid" 2>/dev/null; done
        wait "$of_job"
        bad "an output that takes no more: the run went on until it was stopped, and ended $?: $(head -c 200 "$WORK/of.err")"
    else
        wait "$of_job"
        of_status=$?
        (( of_status != 0 )) && grep -q 'writing the output failed: No space left' "$WORK/of.err" \
            && ok "an output that takes no more ends the run as failed, and says why" \
            || bad "an output that takes no more: ended $of_status saying: $(head -c 200 "$WORK/of.err")"
    fi
    stop_servers
else
    note "no /dev/full here: the failing output case skipped"
fi
