# shellcheck shell=bash
# Section 9 of ../requests_acceptance.sh, which sources it.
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
