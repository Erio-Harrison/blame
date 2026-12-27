# shellcheck shell=bash
# Section 1 of ../requests_acceptance.sh, which sources it.
echo
echo "[1] request boundaries against the server's own log"
for mode in tpc epoll pool; do
    scenarios="keepalive bigbody chunked slow head close abort down"
    # The pool server answers neither 100-continue nor pipelined requests.
    [[ "$mode" != pool ]] && scenarios="$scenarios expect100 pipeline"
    start_server tpc "$BACKEND_PORT" "$WORK/be.bin"
    start_server "$mode" "$PORT" "$WORK/b_$mode.bin" -b "$BACKEND_PORT"
    start_agent "$WORK/b_$mode.log" --pid "$SERVER_PID" || continue
    for scenario in $scenarios; do client "$scenario" 200 4; done
    stop_agent
    stop_servers
    check "$WORK/b_$mode.bin" "$WORK/b_$mode.log"
    expect_boundaries "$mode"
    # Slow clients, split bodies and 100-continue all leave the server waiting
    # for the rest of a request; only this server logs each such wait.
    [[ "$mode" == tpc ]] && expect_client_waits "$mode" 100
    expect_no_loss "$mode" "$WORK/b_$mode.log" req_parse_desync req_queue_full \
        req_response_unmatched req_insert_failed req_conn_insert_failed ringbuf_full
    # Method and path are kept; the query string, which can carry secrets, is not.
    grep -q '^req .*line="GET /k"' "$WORK/b_$mode.log" \
        && ! grep -q '^req .*line="[^"]*?' "$WORK/b_$mode.log" \
        && ok "$mode: requests carry their method and path, without the query string" \
        || bad "$mode: request lines are missing or carry a query string"
    # The abort scenario closes connections mid-request; nothing else may.
    aborted=$(kernel_counter "$WORK/b_$mode.log" req_aborted)
    in_flight=$(kernel_counter "$WORK/b_$mode.log" in_flight)
    note "aborted=$aborted in_flight=$in_flight"
    (( aborted > 0 && aborted <= 200 && in_flight == 0 )) \
        && ok "$mode: requests cut off by the client are counted as aborted, none left over" \
        || bad "$mode: aborted=$aborted in_flight=$in_flight"
done
