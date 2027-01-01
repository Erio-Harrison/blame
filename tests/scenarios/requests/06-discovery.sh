# shellcheck shell=bash
# Section 6 of ../requests_acceptance.sh, which sources it.
echo
echo "[6] servers are found without being named"
# A server that is neither Go nor tokio (one thread per connection, in C):
# found, said not to be followed, and none of its requests reported; with
# --threads-only it is followed by thread, listening before the agent or
# started after it.
start_server tpc "$PORT" "$WORK/d_before.bin"
BEFORE_PID=$SERVER_PID
start_agent "$WORK/d_none.log" && {
    start_server tpc $((PORT + 1)) "$WORK/d_after.bin"
    AFTER_PID=$SERVER_PID
    load 2 2 1000 "/n?size=200&cpu=200" &
    LOAD_JOB=$!
    "$WORK/http_load" $((PORT + 1)) 2 2 1000 "/n?size=200&cpu=200" >/dev/null 2>&1
    wait "$LOAD_JOB"
    stop_agent
    stop_servers
    seen=$(grep -c "^req " "$WORK/d_none.log")
    grep -q "not followed, neither Go nor tokio: pid .*\\b$BEFORE_PID\\b" "$WORK/d_none.log" \
        && grep -q "not followed, neither Go nor tokio: pid .*\\b$AFTER_PID\\b" "$WORK/d_none.log" \
        && (( seen == 0 )) \
        && ok "a server that is neither Go nor tokio is said not to be followed, listening before or started later, and none of its requests is reported" \
        || bad "neither Go nor tokio: $seen requests reported; said: $(grep 'not followed' "$WORK/d_none.log" | tr '\n' ' ')"
}
start_server tpc "$PORT" "$WORK/d_before.bin"
BEFORE_PID=$SERVER_PID
start_agent "$WORK/d.log" --threads-only && {
    start_server tpc $((PORT + 1)) "$WORK/d_after.bin"
    AFTER_PID=$SERVER_PID
    load 2 2 1000 "/n?size=200&cpu=200" &
    LOAD_JOB=$!
    "$WORK/http_load" $((PORT + 1)) 2 2 1000 "/n?size=200&cpu=200" >/dev/null 2>&1
    wait "$LOAD_JOB"
    stop_agent
    stop_servers
    before=$(grep -c "^req .* pid=$BEFORE_PID " "$WORK/d.log")
    after=$(grep -c "^req .* pid=$AFTER_PID " "$WORK/d.log")
    note "requests: listening before the agent started=$before, started afterwards=$after"
    (( before > 100 )) && ok "with --threads-only, a server already listening is traced" || bad "before=$before"
    (( after > 100 )) && ok "with --threads-only, a server started later is traced once it was looked at" || bad "after=$after"
}
# A Go server: followed without being named, listening before the agent or
# started after it, by goroutine.
D_GO="${GO:-$(command -v go || true)}"
if [[ -n "$D_GO" ]] && (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$D_GO" build -o "$WORK/d_go_truth" .) 2>"$WORK/d_go_build.log"; then
    spawn "$WORK/d_go_truth" "$PORT" "$WORK/d_go_before.bin" -p 2
    BEFORE_PID="${_TRACKED[-1]}"
    sleep 0.5
    start_agent "$WORK/d_go.log" && {
        spawn "$WORK/d_go_truth" $((PORT + 1)) "$WORK/d_go_after.bin" -p 2
        AFTER_PID="${_TRACKED[-1]}"
        sleep 0.5
        load 2 2 1000 "/n?size=200&cpu=200" &
        LOAD_JOB=$!
        "$WORK/http_load" $((PORT + 1)) 2 2 1000 "/n?size=200&cpu=200" >/dev/null 2>&1
        wait "$LOAD_JOB"
        stop_agent
        stop_servers
        before=$(grep -c "^req .* pid=$BEFORE_PID .* unit_kind=3 " "$WORK/d_go.log")
        after=$(grep -c "^req .* pid=$AFTER_PID .* unit_kind=3 " "$WORK/d_go.log")
        after_all=$(grep -c "^req .* pid=$AFTER_PID " "$WORK/d_go.log")
        note "requests by goroutine: listening before the agent started=$before, started afterwards=$after of $after_all"
        (( before > 100 )) && ok "a Go server already listening is followed by goroutine" || bad "go before=$before"
        (( after > 100 && after == after_all )) \
            && ok "a Go server started later is followed by goroutine from the first request reported ($after)" \
            || bad "go started later: $after of $after_all requests by goroutine"
    }
else
    bad "discovery: the Go test server did not build: $(tail -1 "$WORK/d_go_build.log" 2>/dev/null)"
fi
