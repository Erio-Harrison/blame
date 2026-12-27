# shellcheck shell=bash
# Section 6 of ../requests_acceptance.sh, which sources it.
echo
echo "[6] servers are found without being named"
start_server tpc "$PORT" "$WORK/d_before.bin"
BEFORE_PID=$SERVER_PID
start_agent "$WORK/d.log" && {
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
    (( before > 100 )) && ok "a server already listening is traced" || bad "before=$before"
    (( after > 100 )) && ok "a server started later is traced from its first accept" || bad "after=$after"
}
