# shellcheck shell=bash
# Section 14 of ../requests_acceptance.sh, which sources it.
echo
echo "[14] requests over TLS, read from OpenSSL's calls (--tls)"
# A Python HTTPS server whose handler only sleeps 20 ms, already busy when the
# agent attaches. Each sleep must be seen as one from the first requests on:
# a TLS probe that starts requests before the scheduler hook is on takes
# their whole time for time on a CPU.
if ! command -v openssl >/dev/null; then
    note "no openssl to make a certificate; skipped"
elif ! openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
        -days 1 -subj /CN=localhost >/dev/null 2>&1; then
    bad "tls: could not make a certificate"
else
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    spawn python3 "$WORKLOADS/tls_http.py" load "$PORT" "$LATE_SECS" 8
    sleep 2
    sudo -n "$BIN" --json --tls --above 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls.json" 2>"$WORK/tls.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls.json" 2>/dev/null && break
        sleep 0.1
    done
    sleep "$DUR"
    stop_agent
    stop_servers
    run_checker TLS "$WORKLOADS/tls_check.py" "$WORK/tls.json"
    tv() { echo "$TLS " | grep -oP "(?<=\b$1=)[0-9]+"; }
    note "$TLS"
    grep -q '"note":"[^"]*TLS read from OpenSSL' "$WORK/tls.json" \
        && ok "tls: the process's libssl is followed" \
        || bad "tls: no TLS note for the server: $(grep '"type":"process"' "$WORK/tls.json" | head -1)"
    (( $(tv calls) > 100 && $(tv tls) == $(tv calls) )) \
        && ok "tls: requests read and flagged as over TLS ($(tv calls))" \
        || bad "tls: $(tv calls) requests, $(tv tls) flagged as over TLS"
    (( $(tv early) > 20 && $(tv asleep_short) == 0 )) \
        && ok "tls: every handler's sleep seen as such, from the first second on ($(tv early) in it)" \
        || bad "tls: $(tv asleep_short) requests with their sleep not seen, $(tv early) in the first second"
    (( $(tv lost) == 0 )) \
        && ok "tls: nothing lost" \
        || bad "tls: lost: $(grep -o '"lost":{[^}]*}' "$WORK/tls.json" | tail -1)"

    # Connections opened while the agent attaches: one request each, so some
    # begin in every stretch of it. One whose handshake went by before all
    # the programs were on is not one seen from its start: its bytes must not
    # be read as if they were (ciphertext taken for a message is a desync).
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    spawn python3 "$WORKLOADS/tls_http.py" load "$PORT" "$LATE_SECS" 8 1
    sleep 2
    sudo -n "$BIN" --json --tls --above 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls_churn.json" 2>"$WORK/tls_churn.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls_churn.json" 2>/dev/null && break
        sleep 0.1
    done
    sleep "$DUR"
    stop_agent
    stop_servers
    calls=$(grep -c '"type":"call"' "$WORK/tls_churn.json")
    lost=$(grep -o '"lost":{[^}]*}' "$WORK/tls_churn.json" | tail -1)
    (( calls > 100 )) && [[ "${lost:-\"lost\":{\}}" == '"lost":{}' ]] \
        && ok "tls: connections opened while the agent attaches lose nothing ($calls requests, one a connection)" \
        || bad "tls: connections opened while the agent attaches: $calls requests, $lost"

    # Without --tls nothing over TLS is read, and that is not silent: each
    # connection that began with a handshake is counted as unread. (Python's
    # OpenSSL sets the socket up for kernel TLS here, puts no keys in: not
    # taken up by the kernel, still unread.)
    spawn python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key"
    tls_server=${_TRACKED[-1]}
    sleep 0.5
    sudo -n "$BIN" --json --above 0 --interval 0 --pid "$tls_server" \
        >"$WORK/tls-off.json" 2>"$WORK/tls-off.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"process"' "$WORK/tls-off.json" 2>/dev/null && break
        sleep 0.1
    done
    opened=$(python3 "$WORKLOADS/tls_http.py" load "$PORT" 2 4 | grep -oP '(?<=connections=)[0-9]+')
    sleep 0.5
    stop_agent
    stop_servers
    unread=$(grep '"scope":"total"' "$WORK/tls-off.json" | grep -oP '(?<="tls_unread":)[0-9]+' | tail -1)
    calls=$(grep -c '"type":"call"' "$WORK/tls-off.json")
    isnum "$opened" && (( opened > 4 && ${unread:-0} == opened && calls == 0 )) \
        && ok "tls: without --tls, every connection over TLS is counted as unread ($unread of $opened), no request made up" \
        || bad "tls: without --tls: tls_unread=${unread:-none} of ${opened:-?} connections, $calls requests"

    # Kernel TLS: from the handshake on, the socket calls carry plaintext,
    # each direction once its keys are in, and the handshake's Finished and
    # session ticket pass through them as records of their own. Every request
    # must be read from them, the first of each connection too, without --tls.
    tls_rx() { grep -oP '(?<=^TlsRxSw)\s+[0-9]+' /proc/net/tls_stat 2>/dev/null | tr -d ' \t'; }
    # Why a reading of the counter is missing, for the note when it is.
    tls_stat_state() {
        if [[ ! -e /proc/net/tls_stat ]]; then echo "/proc/net/tls_stat absent"
        elif [[ ! -r /proc/net/tls_stat ]]; then echo "/proc/net/tls_stat unreadable"
        else echo "TlsRxSw line: '$(grep '^TlsRxSw' /proc/net/tls_stat 2>&1 | tr -s ' \t' ' ')'"; fi
    }
    tls_mod="tls module loaded before"
    if [[ ! -r /proc/net/tls_stat ]]; then
        tls_mod="modprobe tls: $(sudo -n modprobe tls 2>&1; echo "exit $?")"
    fi
    if [[ ! -r /proc/net/tls_stat ]]; then
        note "tls: no kernel TLS ($tls_mod; $(tls_stat_state)); kernel TLS case skipped"
    else
        # As spawn, but its errors kept for the note below.
        KTLS=1 python3 "$WORKLOADS/tls_http.py" server "$PORT" "$WORK/tls.crt" "$WORK/tls.key" \
            >/dev/null 2>"$WORK/ktls_server.err" &
        _TRACKED+=("$!")
        tls_server=${_TRACKED[-1]}
        sleep 0.5
        sudo -n "$BIN" --json --above 0 --interval 0 --pid "$tls_server" \
            >"$WORK/ktls.json" 2>"$WORK/ktls.err" &
        AGENT_JOB=$!
        for _ in $(seq 100); do
            grep -q '"type":"process"' "$WORK/ktls.json" 2>/dev/null && break
            sleep 0.1
        done
        rx0=$(tls_rx)
        isnum "$rx0" || rx0_state=$(tls_stat_state)
        out=$(python3 "$WORKLOADS/tls_http.py" load "$PORT" 2 4)
        rx1=$(tls_rx)
        isnum "$rx1" || rx1_state=$(tls_stat_state)
        sleep 0.5
        stop_agent
        stop_servers
        opened=$(echo "$out" | grep -oP '(?<=connections=)[0-9]+')
        answered=$(echo "$out" | grep -oP '(?<=requests=)[0-9]+')
        calls=$(grep -c '"type":"call"' "$WORK/ktls.json")
        lost=$(grep '"scope":"total"' "$WORK/ktls.json" | grep -o '"lost":{[^}]*}' | tail -1)
        if ! isnum "$rx0" || ! isnum "$rx1" || (( rx1 - rx0 < opened )); then
            note "tls: the kernel took up ${rx1:-?}-${rx0:-?} of ${opened:-?} connections ($tls_mod; before: ${rx0_state:-read}; after: ${rx1_state:-read}; server: $(tail -c 300 "$WORK/ktls_server.err" 2>/dev/null | tr '\n' ' ')); kernel TLS case skipped"
        else
            isnum "$answered" && (( opened > 4 && calls == answered )) && [[ $lost == '"lost":{}' ]] \
                && ok "tls: over kernel TLS every request is read from the socket calls ($calls of $answered, $opened connections), nothing lost" \
                || bad "tls: over kernel TLS $calls of ${answered:-?} requests seen (${opened:-?} connections), $lost"
        fi
    fi
fi

# Go's HTTP/2 over TLS, read from crypto/tls, with many connections that come
# and go: 8 clients, each 40 streams at once on a connection of its own, again
# and again. The goroutine that reads a connection opens its streams while the
# handlers' end others, on other CPUs.
#
# h2_tls_churn CASE SECS SERVER...: the agent's last record of its health in
# $WORK/h2c_CASE.health, as `key=value`s (h2_tls_val).
h2_tls_churn() {
    local name=$1 secs=$2 n i stop
    shift 2
    local urls=()
    for i in $(seq 40); do
        urls+=("https://127.0.0.1:$PORT/w$((i % 5))?size=$((500 + i * 100))&cpu=$((i % 3 * 300))" -o /dev/null)
    done
    TLS_CERT="$WORK/tls.crt" TLS_KEY="$WORK/tls.key" spawn "$@" "$PORT" "$WORK/h2c_$name.txt" -p 8 -h2 1
    SERVER_PID="${_TRACKED[-1]}"
    sleep 0.5
    sudo -n "$BIN" --json --tls --above 100000 --interval 0 --pid "$SERVER_PID" \
        >"$WORK/h2c_$name.json" 2>"$WORK/h2c_$name.err" &
    AGENT_JOB=$!
    for _ in $(seq 100); do
        grep -q '"type":"start"' "$WORK/h2c_$name.json" 2>/dev/null && break
        sleep 0.1
    done
    stop=$(( $(date +%s) + secs ))
    local clients=()
    for n in $(seq 8); do
        ( while (( $(date +%s) < stop )); do
              curl -sk --http2 --parallel --parallel-max 40 "${urls[@]}"
          done ) &
        clients+=("$!")
    done
    wait "${clients[@]}"
    # Every connection is closed; what is in flight now stays so.
    sleep 2
    stop_agent
    stop_servers
    grep '"type":"health"' "$WORK/h2c_$name.json" | grep '"scope":"total"' | tail -1 | python3 -c '
import json, sys
r = json.loads(sys.stdin.readline() or "{}")
q, c = r.get("requests", {}), r.get("counters", {})
print(" ".join(f"{k}={v}" for k, v in list(q.items()) + [(k, c.get(k, -1)) for k in ("req_h2_lost", "grpc_handoff_unmatched", "tls_unread")]))
' >"$WORK/h2c_$name.health"
    note "$name: $(cat "$WORK/h2c_$name.health")"
}
h2_tls_val() { grep -oP "(?<=\b$2=)-?[0-9]+" "$WORK/h2c_$1.health"; }

H2T_GO="${GO:-$(command -v go || true)}"
if [[ -z "$H2T_GO" ]] || ! curl -V 2>/dev/null | grep -qw HTTP2 || [[ ! -s "$WORK/tls.crt" ]]; then
    note "no Go toolchain, no curl with HTTP/2 or no certificate: Go HTTP/2 over TLS cases skipped"
elif ! (cd "$SCN_DIR/../tools/go_truth" && GOTOOLCHAIN=local "$H2T_GO" build -o "$WORK/go_truth" .); then
    bad "go-h2-tls: the test server did not build"
else
    # Once its connections are closed, no request is left in flight: the
    # count of a connection's open streams, kept from two CPUs, came to
    # nothing with streams left, and the close then gave up on none of them.
    h2_tls_churn go-h2-tls-churn 45 "$WORK/go_truth"
    (( $(h2_tls_val go-h2-tls-churn started) > 20000 && $(h2_tls_val go-h2-tls-churn in_flight) == 0 \
       && $(h2_tls_val go-h2-tls-churn req_h2_lost) == 0 )) \
        && ok "go-h2-tls-churn: no request left in flight once its connection is closed ($(h2_tls_val go-h2-tls-churn started) requests)" \
        || bad "go-h2-tls-churn: $(cat "$WORK/h2c_go-h2-tls-churn.health")"

    # On a kernel that preempts its own code (preempt=full here; lazy, and
    # full, are what newer ones boot with), with the server's threads all on
    # one CPU: a TLS library's probe is taken off the CPU in the middle of
    # parsing, and the next thread there parses too. Each has scratch of its
    # own; sharing one, requests were lost and streams' frames mixed up.
    H2T_KNOB=/sys/kernel/debug/sched/preempt
    H2T_WAS=$(sudo -n cat "$H2T_KNOB" 2>/dev/null | grep -oP '(?<=\()[a-z]+(?=\))')
    if [[ -z "$H2T_WAS" ]] || ! sudo -n grep -qw full "$H2T_KNOB" || ! command -v taskset >/dev/null; then
        note "the kernel's preemption cannot be set here: preempted TLS probe case skipped"
    else
        echo full | sudo -n tee "$H2T_KNOB" >/dev/null
        h2_tls_churn go-h2-tls-preempt 20 taskset -c "$((NCPU - 1))" "$WORK/go_truth"
        echo "$H2T_WAS" | sudo -n tee "$H2T_KNOB" >/dev/null
        (( $(h2_tls_val go-h2-tls-preempt started) > 5000 && $(h2_tls_val go-h2-tls-preempt req_h2_lost) == 0 \
           && $(h2_tls_val go-h2-tls-preempt grpc_handoff_unmatched) == 0 && $(h2_tls_val go-h2-tls-preempt tls_unread) == 0 )) \
            && ok "go-h2-tls-preempt: probes preempted in the middle lose no request and mix up no stream ($(h2_tls_val go-h2-tls-preempt started) requests)" \
            || bad "go-h2-tls-preempt: $(cat "$WORK/h2c_go-h2-tls-preempt.health")"
        # A close is seen whatever its thread cut into: with the hook where a
        # program is taken off the CPU, the kernel skipped the closes that came
        # while one was, and the requests open on those stayed in flight.
        (( $(h2_tls_val go-h2-tls-preempt in_flight) == 0 )) \
            && ok "go-h2-tls-preempt: no request left in flight once its connection is closed" \
            || bad "go-h2-tls-preempt: $(h2_tls_val go-h2-tls-preempt in_flight) requests left in flight"
    fi
fi
