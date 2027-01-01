# shellcheck shell=bash
# Section 2 of ../requests_acceptance.sh, which sources it.
echo
echo "[2] request counts against real servers"
mkdir -p "$WORK/www" && echo hello >"$WORK/www/index.html"
(cd "$WORK/www" && exec python3 -m http.server "$PORT" --bind 127.0.0.1) >"$WORK/py.log" 2>&1 &
PY_PID=$!
_TRACKED+=("$PY_PID")
sleep 0.7
start_agent "$WORK/py_slow.log" --pid "$PY_PID" && {
    for _ in $(seq 60); do
        python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/index.html').read()"
    done
    stop_agent
    stop_servers
    served=$(grep -c '"GET /index.html' "$WORK/py.log")
    seen=$(grep -c '^req .*line="GET /index.html"' "$WORK/py_slow.log")
    note "python http.server: served=$served seen=$seen"
    (( served == 60 && seen == served )) \
        && ok "python http.server: every request seen, with its method and path" \
        || bad "python http.server: served=$served seen=$seen"
}
if command -v nginx >/dev/null 2>&1; then
    cat >"$WORK/nginx.conf" <<EOF
daemon off; worker_processes 2; pid $WORK/nginx.pid; error_log $WORK/nginx.err;
events { worker_connections 256; }
http {
    access_log $WORK/nginx.access;
    client_body_temp_path $WORK/nb; proxy_temp_path $WORK/np; fastcgi_temp_path $WORK/nf;
    uwsgi_temp_path $WORK/nu; scgi_temp_path $WORK/ns;
    server { listen 127.0.0.1:$PORT; root $WORK/www; }
}
EOF
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    # No --pid: the workers are found because they listen, and followed by
    # thread because that is asked for (nginx is neither Go nor tokio).
    start_agent "$WORK/ng_slow.log" --threads-only && {
        load 8 "$DUR" 1000 /index.html,/missing
        stop_agent
        stop_servers
        served=$(wc -l <"$WORK/nginx.access")
        seen=$(grep -c '^req .*lport='"$PORT"' ' "$WORK/ng_slow.log")
        note "nginx: served=$served seen=$seen"
        (( served > 100 && seen == served )) \
            && ok "nginx: every request seen" \
            || bad "nginx: served=$served seen=$seen"
    }
    # What a browser behind a proxy sends and gets: kilobytes of cookies in
    # one read, a path with a long query, a compressed answer that nginx
    # writes chunked from five and more buffers in one writev, and methods of
    # WebDAV and of caches. Each of these once lost the connection's requests.
    yes 'the quick brown fox jumps over the lazy dog' | head -c 300000 >"$WORK/www/big.txt"
    sed -i 's|server {|gzip on; gzip_types text/plain; gzip_min_length 1; large_client_header_buffers 8 16k; &|' "$WORK/nginx.conf"
    : >"$WORK/nginx.access"
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    start_agent "$WORK/ng_gzip.log" --threads-only && {
        cookie="Cookie: $(head -c 12000 /dev/zero | tr '\0' c)"
        curl -s --compressed -H "$cookie" -o /dev/null "http://127.0.0.1:$PORT/big.txt?[1-150]"
        curl -s --compressed -o /dev/null "http://127.0.0.1:$PORT/index.html?q=$(head -c 6000 /dev/zero | tr '\0' q)&n=[1-50]"
        for m in PROPFIND PURGE REPORT MKCOL QUERY; do
            curl -s -X "$m" -o /dev/null "http://127.0.0.1:$PORT/index.html?[1-10]"
        done
        stop_agent
        stop_servers
        served=$(wc -l <"$WORK/nginx.access")
        seen=$(grep -c '^req .*lport='"$PORT"' ' "$WORK/ng_gzip.log")
        gz=$(grep -c '^req .*line="GET /big.txt"' "$WORK/ng_gzip.log")
        dav=$(grep -cE '^req .*line="(PROPFIND|PURGE|REPORT|MKCOL|QUERY) /index.html"' "$WORK/ng_gzip.log")
        note "nginx, compressed answers, large headers, other methods: served=$served seen=$seen compressed=$gz other_methods=$dav"
        (( served == 250 && seen == served && gz == 150 && dav == 50 )) \
            && ok "nginx: every request seen with compressed answers, 12 KB of cookies, a 6 KB query and WebDAV methods" \
            || bad "nginx: compressed answers, large headers, other methods: served=$served seen=$seen compressed=$gz other_methods=$dav"
        lost=$(grep '^kernel ' "$WORK/ng_gzip.log" | tail -1 | grep -o '[a-z0-9_]*=[0-9]* (!)' | tr '\n' ' ')
        [[ -z "$lost" ]] \
            && ok "nginx: nothing lost on those" \
            || bad "nginx: lost on those: $lost"
    }
    # HTTP/2 without TLS: nginx writes its frames with writev, several
    # buffers a call, and never one buffer of whole frames. Its direction of
    # a connection once never got in step, and the streams were left open.
    if nginx -V 2>&1 | grep -q http_v2_module && curl --version | grep -q HTTP2; then
        sed -i "s|server {|server { listen 127.0.0.1:$((PORT + 1)) http2; |" "$WORK/nginx.conf"
        spawn nginx -c "$WORK/nginx.conf"
        sleep 0.7
        start_agent "$WORK/ng_h2.log" --threads-only && {
            h2="http://127.0.0.1:$((PORT + 1))"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/index.html?[1-40]"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/big.txt?[1-20]"
            curl -s --http2-prior-knowledge -o /dev/null "$h2/missing?[1-10]"
            curl -s --http2-prior-knowledge -Z --parallel-max 10 -o /dev/null "$h2/big.txt?p=[1-30]"
            stop_agent
            stop_servers
            seen=$(grep -c '^req .*lport='"$((PORT + 1))"' ' "$WORK/ng_h2.log")
            aborted=$(kernel_counter "$WORK/ng_h2.log" req_aborted)
            note "nginx, HTTP/2: sent=100 seen=$seen aborted=$aborted"
            (( seen == 100 && aborted == 0 )) \
                && ok "nginx, HTTP/2 without TLS: every stream seen to its end" \
                || bad "nginx, HTTP/2 without TLS: sent=100 seen=$seen aborted=$aborted"
            expect_no_loss "nginx, HTTP/2" "$WORK/ng_h2.log" req_h2_lost req_stream_insert_failed
        }
    else
        note "nginx without HTTP/2, or curl without it; skipped"
    fi
    # Behind a load balancer that speaks the PROXY protocol, every connection
    # begins with a header that is not HTTP: a line (version 1) or a binary
    # block (version 2). The first request of each connection comes after
    # it, and where a connection carries one request, that is every request.
    sed -i "s|server {|server { listen 127.0.0.1:$((PORT + 2)) proxy_protocol; |" "$WORK/nginx.conf"
    spawn nginx -c "$WORK/nginx.conf"
    sleep 0.7
    start_agent "$WORK/ng_pp.log" --threads-only && {
        pp="http://127.0.0.1:$((PORT + 2))"
        for i in $(seq 40); do
            curl -s --haproxy-protocol -o /dev/null "$pp/index.html?v1=$i"
        done
        curl -s --haproxy-protocol -o /dev/null "$pp/index.html?kept=[1-20]"
        python3 - "$((PORT + 2))" <<'PY'
import socket, struct, sys
head = (b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack(">H", 12)
        + bytes([192, 0, 2, 10, 192, 0, 2, 20]) + struct.pack(">HH", 51234, 443))
for i in range(40):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    # Half of them with the header in a write of its own.
    if i % 2:
        s.sendall(head)
        s.sendall(b"GET /index.html?v2=%d HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n" % i)
    else:
        s.sendall(head + b"GET /index.html?v2=%d HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n" % i)
    while s.recv(65536):
        pass
    s.close()
PY
        stop_agent
        stop_servers
        seen=$(grep -c '^req .*lport='"$((PORT + 2))"' ' "$WORK/ng_pp.log")
        served=$(grep -c 'index.html?\(v1\|v2\|kept\)=' "$WORK/nginx.access")
        note "nginx behind the PROXY protocol: served=$served seen=$seen"
        (( served == 100 && seen == 100 )) \
            && ok "nginx behind the PROXY protocol (versions 1 and 2): the first request of every connection is seen" \
            || bad "nginx behind the PROXY protocol: served=$served seen=$seen"
        expect_no_loss "nginx, PROXY protocol" "$WORK/ng_pp.log" req_parse_desync req_response_unmatched
    }
else
    note "nginx not installed; skipped"
fi

# A run's windows add up to the run, and each says the same requests by
# service, by method and one by one: under a load that goes on past the end
# of the run, which ends between two windows (5 s of 2 s windows) and on one
# (4 s).
for run in 5 4; do
    start_server tpc "$PORT" "$WORK/win.bin"
    load 8 $((run + 12)) 200 /cpu?us=100,/sleep?us=500 &
    LOAD_JOB=$!
    sleep 0.5
    sudo -n "$BIN" --json --above 0 --interval 2 --duration "$run" --pid "$SERVER_PID" \
        >"$WORK/win$run.json" 2>"$WORK/win$run.err"
    kill -TERM "$LOAD_JOB" 2>/dev/null
    wait "$LOAD_JOB" 2>/dev/null
    stop_servers
    WIN=$(python3 "$WORKLOADS/windows_check.py" "$WORK/win$run.json" "$PORT")
    note "$WIN"
    wval() { echo "$WIN" | grep -oP "(?<= $1=)[0-9.]+"; }
    want_n=$(( (run + 1) / 2 ))
    [[ "$(wval same)" == 1 ]] && (( $(wval calls) > 1000 )) \
        && ok "a run of ${run}s: windows, total, methods, listed requests and the kernel side's count are the same requests ($(wval calls))" \
        || bad "a run of ${run}s: its figures are not of the same requests: $WIN"
    [[ "$(wval n)" == "$want_n" && "$(wval over_s)" == "$(wval total_over_s)" && "$(wval short)" == $((run % 2)) ]] \
        && ok "a run of ${run}s: $want_n windows that cover it, the last cut short only if the run ended inside it" \
        || bad "a run of ${run}s: windows do not cover it: $WIN"
done
