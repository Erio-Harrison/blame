#!/usr/bin/env python3
"""slow_reader_check.py AGENT_LOG PORT PAUSE_US BACKEND_US

The requests of http_slow_reader.py as `blame` told them: each called a
backend that took BACKEND_US, then wrote a response its client did not read
for PAUSE_US. Prints one line of key=value:

    requests     requests to PORT
    client_ok    of those, with a wait for the client (client) of no less
                 than the pause less what came before the write, and no
                 more than the request took
    down_ok      with a wait for the backend (downstream) of no less than
                 the backend took and no more than a millisecond over
    client_us    the median wait for the client
    down_us      the median wait for the backend
    else_us      the most, over all requests, put under the socket waits
                 that are neither (network, late)
"""
import statistics
import sys

import http_check


def main():
    log, port, pause, backend = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    reqs = [r for r in http_check.load_kernel(log) if r["lport"] == port]
    client = [r["parked_client_ns"] // 1000 for r in reqs]
    down = [r["parked_downstream_ns"] // 1000 for r in reqs]
    took = [(r["end_ns"] - r["start_ns"]) // 1000 for r in reqs]
    # Before the write: the backend's time and the handler's own, a millisecond at most.
    client_ok = sum(pause - backend - 1000 <= c <= t for c, t in zip(client, took))
    down_ok = sum(backend <= d <= backend + 1000 for d in down)
    other = max((r["parked_network_ns"] + r["parked_late_ns"] for r in reqs), default=0) // 1000
    print(f"requests={len(reqs)} client_ok={client_ok} down_ok={down_ok} "
          f"client_us={int(statistics.median(client)) if client else 0} "
          f"down_us={int(statistics.median(down)) if down else 0} else_us={other}")


if __name__ == "__main__":
    main()
