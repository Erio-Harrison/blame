#!/usr/bin/env python3
"""calls_check.py AGENT_LOG MIN_US: of the requests the agent saw that took at
least MIN_US, how many it gave a downstream call (`downstream.calls`), and the
wait it put down to one (waker_down). For servers whose long requests make no
call of their own: `long` requests, `long_with_calls`, `long_down_us`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import http_check  # noqa: E402


def main():
    reqs = http_check.load_kernel(sys.argv[1])
    floor = int(sys.argv[2]) * 1000
    long = [r for r in reqs if r["end_ns"] - r["start_ns"] >= floor]
    print(f"requests={len(reqs)} long={len(long)}"
          f" long_with_calls={sum(1 for r in long if r.get('down_calls', 0) > 0)}"
          f" long_down_us={sum(r.get('parked_waker_down_ns', 0) for r in long) // 1000}")


if __name__ == "__main__":
    main()
