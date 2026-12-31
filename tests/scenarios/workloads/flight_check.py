#!/usr/bin/env python3
"""flight_check.py AGENT_JSON ABOVE_MS KIND=STATE[:WHY]...

The records of requests in flight (`call_in_flight`) of a `blame --json` run
against a server whose requests each do one thing for long, named by their
path: `/fl-KIND`. KIND=STATE:WHY says what a request of that kind is in the
middle of while it is in flight (`time.open`); WHY `-` for none known, and
STATE `-` for a request that is told with nothing open.
`/fl-short` requests end before ABOVE_MS and `/fl-stuck` ones never end.
A record that is not timed (`time` null) is one with nothing open.

Prints one line of key=value:

    requests       requests that ended with an in-flight record before
    kinds_missing  kinds given that had none in flight
    records        in-flight records of the kinds given
    open_wrong     of those, with another state or reason than given
    open_off_us    the most a wait's length differs from the request's age
                   (it began waiting as it began), or for a request that
                   runs, its CPU time from its age
    unseen_us      the most of an in-flight record that nothing accounts for
    under_above    in-flight records of requests younger than ABOVE_MS
    short          in-flight records of /fl-short requests
    shrunk         parts of a record smaller in a later record of its request
    unseen_over    in-flight records with more unaccounted than the end's
    sum_wrong      in-flight records whose time off a thread is not its parts:
                   before and after the handler, by why, unaccounted, and
                   the wait it is in
    sum_over       of the others, those whose parts are more than it (threads
                   at work for the request at the same time)
    no_end         requests in flight, not /fl-stuck, that have no end record
    ends           end records of a request beyond its first
    after_end      in-flight records of a request that began after it ended
    stuck          in-flight records of /fl-stuck requests
    stuck_ended    end records of /fl-stuck requests
    stuck_last_ms  the age of the oldest in its last record
"""
import collections
import json
import sys

PARTS = ["on_cpu_ns", "interrupts_ns", "runq_ns", "blocked_downstream_ns", "blocked_client_ns",
         "blocked_disk_ns", "blocked_memory_ns", "blocked_file_service_ns", "blocked_other_ns"]


def kind_of(record):
    path = (record.get("request") or "").split(" ")[-1]
    return path[len("/fl-"):] if path.startswith("/fl-") else None


WAITS = ("asleep", "off_thread", "handler_not_started")


def off_thread_sum(t):
    """How `off_thread_ns` of an in-flight record's `time` compares with its parts: -1, 0, 1."""
    opened = t.get("open") or {}
    parts = ((t.get("before_handler_ns") or 0) + (t.get("after_handler_ns") or 0)
             + sum((t.get("off_thread_by_why") or {}).values()) + t["not_seen_ns"]
             + (opened["ns"] if opened.get("state") in WAITS else 0))
    return (parts > t["off_thread_ns"]) - (parts < t["off_thread_ns"])


def times(record):
    """`time` of a record; nothing where it has none (null: not timed)."""
    return record.get("time") or {}


def shrunk(earlier, later):
    """Parts of `earlier` that are smaller in `later`."""
    a, b = times(earlier), times(later)
    n = sum(1 for part in PARTS if a.get(part, 0) > b.get(part, 0))
    why_a, why_b = a.get("off_thread_by_why") or {}, b.get("off_thread_by_why") or {}
    return n + sum(1 for name, ns in why_a.items() if ns > why_b.get(name, ns))


def main():
    above_ns = int(sys.argv[2]) * 1_000_000
    want = {}
    for arg in sys.argv[3:]:
        kind, _, opened = arg.partition("=")
        state, _, why = opened.partition(":")
        want[kind] = (None if state == "-" else state, None if why in ("", "-") else why)

    flights = collections.defaultdict(list)
    ends = collections.defaultdict(list)
    for line in open(sys.argv[1]):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not isinstance(r, dict) or r.get("type") not in ("call", "call_in_flight"):
            continue
        key = (r["kernel"]["req_id"], r["kernel"]["start_boot_ns"])
        (flights if r["type"] == "call_in_flight" else ends)[key].append(r)

    n = collections.Counter()
    seen_kinds = set()
    open_off = unseen = stuck_last = 0
    for key, records in flights.items():
        kind = kind_of(records[0])
        # As they were written: a later look is an older request.
        ages = [r["duration_ns"] for r in records]
        n["shrunk"] += sum(shrunk(a, b) for a, b in zip(records, records[1:]))
        n["after_end"] += sum(1 for a, b in zip(ages, ages[1:]) if b <= a)
        n["under_above"] += sum(1 for age in ages if age < above_ns)
        for r in records:
            if times(r):
                cmp = off_thread_sum(times(r))
                # More than it only with nothing left unaccounted.
                wrong = cmp < 0 or (cmp > 0 and times(r)["not_seen_ns"])
                n["sum_wrong" if wrong else "sum_over" if cmp else "sum_right"] += 1
        end = ends.get(key)
        if kind == "stuck":
            n["stuck"] += len(records)
            n["stuck_ended"] += len(end or [])
            stuck_last = max(stuck_last, ages[-1])
        elif not end:
            n["no_end"] += 1
        else:
            n["requests"] += 1
            n["ends"] += len(end) - 1
            n["shrunk"] += shrunk(records[-1], end[0])
            n["after_end"] += sum(1 for age in ages if age > end[0]["duration_ns"])
            floor = times(end[0]).get("not_seen_ns") or 0
            n["unseen_over"] += sum(
                1 for r in records if (times(r).get("not_seen_ns") or 0) > floor + 10_000)
        if kind == "short":
            n["short"] += len(records)
        if kind not in want:
            continue
        seen_kinds.add(kind)
        state, why = want[kind]
        for r in records:
            n["records"] += 1
            t = times(r)
            opened = t.get("open") or {}
            if opened.get("state") != state or opened.get("why") != why:
                n["open_wrong"] += 1
                continue
            if state is None:
                continue
            unseen = max(unseen, t.get("not_seen_ns") or 0)
            now = t["on_cpu_ns"] + t["interrupts_ns"] if state == "running" else opened["ns"]
            open_off = max(open_off, abs(r["duration_ns"] - now))

    names = ["requests", "records", "open_wrong", "under_above", "short", "shrunk",
             "unseen_over", "sum_wrong", "sum_over", "no_end", "ends", "after_end", "stuck",
             "stuck_ended"]
    print(" ".join(f"{name}={n[name]}" for name in names)
          + f" kinds_missing={len(set(want) - seen_kinds)}"
          + f" open_off_us={open_off // 1000} unseen_us={unseen // 1000}"
          + f" stuck_last_ms={stuck_last // 1_000_000}")


if __name__ == "__main__":
    main()
