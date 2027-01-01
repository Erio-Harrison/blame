#!/usr/bin/env python3
"""`blame --json` as `key=value` lines, for the checks of the scenario scripts.

    sudo blame --json ... 2>&1 | blame_kv.py > LOG

Reads records from stdin as they come and writes, flushing each line:

    blame: attached                 for the `start` record
    blame: pid N: NOTE              for a `process` record with a note
    req key=value ... line="..." path=... trace=...
                                    for a `call` record; times in ns, start
                                    and end on CLOCK_BOOTTIME
    method key=value ... service=S path=P
                                    for a `method` record of the whole run;
                                    time figures are means over `timed`
    process_cpu pid=N key=value ... for a `process_cpu` record
    kernel key=value ...            for a `health` record: every counter, a
                                    loss that is not zero marked ` (!)`, and
                                    in_flight

Anything that is not a JSON record (warnings, errors) is passed on as it is.
"""
import json
import sys

# Names of `time.off_thread_by_why` as the scripts know them.
PARKED = ["runnable", "channel", "sync", "sleep", "network", "gc", "other", "task",
          "blocking", "waker_cpu", "late", "waker_gc", "waker_disk", "waker_down",
          "waker_sleep", "waker_client", "client", "downstream"]


def text(value):
    """Text from the wire as one field: no spaces, quotes or control bytes."""
    if value is None:
        return "-"
    return "".join("?" if c == " " or c == '"' or ord(c) < 32 or ord(c) == 127 else c
                   for c in value) or "-"


def req(r):
    k = r["kernel"]
    t = r.get("time") or {}
    s = r.get("spawned") or {}
    d = r.get("downstream") or {}
    why = t.get("off_thread_by_why") or {}
    resp = r.get("response") or {}
    status = r.get("grpc_status")
    fields = [
        ("id", k["req_id"]), ("start_ns", k["start_boot_ns"]), ("end_ns", k["end_boot_ns"]),
        ("ready_ns", k["ready_boot_ns"]), ("pid", r["pid"]), ("tid", k["tid"]),
        ("last_tid", k["last_tid"]), ("cgroup", k["cgroup_id"]), ("lport", r["server_port"]),
        ("rport", r["client_port"]), ("status", k["status"]), ("flags", k["flags"]),
        ("cpu_ns", t.get("on_cpu_ns", 0)), ("runq_ns", t.get("runq_ns", 0)),
        ("blocked_down_ns", t.get("blocked_downstream_ns", 0)),
        ("blocked_client_ns", t.get("blocked_client_ns", 0)),
        ("blocked_io_ns", t.get("blocked_disk_ns", 0)),
        ("blocked_mem_ns", t.get("blocked_memory_ns", 0)),
        ("blocked_fsvc_ns", t.get("blocked_file_service_ns", 0)),
        ("blocked_other_ns", t.get("blocked_other_ns", 0)),
        ("observed_ns", k["observed_ns"]), ("retro_ns", k["retro_ns"]),
        ("down_calls", d.get("calls", 0)), ("down_wait_ns", d.get("wait_ns", 0)),
        ("down_service_ns", d.get("first_byte_ns", 0)),
        ("down_transfer_ns", d.get("transfer_ns", 0)),
        ("unit_kind", k["unit_kind"]), ("unit_id", k["unit_id"]),
        ("stream", r.get("stream", 0)), ("conn", k["conn"]),
        ("grpc_status", -1 if status is None else status),
        ("helpers", s.get("count", 0)), ("helper_cpu_ns", s.get("on_cpu_ns", 0)),
        ("helper_runq_ns", s.get("runq_ns", 0)),
        ("helper_down_ns", s.get("blocked_downstream_ns", 0)),
        ("helper_client_ns", s.get("blocked_client_ns", 0)),
        ("helper_io_ns", s.get("blocked_disk_ns", 0)),
        ("helper_mem_ns", s.get("blocked_memory_ns", 0)),
        ("helper_fsvc_ns", s.get("blocked_file_service_ns", 0)),
        ("helper_other_ns", s.get("blocked_other_ns", 0)),
    ]
    fields += [(f"parked_{name}_ns", why.get(f"{name}_ns", 0)) for name in PARKED]
    fields += [
        ("blocked_fsvc_lock_ns", t.get("blocked_file_service_lock_ns", 0)),
        ("helper_fsvc_lock_ns", s.get("blocked_file_service_lock_ns", 0)),
        ("resp_first_ns", resp.get("first_byte_ns") or 0),
        ("resp_body_ns", resp.get("first_body_byte_ns") or 0),
        ("resp_last_ns", resp.get("last_write_ns") or 0),
        ("resp_gap_ns", resp.get("longest_gap_ns") or 0),
        ("resp_gap_at_ns", resp.get("longest_gap_at_ns") or 0),
        ("before_handler_ns", t.get("before_handler_ns", 0)),
        ("before_handler_runnable_ns", t.get("before_handler_runnable_ns", -1)),
        ("after_handler_ns", t.get("after_handler_ns", 0)),
        ("irq_ns", t.get("interrupts_ns", 0)), ("helper_irq_ns", s.get("interrupts_ns", 0)),
        ("reclaim_ns", t.get("on_cpu_reclaim_ns", 0)),
        ("helper_reclaim_ns", s.get("on_cpu_reclaim_ns", 0)),
        # --where: -1 without it.
        ("to_run_ns", t.get("waited_to_run_ns", -1)),
        ("elsewhere_ns", t.get("waited_elsewhere_ns", -1)),
        ("at_places_ns", sum(w["ns"] for w in t.get("waited_at") or [])),
        ("stack_frames", sum(len(w.get("stack") or []) for w in t.get("waited_at") or [])),
        ("stack_gaps", sum(gaps(w.get("stack") or []) for w in t.get("waited_at") or [])),
    ]
    # As the request line was printed: control bytes as ?, a cut one marked.
    line = "".join("?" if ord(c) < 32 or ord(c) == 127 else c for c in r.get("request") or "")
    if k["flags"] & 1:
        line += "..."
    head = " ".join(f"{key}={value}" for key, value in fields)
    return (f'req {head} line="{line or "-"}" '
            f'path={text(r.get("method"))} trace={r.get("trace_id") or "-"}')


def gaps(stack):
    """Frames of a stack that have no name (an address) with a named one further out."""
    named = [not frame.startswith("0x") for frame in stack]
    return sum(1 for i, is_named in enumerate(named) if not is_named and any(named[i + 1:]))


def method(r):
    t = r.get("time_mean") or {}
    path = r["method"]
    if path is None:
        path = "*" if r.get("method_group") == "other_paths" else "-"
    fields = [
        ("calls", r["calls"]), ("ok", r["ok"]), ("errors", r["errors"]),
        ("status_unknown", r["status_not_known"]), ("reset_client", r["reset_by_client"]),
        ("reset_server", r["reset_by_server"]), ("p50_ns", r["p50_ns"]),
        ("p99_ns", -1 if r["p99_ns"] is None else r["p99_ns"]), ("max_ns", r["max_ns"]),
        ("timed", r["timed"]),
    ]
    # A mean that is not known (null: before_handler_runnable_ns where some were not split): -1.
    fields += [(f"mean_{key}", -1 if value is None else value) for key, value in t.items()]
    head = " ".join(f"{key}={value}" for key, value in fields)
    return f"method {head} service={text(r['service'])} path={text(path)}"


def process_cpu(r):
    keys = ["over_ns", "runq_own_threads_ns", "runq_cpu_limit_ns", "runq_others_ns",
            "runq_cpu_idle_ns", "steal_ns", "cgroup_throttled_ns"]
    return f"process_cpu pid={r['pid']} " + " ".join(
        f"{key}={r[key]}" for key in keys if r.get(key) is not None)


def kernel(r):
    lost = r.get("lost") or {}
    parts = [f"{name}={value}" + (" (!)" if name in lost else "")
             for name, value in r["counters"].items()]
    parts.append(f"in_flight={r['requests']['in_flight']}")
    return "kernel " + "  ".join(parts)


def main():
    for raw in sys.stdin:
        line = raw.rstrip("\n")
        try:
            r = json.loads(line)
        except ValueError:
            print(line, flush=True)
            continue
        if not isinstance(r, dict):
            print(line, flush=True)
            continue
        kind = r.get("type")
        out = None
        if kind == "start":
            out = "blame: attached"
        elif kind == "process" and r.get("note"):
            out = f"blame: pid {r['pid']}: {r['note']}"
        elif kind == "call":
            out = req(r)
        elif kind == "method" and r.get("scope") == "total":
            out = method(r)
        elif kind == "process_cpu":
            out = process_cpu(r)
        elif kind == "health":
            out = kernel(r)
        if out is not None:
            print(out, flush=True)


if __name__ == "__main__":
    main()
