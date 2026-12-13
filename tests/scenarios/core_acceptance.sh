#!/usr/bin/env bash
#
# CO-RE acceptance: tracepoint and kernel struct fields are relocated against
# the target BTF, and a layout the programs cannot be relocated to is refused
# at startup.
#
# Each target layout is the running kernel's own BTF with one member moved,
# renamed or retyped (tests/tools/btf_edit.py), passed with `--btf`.
# Needs root or passwordless sudo, bpftool, python3.
#     ./tests/scenarios/core_acceptance.sh [blame-binary]

set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ -n "${1:-}" ]] && BLAME_BIN="$1"
resolve_bin || exit 1
need_root || exit 1
command -v bpftool >/dev/null || { echo "needs bpftool" >&2; exit 1; }

WORK="$(mktemp -d)"
chmod 755 "$WORK"
trap 'reap_tracked; rm -rf "$WORK"' EXIT
VMLINUX=/sys/kernel/btf/vmlinux

# Byte offset of STRUCT.FIELD (task_struct by default) in the running
# kernel's BTF: struct_offset FIELD [STRUCT].
struct_offset() {
    sudo -n bpftool btf dump file "$VMLINUX" format raw \
        | awk -v f="'$1'" -v s="'${2:-task_struct}'" '$2 == "STRUCT" && $3 == s { in_t = 1; next }
              /^\[/{ in_t = 0 } in_t && $1 == f { sub("bits_offset=", "", $3); print $3 / 8; exit }'
}
PID_OFF=$(struct_offset pid)
# An int of task_struct that req_switch does not read: pid is moved there.
OTHER_OFF=$(struct_offset exit_code)
# Every check below compares against these: without them each would pass
# on an empty pattern.
[[ $PID_OFF =~ ^[0-9]+$ && $OTHER_OFF =~ ^[0-9]+$ ]] || {
    echo "could not read task_struct's pid and exit_code offsets from the kernel's BTF (pid=$PID_OFF exit_code=$OTHER_OFF)" >&2
    exit 1
}

# The kernel's BTF with one change: edited NAME OPERATION ARGS...
edited() {
    local name=$1; shift
    python3 "$SCN_DIR/../tools/btf_edit.py" "$VMLINUX" "$WORK/$name.btf" "$@" \
        && echo "$WORK/$name.btf"
}

# Offset of every memory load in the loaded req_switch, while blame runs.
switch_loads() {
    local id
    id=$(sudo -n bpftool prog show -j \
        | python3 -c 'import json,sys; print(next((p["id"] for p in json.load(sys.stdin) if p.get("name")=="req_switch"), ""))')
    [[ -n "$id" ]] || return 1
    sudo -n bpftool prog dump xlated id "$id" | grep -oP '\(r[0-9] \+\K[0-9]+(?=\))' | sort -un | tr '\n' ' '
}

# Run blame with the given args for a few seconds and capture req_switch's
# loads once it has attached.
loads_under() {
    local log="$1"; shift
    sudo -n "$BIN" slow --duration 8 --interval 0 "$@" >"$log" 2>&1 &
    local pid=$!
    for _ in $(seq 60); do
        grep -q 'slow attached' "$log" 2>/dev/null && break
        sleep 0.1
    done
    switch_loads
    wait "$pid"
}

# Expect startup to be refused for FIELD: non-zero exit, libbpf names the
# field, nothing left loaded.
expect_refused() {
    local what="$1" field="$2" log="$3"; shift 3
    local before after
    before=$(bpf_prog_ids)
    if sudo -n env RUST_LOG=warn "$BIN" slow --duration 1 --interval 0 "$@" >"$log" 2>&1; then
        bad "$what: blame started"
    else
        ok "$what: blame refused to start"
    fi
    grep -q "loading the eBPF programs" "$log" \
        && grep -q "failed to resolve CO-RE relocation .*$field" "$log" \
        && ok "$what: the error names the load, libbpf the field" \
        || bad "$what: unexpected error: $(grep -m1 -E 'Error|failed' "$log")"
    after=$(bpf_prog_ids)
    [[ "$before" == "$after" ]] \
        && ok "$what: no programs left behind" \
        || bad "$what: programs left behind"
}

echo "blame CO-RE acceptance ($BIN)"

# --- 1. relocation follows the target BTF ------------------------------------
echo
echo "[1] field offsets come from the target BTF"
loads=$(loads_under "$WORK/real.log" --btf "$VMLINUX")
note "kernel task_struct.pid@$PID_OFF exit_code@$OTHER_OFF; req_switch loads at: $loads"
[[ " $loads " == *" $PID_OFF "* && " $loads " != *" $OTHER_OFF "* ]] \
    && ok "with the kernel's BTF, task_struct.pid is read at offset $PID_OFF" \
    || bad "task_struct.pid is not read at offset $PID_OFF, or exit_code is read too"

moved=$(edited moved swap task_struct pid exit_code) || { bad "could not edit the BTF"; exit 1; }
loads=$(loads_under "$WORK/moved.log" --btf "$moved")
note "pid and exit_code swapped; req_switch loads at: $loads"
[[ " $loads " == *" $OTHER_OFF "* && " $loads " != *" $PID_OFF "* ]] \
    && ok "with a moved layout, pid is read at the moved offset" \
    || bad "the load offset did not follow the target BTF"

# --- 2. layouts the programs cannot be relocated to ---------------------------
echo
echo "[2] incompatible layouts are refused"
btf=$(edited missing rename task_struct on_cpu on_cpu_gone) || exit 1
expect_refused "missing task_struct.on_cpu" "task_struct.on_cpu" "$WORK/missing.log" --btf "$btf"

btf=$(edited retyped chararray task_struct pid) || exit 1
expect_refused "task_struct.pid is no longer an integer" "task_struct.pid" "$WORK/retyped.log" --btf "$btf"

# `__rel_loc` measures the payload from the field, not the record.
btf=$(edited relloc rename trace_event_raw_cgroup __data_loc_path __rel_loc_path) || exit 1
expect_refused "cgroup path became __rel_loc" "__data_loc_path" "$WORK/relloc.log" --btf "$btf"

echo
echo "$PASS passed, $FAIL failed"
exit $(( FAIL > 0 ))
