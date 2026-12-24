#!/bin/bash
# go_sched_oracle.sh BINARY GOID_OFFSET: bpftrace, for each goroutine of the Go
# program BINARY from its creation (runtime.newproc1) to its handler's start
# (the HTTP/2 server's runHandler, under the name the binary has it): the sum
# of its waits from being made runnable (newproc1, runtime.goschedImpl,
# goyield_m, ready) to being run (runtime.execute), one line a goroutine:
#
#     E GOID NS
#
# GOID_OFFSET: where runtime.g keeps goid in the binary's Go version. Runs until
# interrupted (SIGINT).
bin=$1 off=$2
# Where Go keeps a function's first argument, and the running goroutine.
case $(uname -m) in
    aarch64) arg=r0 g=r28 ;;
    *) arg=ax g=r14 ;;
esac
run=$(nm "$bin" | grep -oE '[^ ]+erverConn\)\.runHandler$' | head -1)
[ -n "$run" ] || { echo "no runHandler in $bin" >&2; exit 1; }
exec bpftrace -e '
uretprobe:'"$bin"':runtime.newproc1 { $id = *(uint64*)(retval + '"$off"'); @r[$id] = nsecs; @s[$id] = 0; @live[$id] = 1; }
uprobe:'"$bin"':runtime.goschedImpl,uprobe:'"$bin"':runtime.goyield_m,uprobe:'"$bin"':runtime.ready { $id = *(uint64*)(reg("'"$arg"'") + '"$off"'); if (@live[$id]) { @r[$id] = nsecs; } }
uprobe:'"$bin"':runtime.execute { $id = *(uint64*)(reg("'"$arg"'") + '"$off"'); $t = @r[$id]; if ($t) { @s[$id] = @s[$id] + (int64)nsecs - (int64)$t; delete(@r[$id]); } }
uprobe:'"$bin"':"'"$run"'" { $id = *(uint64*)(reg("'"$g"'") + '"$off"'); if (@live[$id]) { printf("E %d %d\n", $id, @s[$id]); delete(@live[$id]); delete(@s[$id]); delete(@r[$id]); } }
END { clear(@r); clear(@s); clear(@live); }'
