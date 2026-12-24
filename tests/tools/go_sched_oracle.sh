#!/bin/bash
# go_sched_oracle.sh BINARY GOID_OFFSET: bpftrace, for each goroutine of the Go
# program BINARY from its creation (runtime.newproc1) to its handler's start
# (net/http's (*http2serverConn).runHandler): the sum of its waits from being
# made runnable (newproc1, runtime.goschedImpl, goyield_m, ready) to being run
# (runtime.execute), one line a goroutine:
#
#     E GOID NS
#
# GOID_OFFSET: where runtime.g keeps goid in the binary's Go version. Runs until
# interrupted (SIGINT).
bin=$1 off=$2
exec bpftrace -e '
uretprobe:'"$bin"':runtime.newproc1 { $id = *(uint64*)(retval + '"$off"'); @r[$id] = nsecs; @s[$id] = 0; @live[$id] = 1; }
uprobe:'"$bin"':runtime.goschedImpl,uprobe:'"$bin"':runtime.goyield_m,uprobe:'"$bin"':runtime.ready { $id = *(uint64*)(reg("ax") + '"$off"'); if (@live[$id]) { @r[$id] = nsecs; } }
uprobe:'"$bin"':runtime.execute { $id = *(uint64*)(reg("ax") + '"$off"'); $t = @r[$id]; if ($t) { @s[$id] = @s[$id] + (int64)nsecs - (int64)$t; delete(@r[$id]); } }
uprobe:'"$bin"':"net/http.(*http2serverConn).runHandler" { $id = *(uint64*)(reg("r14") + '"$off"'); if (@live[$id]) { printf("E %d %d\n", $id, @s[$id]); delete(@live[$id]); delete(@s[$id]); delete(@r[$id]); } }
END { clear(@r); clear(@s); clear(@live); }'
