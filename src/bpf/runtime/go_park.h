/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Go, with probes: why a goroutine is on no thread.
 *
 * runtime.gopark(unlockf, lock, reason, ...) is where a goroutine parks:
 * on a channel, a sync primitive, a timer, the network poller, the garbage
 * collector. It runs on the goroutine's own stack, so `g` is the goroutine
 * parking; `reason` is the third argument (a waitReason, whose values
 * change between Go versions: user space writes what each one is for the
 * binary's version into GO_WAIT_KIND; `semacquire` is told apart by its
 * caller, go_sema_kind). The goroutine's binding notes when
 * and why (unit_off), and the thread is taken off it at once: what the
 * scheduler does next is not the goroutine's time. runtime.execute puts it
 * back on a thread, and the time in between goes to its request by that
 * reason (unit_on). The time includes, after it was woken, any wait for a
 * thread to run it on.
 *
 * Only an entry probe: a return probe on a goroutine stack would break when
 * the stack is moved.
 */
#ifndef BLAME_RUNTIME_GO_PARK_H
#define BLAME_RUNTIME_GO_PARK_H

/* Go: what each wait reason of a binary's Go version is (enum park). */
struct go_wait_key {
	u32 bin;
	u32 reason;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct go_wait_key);
	__type(value, u8);
} GO_WAIT_KIND SEC(".maps");

/*
 * In GO_WAIT_KIND: the wait reason `semacquire`, which the runtime's own
 * semaphores (the garbage collector's, stopping the world, tracing) share
 * with a few of package sync's and internal/poll's. What it is, is told by
 * where runtime.semacquire1 was called from (GO_SEMA_CALLER).
 */
#define GO_WAIT_SEMACQUIRE 0xff

/*
 * Go: the calls of runtime.semacquire1 that are the runtime's own, by the
 * link-time address they return to: PARK_GC (the garbage collector,
 * stopping the world) or PARK_OTHER (tracing, profiles, metrics). Any
 * other call is a sync primitive's (PARK_SYNC).
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct go_addr_key);
	__type(value, u8);
} GO_SEMA_CALLER SEC(".maps");

/* Go: the link-time address of the runtime.gopark probe, by binary, from
 * which where the binary is loaded is worked out. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u64);
} GO_PARK_BASE SEC(".maps");

/*
 * Frames looked at above gopark for a `semacquire` park: semacquire1 calls
 * gopark itself and is called by the runtime's code with its wrapper
 * semacquire inlined, so the first is the one; built without inlining
 * (-gcflags=-l, as debuggers want), goparkunlock and semacquire are frames
 * of their own, and the third.
 */
#define GO_SEMA_FRAMES 3

/*
 * A park for `semacquire`: what it waits for is told by where the call that
 * led to it was made. Up the frame pointers (Go keeps them; at the probe the
 * frame pointer is the caller's, and each frame's return address the word
 * above it), the first return address that is one of the runtime's own calls
 * of semacquire1 or semacquire (GO_SEMA_CALLER, at link-time addresses:
 * shifted by where the probe is against where it was linked) says what;
 * none in those frames is a sync primitive's.
 */
static __always_inline u8 go_sema_kind(struct pt_regs *ctx, u32 bin)
{
	struct go_addr_key key = { .bin = bin };
	u64 *base = bpf_map_lookup_elem(&GO_PARK_BASE, &bin);
	u64 fp = reg_fp(ctx), shift;
	u8 *kind;

	if (!base || !fp)
		return PARK_SYNC;
	shift = reg_pc(ctx) - *base;
	for (int i = 0; i < GO_SEMA_FRAMES && fp; i++) {
		key.addr = user_u64(fp + 8) - shift;
		kind = bpf_map_lookup_elem(&GO_SEMA_CALLER, &key);
		if (kind)
			return *kind;
		fp = user_u64(fp);
	}
	return PARK_SYNC;
}

SEC("uprobe")
int up_go_park(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct go_wait_key key = {};
	struct unit_key unit;
	u64 now = bpf_ktime_get_boot_ns(), goid;
	u8 *kind, why;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO || !(cr->rt.flags & PROC_F_PARK))
		return 0;
	goid = go_current_goid(ctx, &cr->rt);
	/* The thread's unit, as the execute probe set it, is the one parking. */
	if (!goid || cr->unit.kind != UNIT_GOROUTINE || cr->unit.id != goid)
		return 0;
	key.bin = cr->rt.go_bin;
	key.reason = (u8)go_arg(ctx, 2);
	kind = bpf_map_lookup_elem(&GO_WAIT_KIND, &key);
	if (kind && *kind == GO_WAIT_SEMACQUIRE)
		why = go_sema_kind(ctx, key.bin);
	else
		why = kind && *kind < PARK_MAX ? *kind : PARK_OTHER;
	/* In the poller for a socket it just found nothing on: which one says what it waits for. */
	if (why == PARK_NET && cr->would_block && cr->req_id)
		why = park_on_socket(cr->wb_sk, cr->req_sk);
	unit_off(cr, now, why);
	/* A request's own goroutine, and this park is the one its binding noted: where (request/waits.h). */
	if (req_where && cr->req_id) {
		struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);

		if (b && b->off_ns == now)
			wait_note(ctx, &cr->unit, false, 0);
	}
	path_park(&cr->unit, now, cr->would_block ? cr->wb_sk : 0, cr->would_block == WB_WRITE,
		  false, why == PARK_GC, why);
	unit = cr->unit;
	unit.kind = UNIT_RUNTIME;
	unit.id = 0;
	unit_set(cr, &unit, now);
	return 0;
}

/*
 * The goroutine running on the thread of a probe on the system stack (g is
 * then the thread's g0): its m's curg. 0 if none (the scheduler's own work).
 */
static __always_inline u64 go_curg_goid(struct pt_regs *ctx, const struct proc_cfg *cfg)
{
	u64 g = go_g(ctx), m, curg;

	m = g ? user_u64(g + cfg->go_g_m) : 0;
	curg = m ? user_u64(m + cfg->go_m_curg) : 0;
	return curg ? user_u64(curg + cfg->go_g_goid) : 0;
}

/*
 * runtime.ready(gp, ...) makes a parked goroutine runnable: a channel, a lock,
 * a timer, a WaitGroup. It runs on the system stack of the thread of whatever
 * readies it: the goroutine its m runs (a channel send, an unlock), or none
 * (timers fired by the scheduler). That one's path is the new one's
 * (request/path.h).
 */
SEC("uprobe")
int up_go_ready(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key wakee, waker = {};
	struct unit_path *p;
	u64 gp, goid, by, now;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO || !(cr->rt.flags & PROC_F_PARK))
		return 0;
	gp = go_arg(ctx, 0);
	goid = gp ? user_u64(gp + cr->rt.go_g_goid) : 0;
	if (!goid)
		return 0;
	wakee = goroutine(cr->unit.tgid, goid);
	by = go_curg_goid(ctx, &cr->rt);
	if (by)
		waker = goroutine(cr->unit.tgid, by);
	now = bpf_ktime_get_boot_ns();
	/* Timers and the like: no unit woke it, and no socket. */
	p = path_wake(&wakee, by ? &waker : NULL, NULL, now);
	if (by && cr->unit.kind == UNIT_GOROUTINE && cr->unit.id == by)
		path_woken_for(p, cr, &wakee);
	return 0;
}

/* Goroutines of one list made runnable by one call: as many as are looked at. */
#define GO_INJECT_MAX 16

/*
 * runtime.injectglist(glist) makes runnable the goroutines whose sockets (or
 * timers) netpoll found ready, linked through g.schedlink (right after
 * g.goid, in every version followed). The thread doing it is the one that
 * ran netpoll: what it waited for a CPU since the data arrived is their path.
 * The first goroutine netpoll returns is run by that thread at once, without
 * this (up_go_execute).
 */
SEC("uprobe")
int up_go_inject(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	u64 g, now = bpf_ktime_get_boot_ns();

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO || !(cr->rt.flags & PROC_F_PARK))
		return 0;
	g = user_u64(go_arg(ctx, 0));
	for (int i = 0; i < GO_INJECT_MAX && g; i++) {
		u64 goid = user_u64(g + cr->rt.go_g_goid);
		struct unit_key wakee;

		if (!goid)
			break;
		wakee = goroutine(cr->unit.tgid, goid);
		path_wake(&wakee, NULL, cr, now);
		g = user_u64(g + cr->rt.go_g_goid + 8);
	}
	return 0;
}

/*
 * runtime.goexit0(gp) is where a goroutine that has returned is taken off
 * its thread for good (on the thread's own stack, `gp` its first argument).
 * Without this the thread is the goroutine's until it runs another or goes
 * to sleep: a handler that has returned, and whose response another
 * goroutine writes in that moment, had not left its thread when its request
 * ended, and what it did last was counted nowhere. Its records go here too
 * (request/waits.h: unit_gone).
 */
SEC("uprobe")
int up_go_exit(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key unit, gone;
	u64 now = bpf_ktime_get_boot_ns(), gp, goid;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	if (cr->rt.runtime != RT_GO)
		return 0;
	gp = go_arg(ctx, 0);
	goid = gp ? user_u64(gp + cr->rt.go_g_goid) : 0;
	if (!goid || cr->unit.kind != UNIT_GOROUTINE || cr->unit.id != goid)
		return 0;
	unit_off(cr, now, PARK_QUEUE);
	gone = cr->unit;
	unit = cr->unit;
	unit.kind = UNIT_RUNTIME;
	unit.id = 0;
	unit_set(cr, &unit, now);
	unit_gone(&gone);
	return 0;
}

#endif
