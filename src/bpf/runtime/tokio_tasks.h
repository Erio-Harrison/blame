/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * tokio, with probes: which task a thread polls, exactly, and which task
 * serves which HTTP/2 stream.
 *
 * - Every task is polled through one of a few small functions
 *   (task::raw::poll::<T, S>, one per kind of task) whose argument is the
 *   task's header. A probe at their entry and one at their return bracket
 *   the time a thread spends in a task.
 * - hyper serves each HTTP/2 stream in a task of its own, spawned by the
 *   task that reads the connection (OwnedTasks::bind_inner sees the new
 *   task's header) right after h2 has handed it the stream, in the same
 *   poll: the stream handed out last in the poll the thread is in
 *   (runtime/rust_h2.h: up_rs_stream_out, cr->h2_out_sid) is the new
 *   task's, and (connection, stream id) -> request binds the task. hyper
 *   calls the service before it spawns that task, and a service may spawn
 *   tasks of its own as it is called: of the tasks spawned for one stream,
 *   the last is the stream's.
 *
 * - Any other task bound to a request that spawns one makes the new task a
 *   helper of that request (bind_spawned), where spawned units are followed
 *   (PROC_F_SPAWN). A closure given to
 *   tokio::task::spawn_blocking (and so every tokio::fs call) becomes a task
 *   that does not go through bind_inner: blocking::pool::Spawner::spawn_task
 *   sees its header instead (up_tokio_spawn_blocking), and it is followed
 *   the same way. The blocking pool's threads poll it through the same
 *   task::raw::poll functions.
 *
 * The stream has to be one the connection has open, or nothing is bound. If
 * it could not even be a stream that is over already, that is counted
 * (GRPC_HANDOFF_UNMATCHED).
 *
 * Offsets within tokio's task header (1.25-1.54): its state at 0, the vtable pointer at 16;
 * in the vtable, the offset of the task id at 72.
 */
#ifndef BLAME_RUNTIME_TOKIO_TASKS_H
#define BLAME_RUNTIME_TOKIO_TASKS_H

/*
 * tokio, with PROC_F_TOKIO_BLOCKING: tasks seen spawned on the blocking
 * pool. Never removed; task ids are not reused, so an entry is only pushed
 * out by newer ones.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct unit_key);
	__type(value, u8);
} TOKIO_BLOCKING SEC(".maps");

/* A task's timers (see up_tokio_timer_set). */
#define TASK_TIMERS_MAX 4

struct task_timers {
	struct {
		u64 entry;
		u64 tick;
	} at[TASK_TIMERS_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct unit_key);
	__type(value, struct task_timers);
} TASK_TIMERS SEC(".maps");

static __always_inline u64 tokio_header_id(u64 header, u64 *vtable)
{
	u64 vt = header ? user_u64(header + 16) : 0;
	u64 id_off = vt ? user_u64(vt + 72) : 0;

	if (vtable)
		*vtable = vt;
	/* Headers are small; anything else is not a vtable. */
	if (!id_off || id_off > 4096)
		return 0;
	return user_u64(header + id_off);
}

static __always_inline struct unit_key tokio_task(u32 tgid, u64 id)
{
	struct unit_key unit = {};

	unit.tgid = tgid;
	unit.kind = id ? UNIT_TOKIO_TASK : UNIT_RUNTIME;
	unit.id = id;
	return unit;
}

/* In a task's state, tokio 1.8 to 1.54: its future has returned or was cancelled. */
#define TOKIO_COMPLETE 2

/* A task that is over: its records go with it (request/waits.h: unit_gone). */
static __always_inline void task_gone(const struct unit_key *unit)
{
	unit_gone(unit);
	bpf_map_delete_elem(&TASK_TIMERS, unit);
	bpf_map_delete_elem(&TOKIO_BLOCKING, unit);
}

/*
 * <Arc<Handle> as task::Schedule>::release(&self, task): the scheduler lets
 * go of a task that is over (its future returned, it was cancelled, the
 * runtime shuts down), every task once, while it is still there. Inside its
 * own last poll the poll's end takes it as over (tokio_poll_leave), after
 * what it did in that poll is settled; anywhere else its records go now.
 * The state the poll's end reads otherwise is in memory the poll may have
 * given back: a task nobody waits for is freed inside it, and the allocator
 * writes over where it was (glibc keeps its free lists there), as often
 * without the bit as with it. Tasks that ended so stayed in the tables until
 * newer ones pushed them out: a third of those of a front that has a task of
 * its own call out for each request.
 */
SEC("uprobe")
int up_tokio_release(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	u64 header = user_u64(c_arg(ctx, 1)), id = tokio_header_id(header, NULL);
	struct unit_key unit;

	if (!id)
		return 0;
	if (cr && cr->poll_hdr == header) {
		cr->poll_over = 1;
		return 0;
	}
	unit = tokio_task((u32)(cur_pid_tgid() >> 32), id);
	task_gone(&unit);
	return 0;
}

/* A thread starts polling the task whose header is `header` (`blocking`: of the blocking pool). */
static __always_inline int tokio_poll_enter(u64 header, bool blocking)
{
	struct carrier *cr = carrier_of_current(true);
	struct unit_key unit;
	u64 id, now, woken;

	if (!cr)
		return 0;
	carrier_cfg(cr);
	/* Counted whatever comes of it: every poll's end is seen (tokio_poll_leave). */
	if (cr->poll_depth < 255)
		cr->poll_depth++;
	if (cr->poll_depth == 2) {
		cr->outer_unit = cr->unit;
		cr->outer_hdr = cr->poll_hdr;
		cr->outer_deferred = cr->deferred;
		cr->outer_over = cr->poll_over;
		cr->outer_poll_ns = cr->poll_ns;
		cr->outer_blocking = cr->in_blocking;
	}
	cr->in_blocking = blocking;
	id = tokio_header_id(header, NULL);
	if (!id)
		return 0;
	cr->poll_hdr = header;
	cr->poll_over = 0;
	cr->deferred = 0;
	cr->h2_out_sid = 0;
	cr->h2_out_child = 0;
	unit = tokio_task(cr->unit.tgid, id);
	if (!blocking && (cr->rt.flags & PROC_F_TOKIO_BLOCKING) &&
	    bpf_map_lookup_elem(&TOKIO_BLOCKING, &unit))
		cr->in_blocking = 1;
	now = bpf_ktime_get_boot_ns();
	/* Its wait to be run since it was woken is on its path (request/path.h). */
	if (cr->rt.flags & PROC_F_PARK) {
		struct unit_path *p = path_run(&unit, now, &woken);

		if (p)
			p->deferred = 0;
		cr->run_at = now;
		cr->run_woken = woken;
		cr->run_unit = unit.id;
		cr->run_queued = p ? p->queued_ns : 0;
		cr->run_spawned = p && p->spawn_seen ? p->spawn_ns : 0;
		cr->utl_last = p ? tl_latest(p) : 0;
		/*
		 * What it waited since it was woken is its wait to be run; the
		 * wake not seen, since it left its thread and where it waited
		 * (request/waits.h).
		 */
		wait_back(&unit, now, woken, false);
	}
	/* The waker's copies of this poll go together (request/waits.h). */
	cr->poll_ns = now;
	unit_set(cr, &unit, now);
	return 0;
}

/*
 * The task `cr`'s thread polls is done with this poll and not over: it
 * waits for whatever wakes it (request/path.h), or, if it asked to be run
 * again (cr->deferred), for a thread from here on.
 */
static __always_inline void tokio_task_waits(struct carrier *cr, u64 now)
{
	if (!(cr->rt.flags & PROC_F_PARK) || cr->unit.kind != UNIT_TOKIO_TASK || !cr->unit.id)
		return;
	path_park(&cr->unit, now, cr->would_block ? cr->wb_sk : cr->last_sk,
		  cr->would_block == WB_WRITE, !cr->would_block, false, 0);
	if (cr->deferred) {
		struct unit_path *p = path_of(&cr->unit, false);

		if (p) {
			p->woken_ns = now;
			p->deferred = 1;
		}
	}
}

static __always_inline int tokio_poll_leave(void)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key unit, gone;
	u64 now;
	bool ended;

	if (!cr)
		return 0;
	cr->in_blocking = 0;
	cr->h2_out_sid = 0;
	cr->h2_out_child = 0;
	now = bpf_ktime_get_boot_ns();
	/*
	 * Its last poll, if the scheduler let go of it inside it
	 * (up_tokio_release) or, where that is not probed, its state (the
	 * first word of its header) says it is complete: it waits for nothing
	 * and is not polled again, and its records go (request/waits.h:
	 * unit_gone).
	 */
	ended = cr->poll_hdr && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id &&
		(cr->poll_over || (user_u64(cr->poll_hdr) & TOKIO_COMPLETE));
	cr->poll_hdr = 0;
	cr->poll_over = 0;
	if (!ended)
		tokio_task_waits(cr, now);
	cr->deferred = 0;
	cr->left_task = cr->unit.kind == UNIT_TOKIO_TASK ? cr->unit.id : 0;
	gone = cr->unit;
	unit = tokio_task(cr->unit.tgid, 0);
	/* Inside another task's poll: back to that one, which goes on. */
	if (cr->poll_depth == 2 && cr->outer_hdr && cr->outer_unit.kind == UNIT_TOKIO_TASK) {
		unit = cr->outer_unit;
		cr->poll_hdr = cr->outer_hdr;
		cr->deferred = cr->outer_deferred;
		cr->poll_over = cr->outer_over;
		cr->poll_ns = cr->outer_poll_ns;
		cr->in_blocking = cr->outer_blocking;
	}
	if (cr->poll_depth)
		cr->poll_depth--;
	unit_set(cr, &unit, now);
	if (ended)
		task_gone(&gone);
	return 0;
}

SEC("uprobe")
int up_tokio_poll(struct pt_regs *ctx)
{
	return tokio_poll_enter(c_arg(ctx, 0), false);
}

SEC("uretprobe")
int up_tokio_poll_ret(struct pt_regs *ctx)
{
	return tokio_poll_leave();
}

/* The same for the poll functions of blocking-pool tasks, which also say so. */
SEC("uprobe")
int up_tokio_poll_blocking(struct pt_regs *ctx)
{
	return tokio_poll_enter(c_arg(ctx, 0), true);
}

SEC("uretprobe")
int up_tokio_poll_blocking_ret(struct pt_regs *ctx)
{
	return tokio_poll_leave();
}

SEC("uprobe")
int up_tokio_spawn(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct stream_key skey = {};
	struct unit_key unit;
	struct conn_ref *ref;
	u64 header, child, *req_id;
	u32 sid;

	if (!cr || cr->unit.kind != UNIT_TOKIO_TASK)
		return 0;
	header = c_arg(ctx, 1);
	carrier_cfg(cr);
	if (cr->rt.flags & PROC_F_PARK) {
		/* It waits to be polled from where it is scheduled, next (up_tokio_wake). */
		child = tokio_header_id(header, NULL);
		if (child) {
			unit = tokio_task(cr->unit.tgid, child);
			path_spawned(&unit, bpf_ktime_get_boot_ns(), false);
		}
	}
	ref = bpf_map_lookup_elem(&UNIT_READS, &cr->unit);
	if (!ref) {
		/*
		 * Not the task that reads an HTTP/2 connection: a task working
		 * for a request spawned another one for it (tokio::spawn, also
		 * onto another runtime), if that is followed.
		 */
		carrier_cfg(cr);
		if (cr->req_id && (cr->rt.flags & PROC_F_SPAWN)) {
			child = tokio_header_id(header, NULL);
			if (child) {
				unit = tokio_task(cr->unit.tgid, child);
				bind_spawned(&unit, cr->req_id);
			}
		}
		return 0;
	}
	/* The connection it read is closed: what it spawns now serves none of its streams. */
	if (!conn_of(ref))
		return 0;
	sid = cr->h2_out_sid;
	/* Not a stream's task: h2 handed none out since the poll began. */
	if (!sid)
		return 0;
	child = tokio_header_id(header, NULL);
	if (!child)
		return 0;
	skey.sk = ref->sk;
	skey.sid = sid;
	req_id = bpf_map_lookup_elem(&REQ_STREAMS, &skey);
	if (!req_id) {
		/* Once per stream: a later spawn for it finds the same. */
		if (!cr->h2_out_child && !h2_stream_plausible(skey.sk, sid))
			bump(GRPC_HANDOFF_UNMATCHED);
		cr->h2_out_child = child;
		return 0;
	}
	/*
	 * A task spawned before for this stream was the service's own, spawned
	 * as hyper called it: the stream is this one's, which comes after.
	 */
	if (cr->h2_out_child && cr->h2_out_child != child) {
		struct unit_key prev = tokio_task(cr->unit.tgid, cr->h2_out_child);
		struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, &prev);

		if (b && b->source == SRC_RUNTIME && b->req_id == *req_id) {
			struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, req_id);

			/* Another worker ran it meanwhile: when the handler first ran is the next one's to say. */
			if (req && b->ran) {
				req->handler_on_ns = 0;
				req->handler_queued_ns = 0;
				req->handler_queued_known = 0;
			}
			bpf_map_delete_elem(&UNIT_BINDING, &prev);
		}
	}
	cr->h2_out_child = child;
	unit = tokio_task(cr->unit.tgid, child);
	bind_handler(&unit, *req_id, skey.sk);
	return 0;
}

/*
 * blocking::pool::Spawner::spawn_task(spawner, task, mandatory, handle): a
 * closure for the blocking pool became a task. A task bound to a request
 * that does this hands the request work to do on another thread: the new
 * task is a helper of the request, as one it spawned. With
 * PROC_F_TOKIO_BLOCKING the task is also noted as the pool's, bound or not.
 */
SEC("uprobe")
int up_tokio_spawn_blocking(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_key unit;
	u64 child;
	u8 one = 1;

	if (!cr || cr->unit.kind != UNIT_TOKIO_TASK)
		return 0;
	carrier_cfg(cr);
	if (!cr->req_id && !(cr->rt.flags & PROC_F_TOKIO_BLOCKING))
		return 0;
	child = tokio_header_id(c_arg(ctx, 1), NULL);
	if (!child)
		return 0;
	unit = tokio_task(cr->unit.tgid, child);
	if (cr->rt.flags & PROC_F_TOKIO_BLOCKING)
		bpf_map_update_elem(&TOKIO_BLOCKING, &unit, &one, BPF_ANY);
	if (!cr->req_id || !(cr->rt.flags & PROC_F_SPAWN))
		return 0;
	bind_spawned(&unit, cr->req_id);
	return 0;
}

/*
 * runtime::task::waker::clone_waker(header): a copy of a task's waker is
 * made, by whatever is about to wait for something on the task's behalf. If
 * the task is the one this thread polls, and a request's, the stack here is
 * where the task waits once the poll returns Pending, unless a later copy
 * of the same poll says otherwise (request/waits.h).
 */
SEC("uprobe")
int up_tokio_waker_clone(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct binding *b;

	if (!req_where || !cr || !cr->req_id || cr->unit.kind != UNIT_TOKIO_TASK)
		return 0;
	if (tokio_header_id(c_arg(ctx, 0), NULL) != cr->unit.id)
		return 0;
	b = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);
	if (b && b->req_id == cr->req_id && b->source != SRC_SPAWN)
		wait_note(ctx, &cr->unit, true, cr->poll_ns);
	return 0;
}

/*
 * Why a request's task was on no thread (PROC_F_PARK). A task that returns
 * Pending says nothing of what it waits for, but whatever wakes it puts it
 * back on a run queue: the multi-thread scheduler's Handle::schedule_task,
 * the current-thread one's Schedule::schedule (the task's header the second
 * argument of both). What the waking thread was doing
 * then tells what the task waited for: the I/O driver's turn (DRV_IO), a
 * socket or another event source; firing timers (DRV_TIME), a timer
 * (PARK_SLEEP); polling a task of the blocking pool, its result
 * (PARK_BLOCKING); polling another task, whatever that one gave it (a
 * channel, a lock, a join handle: PARK_TASK); anything else (a thread of no
 * runtime, a future run by block_on): PARK_OTHER. Checked against a server
 * whose every kind of request waits on one of these
 * (tests/scenarios/requests_acceptance.sh, section 13).
 * The time from leaving its thread to the wake goes to that reason; from
 * the wake to its next poll, to waiting to be run (PARK_QUEUE), which is
 * also where it goes when it was woken while still running.
 */
enum { DRV_IO = 1, DRV_TIME = 2 };

static __always_inline int tokio_drv(u8 drv)
{
	struct carrier *cr = carrier_of_current(false);

	if (cr)
		cr->drv = drv;
	return 0;
}

SEC("uprobe")
int up_tokio_io_turn(struct pt_regs *ctx)
{
	return tokio_drv(DRV_IO);
}

SEC("uretprobe")
int up_tokio_io_turn_ret(struct pt_regs *ctx)
{
	return tokio_drv(0);
}

SEC("uprobe")
int up_tokio_timers(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);

	/* The time this round of firing is for, in the driver's ticks (timer_late). */
	if (cr)
		cr->timer_now = c_arg(ctx, 1);
	return tokio_drv(DRV_TIME);
}

SEC("uretprobe")
int up_tokio_timers_ret(struct pt_regs *ctx)
{
	return tokio_drv(0);
}

/*
 * A timer fires when a thread of the runtime gets to it, not when it is due:
 * with the runtime's threads all busy or blocked, late. That part of a
 * task's wait is not the timer's, and not where the task waits either. The
 * time driver says both times itself, in the arguments of its functions (no
 * memory of tokio's is read), in its ticks of a millisecond:
 *
 * - Handle::reregister(self, unpark, new_tick, entry) puts a timer's entry
 *   on the wheel, due at new_tick. Called from the poll of the task that
 *   waits for it: the entry is that task's (TASK_TIMERS).
 * - Handle::clear_entry(self, entry) takes one off, when its timer is
 *   dropped: no longer the task's.
 * - Handle::process_at_time(self, now) fires what is due by `now`, and wakes
 *   the tasks of what it fired before it returns (up_tokio_timers).
 *
 * So a task woken by a round of firing waited for the last of its timers due
 * by that round's `now`, late by `now` less its tick, and that much is taken
 * out of the wait (up_tokio_wake). Whole ticks: a timer less than one late
 * is on time. All three are probed at entry only and before the driver's
 * lock is taken: probing the wheel under it, which names each entry fired,
 * was measured to cost a server of short sleeps a tenth of its throughput.
 * tokio 1.22 and later (before, reregister has other arguments, and is in
 * another module: not probed); a build that inlined reregister or
 * clear_entry (fat LTO does) has no probe, and the wait is all the timer's
 * as before.
 */
SEC("uprobe")
int up_tokio_timer_set(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct task_timers *t;
	u64 entry, tick;
	u32 put = 0;

	/* Only a request's task: the others' waits are counted nowhere. */
	if (!req_where || !cr || !cr->req_id || cr->unit.kind != UNIT_TOKIO_TASK || !cr->unit.id)
		return 0;
	entry = c_arg(ctx, 3);
	tick = c_arg(ctx, 2);
	if (!entry)
		return 0;
	t = bpf_map_lookup_elem(&TASK_TIMERS, &cr->unit);
	if (!t) {
		struct task_timers one = {};
		struct unit_key unit = cr->unit;

		one.at[0].entry = entry;
		one.at[0].tick = tick;
		bpf_map_update_elem(&TASK_TIMERS, &unit, &one, BPF_ANY);
		return 0;
	}
	/* Its own place when set again, else a free one, else that of the one due first. */
	for (u32 i = 0; i < TASK_TIMERS_MAX; i++) {
		if (t->at[i].entry == entry) {
			put = i;
			break;
		}
		if (!t->at[i].entry) {
			if (t->at[put].entry)
				put = i;
		} else if (t->at[put].entry && t->at[i].tick < t->at[put].tick) {
			put = i;
		}
	}
	if (put < TASK_TIMERS_MAX) {
		t->at[put].entry = entry;
		t->at[put].tick = tick;
	}
	return 0;
}

SEC("uprobe")
int up_tokio_timer_clear(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct task_timers *t;
	u64 entry;

	if (!req_where || !cr || cr->unit.kind != UNIT_TOKIO_TASK || !cr->unit.id)
		return 0;
	entry = c_arg(ctx, 1);
	t = bpf_map_lookup_elem(&TASK_TIMERS, &cr->unit);
	if (!t || !entry)
		return 0;
	for (u32 i = 0; i < TASK_TIMERS_MAX; i++) {
		if (t->at[i].entry == entry)
			t->at[i].entry = 0;
	}
	return 0;
}

/*
 * `unit` is woken by the thread `cr`, in its round of firing timers: by how
 * much the timer it waited for was late. Its timers due by the round are
 * fired, and not its any more: of them the one due last is what it still
 * waited for (one due before and left here was fired while the task ran).
 */
static __noinline u64 timer_late(const struct unit_key *unit, const struct carrier *cr)
{
	struct task_timers *t;
	u64 now, due = 0;
	bool fired = false;

	if (!unit || !cr)
		return 0;
	t = bpf_map_lookup_elem(&TASK_TIMERS, unit);
	if (!t)
		return 0;
	now = cr->timer_now;
	for (u32 i = 0; i < TASK_TIMERS_MAX; i++) {
		u64 tick = t->at[i].tick;

		if (!t->at[i].entry || tick > now)
			continue;
		t->at[i].entry = 0;
		fired = true;
		if (tick > due)
			due = tick;
	}
	return fired ? (now - due) * 1000000ULL : 0;
}

/*
 * A place a task leaves its waker at for whoever has something for it: the
 * AtomicWaker of a channel (tokio's own, and those of the `atomic-waker` and
 * `futures` crates, all of one shape), by its address -> the task that last
 * registered there, and the waker it left (both words, as Waker is laid
 * out). A channel's memory is given back when it is done with and the next
 * one made may be where it was: an address alone says only who listened at
 * some channel there. So the waker is looked for where it was left, and
 * once it is taken, the one it was for is taken to listen there only until
 * it leaves its thread to wait (`park`: its path's last_park then).
 */
struct listener {
	u64 id;
	u64 waker[2];
	u64 park;
	u64 taken;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct transport_key);
	__type(value, struct listener);
} TOKIO_LISTENERS SEC(".maps");

/*
 * AtomicWaker::register(&self, waker) / register_by_ref: the task this thread
 * polls found the channel empty and says where it is to be woken.
 */
SEC("uprobe")
int up_tokio_aw_register(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct transport_key key = {};
	struct listener l = {};

	if (!cr || !(cr->rt.flags & PROC_F_PARK) || cr->drv || cr->unit.kind != UNIT_TOKIO_TASK ||
	    !cr->unit.id)
		return 0;
	if (bpf_probe_read_user(l.waker, sizeof(l.waker), (void *)c_arg(ctx, 1)) || !l.waker[0] ||
	    !l.waker[1])
		return 0;
	key.addr = c_arg(ctx, 0);
	key.tgid = cr->unit.tgid;
	l.id = cr->unit.id;
	bpf_map_update_elem(&TOKIO_LISTENERS, &key, &l, BPF_ANY);
	return 0;
}

/*
 * AtomicWaker::wake(&self): a task has put something into the channel, for
 * the task that listens there. The waker itself is there only if that task
 * is waiting: one that is awake already (woken for an earlier message, or
 * running) takes this message without being woken, and nothing is scheduled
 * for it (up_tokio_wake). So whose work the listener does next is noted
 * here, by the channel, whether a wake follows or not: by the waker the
 * listener left, while it is there (this wake takes it); after, while the
 * task this wake took it for has not left its thread to wait since, and so
 * still has the channel it was woken from. Not: a task that left the channel
 * and went on, and whatever channel was made where that one was, whose own
 * listener has not been polled yet (its waker slot is empty, as is one taken).
 * The waker is at the start of the AtomicWaker or after its state word.
 */
SEC("uprobe")
int up_tokio_aw_wake(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct transport_key key = {};
	struct unit_path *p;
	struct listener *l;
	struct unit_key unit;
	u64 slot[3] = {};
	bool there;

	if (!cr || !(cr->rt.flags & PROC_F_PARK) || cr->drv || cr->unit.kind != UNIT_TOKIO_TASK ||
	    !cr->unit.id)
		return 0;
	key.addr = c_arg(ctx, 0);
	key.tgid = cr->unit.tgid;
	l = bpf_map_lookup_elem(&TOKIO_LISTENERS, &key);
	if (!l || l->id == cr->unit.id)
		return 0;
	if (bpf_probe_read_user(slot, sizeof(slot), (void *)key.addr))
		return 0;
	there = (slot[0] == l->waker[0] && slot[1] == l->waker[1]) ||
		(slot[1] == l->waker[0] && slot[2] == l->waker[1]);
	unit = tokio_task(cr->unit.tgid, l->id);
	p = path_of(&unit, false);
	if (!p || (!there && (!l->taken || p->last_park != l->park))) {
		bpf_map_delete_elem(&TOKIO_LISTENERS, &key);
		return 0;
	}
	if (there) {
		l->taken = 1;
		l->park = p->last_park;
	}
	path_woken_for(p, cr, &unit);
	return 0;
}

/*
 * runtime::scheduler::defer::Defer::defer(&self, waker): the task this
 * thread polls leaves its waker with the runtime, to be woken after the
 * poll: yield_now, and a task that has used up its budget (coop). The
 * runtime does that when the worker next looks at its drivers, which on a
 * busy one is dozens of other tasks' polls later; until then nothing says
 * the task is waiting to be run, and a request that yielded on a server
 * with no CPU to spare had 21 ms of its 32 put down to no reason at all.
 * The task waits for its turn from the moment it leaves (tokio_poll_leave).
 */
SEC("uprobe")
int up_tokio_defer(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);

	if (cr && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id)
		cr->deferred = 1;
	return 0;
}

/*
 * The unit on `cr`'s thread wakes `wakee`. If `wakee` is a request's own
 * and the waker, which is no request's own, has just read the answer of a
 * call, the call was that request's: the answer is handed to the one that
 * asked.
 * Who a call is for is first taken from who woke its writer (works_for),
 * and that is not always seen: tokio schedules a task once however often it
 * is woken before it runs, so of two wakes only the first is seen. The task
 * that owns a pooled connection is woken by a handler when it lets go of
 * the answer before, and again, unseen, when the next request is sent: the
 * call would be the request's that is over. A task woken while it runs is
 * scheduled again by its own thread, with nothing to say who woke it. So
 * the hand-over says, and what the call was given to before is taken back.
 * Not a call sent before the request began (a connection that is only read
 * from, whose reader wakes whoever listens), nor one that more than one
 * request wrote of.
 */
/*
 * Why a request's task the I/O driver wakes waited: for the socket its last
 * call found nothing on, by whose it is (units.h: park_on_socket). Where
 * that is only the socket it used last, it counts if data arrived on it
 * since the task left; otherwise what it waited for is not known, and
 * stays PARK_NET.
 */
static __always_inline u8 tokio_io_why(const struct unit_path *p, u64 req_sk)
{
	u64 sk = p ? p->parked_sk : 0;

	if (!sk)
		return PARK_NET;
	if (p->sk_guess) {
		struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &sk);

		if (!c || c->rx_ns <= p->park_ns)
			return PARK_NET;
	}
	return park_on_socket(sk, req_sk);
}

static __always_inline void down_handed_back(struct carrier *cr, const struct unit_key *wakee)
{
	struct req_state *req, *was;
	struct unit_path *w;
	struct binding *b;
	struct conn *c;
	u64 sk, at;

	if (cr->req_id && cr->source != SRC_SPAWN)
		return;
	w = path_of(&cr->unit, false);
	if (!w || !w->rd_run || !w->rd_sk)
		return;
	sk = w->rd_sk;
	c = bpf_map_lookup_elem(&REQ_CONNS, &sk);
	if (!c || c->cls != CONN_DOWN || c->mixed || !c->sent_ns || c->read_ns <= c->sent_ns)
		return;
	b = bpf_map_lookup_elem(&UNIT_BINDING, wakee);
	if (!b || !b->req_id || b->source == SRC_SPAWN || b->req_id == c->owner_req)
		return;
	req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
	if (!req || c->sent_ns < req->start_ns)
		return;
	at = c->read_ns;
	was = c->charged ? bpf_map_lookup_elem(&REQ_TABLE, &c->owner_req) : NULL;
	if (was) {
		/* All that the reads so far gave it (down_charge). */
		__sync_fetch_and_sub(&was->down_calls, 1);
		__sync_fetch_and_sub(&was->down_wait_ns, at - c->sent_ns);
		__sync_fetch_and_sub(&was->down_service_ns, c->read_answer_ns - c->sent_ns);
		__sync_fetch_and_sub(&was->down_transfer_ns,
				     c->read_arrived_ns - c->read_answer_ns);
	}
	c->owner_req = b->req_id;
	c->read_ns = 0;
	down_charge(c, req, at);
}

SEC("uprobe")
int up_tokio_wake(struct pt_regs *ctx)
{
	struct carrier *cr = carrier_of_current(false);
	struct unit_path *p;
	struct req_state *req;
	struct binding *b;
	struct unit_key unit;
	u64 now, id, off;
	u32 tgid = cur_pid_tgid() >> 32;
	u8 why;

	id = tokio_header_id(c_arg(ctx, 1), NULL);
	if (!id)
		return 0;
	unit = tokio_task(tgid, id);
	now = bpf_ktime_get_boot_ns();
	/*
	 * Scheduled by the thread that polls it, before the poll is over: it
	 * was woken while it ran, and the runtime, done with its future, puts
	 * it back to be run again. It has left this thread here, not where
	 * the poll's function returns: another thread may take it and poll it
	 * before that. From here it waits for its turn, as one that yielded
	 * does (up_tokio_defer).
	 */
	if (cr && cr->poll_hdr && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id == id) {
		struct unit_key none = tokio_task(tgid, 0);

		cr->deferred = 1;
		tokio_task_waits(cr, now);
		cr->deferred = 0;
		unit_set(cr, &none, now);
		return 0;
	}
	/*
	 * Every task's path (request/path.h): woken by the task this thread
	 * polls, or by the I/O driver this thread runs for a socket.
	 */
	p = NULL;
	if (cr && (cr->rt.flags & PROC_F_PARK)) {
		if (cr->drv == DRV_IO)
			p = path_wake(&unit, NULL, cr, now);
		else if (!cr->drv && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id)
			p = path_wake(&unit, &cr->unit, NULL, now);
		else
			p = path_wake(&unit, NULL, NULL, now);
		/*
		 * Not a task that is scheduled again by its own thread because it
		 * was woken while it ran: who woke it then is not seen here.
		 */
		if (!cr->drv && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id &&
		    cr->unit.id != id) {
			down_handed_back(cr, &unit);
			path_woken_for(p, cr, &unit);
		}
		/* A timer woke it: its own wait for one, for what it wakes in turn (request/path.h). */
		if (cr->drv == DRV_TIME && p && p->woken_ns == now && now > p->park_ns) {
			tl_credit(&unit, TL_SLEEP, p->park_ns, now, now - p->park_ns);
			p->tl_last[TL_SLEEP] = now;
		}
	}
	b = bpf_map_lookup_elem(&UNIT_BINDING, &unit);
	/* Only a request's own task, while it is off every thread. */
	off = b ? off_since(b) : 0;
	if (!b || b->source == SRC_SPAWN || !off || b->woke)
		return 0;
	if (p && p->deferred)
		why = PARK_QUEUE;
	else if (!cr)
		why = PARK_OTHER;
	else if (cr->drv == DRV_IO)
		why = tokio_io_why(p, b->req_sk);
	else if (cr->drv == DRV_TIME)
		why = PARK_SLEEP;
	else if (cr->unit.kind == UNIT_TOKIO_TASK)
		why = cr->in_blocking ? PARK_BLOCKING : PARK_TASK;
	else
		why = PARK_OTHER;
	req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
	/*
	 * Of the wait, what its waker's path waited for a CPU is not `why`'s,
	 * nor what another unit of the request did meanwhile (units.h: park_own).
	 */
	/*
	 * Off from now, waiting to be run. Unless the leave was taken back
	 * meanwhile (unit_off): it was polled again before its thread had said
	 * it left, and is on a thread.
	 */
	if (__sync_val_compare_and_swap(&b->off_ns, off, now) != off)
		return 0;
	if (req && now > off) {
		u64 own = park_own(req, b, now - off);
		u64 waker = p && p->woken_ns == now ? path_waker(req, p, off, now, own) : 0;
		u64 rest = own > waker ? own - waker : 0, late = 0;

		/* A timer that fired late: the wait since it was due is the runtime not getting to it. */
		if (req_where && cr && cr->drv == DRV_TIME)
			late = timer_late(&unit, cr);
		if (late > rest)
			late = rest;
		if (late) {
			__sync_fetch_and_add(&req->park[PARK_BUSY], late);
			__sync_fetch_and_add(&req->at_run_ns, late);
			bump(TIMER_LATE);
			bump_by(TIMER_LATE_NS, late);
		}
		if (rest > late)
			__sync_fetch_and_add(&req->park[why], rest - late);
		/*
		 * All of it but that, whatever its reason, where the task was when
		 * it left, with what woke it: a driver, or this thread in the
		 * middle of what the task waited for, whose stack says what that
		 * was (request/waits.h). Not when the thread that last polled the
		 * task wakes it before it polls another: the task asked to be run
		 * again itself (yield_now leaves its waker to the runtime, which
		 * wakes it once the poll is over), and the stack is the runtime's
		 * own every time. Nor one that yielded (up_tokio_defer): it waited
		 * for nothing but its turn, from when it left, and all of that is
		 * its wait to be run, however late the runtime got to the wake.
		 */
		if (req_where && own > late && p && p->deferred) {
			__sync_fetch_and_add(&req->at_run_ns, own - late);
		} else if (req_where && own > late) {
			bool polls = cr && cr->unit.kind == UNIT_TOKIO_TASK && cr->unit.id;
			u8 by = why == PARK_QUEUE ? WOKEN_ITSELF :
				why == PARK_SLEEP ? WOKEN_TIMER :
				why == PARK_NET || why == PARK_CLIENT || why == PARK_DOWN ?
						    WOKEN_NET :
				cr && !polls && cr->left_task == id ? WOKEN_ITSELF :
				why == PARK_TASK		    ? WOKEN_TASK :
				why == PARK_BLOCKING		    ? WOKEN_BLOCKING :
								      WOKEN_OTHER;

			wait_add(req, &unit, own - late, by,
				 by >= WOKEN_TASK && by != WOKEN_ITSELF ? wait_stack(ctx, tgid) :
									  0);
		}
		b->cov0 = req_cov(req);
	}
	b->off_why = PARK_QUEUE;
	b->woke = 1;
	return 0;
}

#endif
