/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Execution units: which request a thread or runtime unit works for, and
 * how its CPU, run-queue and sleeping time is given to that request.
 */
#ifndef BLAME_REQUEST_UNITS_H
#define BLAME_REQUEST_UNITS_H

/* A thread is its own unit until its process turns out to have a runtime. */
static __always_inline struct unit_key thread_unit(u32 tgid, u32 tid)
{
	struct unit_key unit = {};

	unit.tgid = tgid;
	unit.kind = UNIT_THREAD;
	unit.id = tid;
	return unit;
}

static __always_inline struct carrier *carrier_of_current(bool create)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct carrier *cr;

	cr = bpf_task_storage_get(&REQ_CARRIER, task, 0,
				  create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
	if (!cr) {
		if (create)
			bump(REQ_CARRIER_FAILED);
		return NULL;
	}
	if (cr->unit.kind == 0) {
		u64 pid_tgid = cur_pid_tgid();

		cr->unit = thread_unit(pid_tgid >> 32, (u32)pid_tgid);
		cr->self_tid = (u32)pid_tgid;
		/*
		 * Created from a call the thread is making, so it is running;
		 * one made when the thread was (req_wakeup_new) knows since when.
		 */
		if (!cr->on_ns)
			cr->on_ns = bpf_ktime_get_boot_ns();
	}
	return cr;
}

/*
 * The parts of a stretch of time are SEG_CPU to SEG_MAX - 1: these go
 * through all of them, so that a part added to the enum is not missed.
 */
static __always_inline bool acc_empty(const struct seg_acc *acc)
{
	u64 any = 0;

#pragma unroll
	for (int i = 0; i < SEG_MAX; i++)
		any |= acc->ns[i];
	return !any;
}

static __always_inline u64 acc_total(const struct seg_acc *acc)
{
	u64 total = 0;

#pragma unroll
	for (int i = 0; i < SEG_MAX; i++)
		total += acc->ns[i];
	return total;
}

/* Add `acc` to `to`, which threads on other CPUs add to as well. */
static __always_inline void acc_add_to(struct seg_acc *to, const struct seg_acc *acc)
{
#pragma unroll
	for (int i = 0; i < SEG_MAX; i++)
		__sync_fetch_and_add(&to->ns[i], acc->ns[i]);
	if (acc->reclaim_ns)
		__sync_fetch_and_add(&to->reclaim_ns, acc->reclaim_ns);
}

static __always_inline void acc_clear(struct seg_acc *acc)
{
	__builtin_memset(acc, 0, sizeof(*acc));
}

/*
 * Move accumulated time into a request. Threads on other CPUs do the same.
 * False if the request is gone.
 */
static __always_inline bool req_add(u64 req_id, struct seg_acc *acc, u8 source)
{
	struct req_state *req;
	u64 total;

	if (acc_empty(acc))
		return true;
	total = acc_total(acc);
	req = bpf_map_lookup_elem(&REQ_TABLE, &req_id);
	if (!req) {
		/*
		 * A handler the runtime pointed out goes on for a moment after
		 * the response has left (it returns, it is dropped): expected.
		 * Work spawned for a request may run on in the background.
		 */
		if (source == SRC_SPAWN)
			bump_by(HELPER_LATE_NS, total);
		else if (source != SRC_RUNTIME)
			bump(REQ_LATE_TIME);
		acc_clear(acc);
		return false;
	}
	if (source == SRC_SPAWN) {
		acc_add_to(&req->helper, acc);
		acc_clear(acc);
		return true;
	}
	/* After the last write of a response that ends with the connection: its own only if it writes again. */
	if (req->eof_tail) {
		acc_add_to(&req->tail, acc);
		acc_clear(acc);
		return true;
	}
	acc_add_to(&req->acc, acc);
	if (source == SRC_RETRO)
		__sync_fetch_and_add(&req->retro_ns, total);
	else
		__sync_fetch_and_add(&req->observed_ns, total);
	acc_clear(acc);
	return true;
}

/*
 * All the time a request has been given so far by its own units: on a CPU,
 * waiting for one, asleep on their threads, and off every thread by why.
 * More than one unit can be a request's own at once (Go's reverse proxy: the
 * handler waits on a channel while the transport's goroutine, which reads the
 * request's body from the client, waits for the network), and their waits
 * overlap: a unit's wait counts less what the request was given meanwhile, so
 * each moment off every thread has one reason, the innermost wait's, which
 * ends first.
 */
static __always_inline u64 req_cov(const struct req_state *req)
{
	u64 sum = acc_total(&req->acc);

#pragma unroll
	for (int i = 0; i < PARK_MAX; i++)
		sum += req->park[i];
	return sum;
}

/*
 * Since when a unit has been off every thread (0: it is on one), read once.
 * The thread that left it takes that back when it finds the unit was taken
 * meanwhile (unit_off), on another CPU than a reader's: a reader that looks
 * at it twice can find a time first and 0 after, and count a wait from 0.
 */
static __always_inline u64 off_since(struct binding *b)
{
	return __sync_fetch_and_add(&b->off_ns, 0);
}

/* Of a unit's wait of `gone` ns that ends now, what no other unit of its request accounted for. */
static __always_inline u64 park_own(const struct req_state *req, const struct binding *b, u64 gone)
{
	u64 cov = req_cov(req);
	u64 other = cov > b->cov0 ? cov - b->cov0 : 0;

	return gone > other ? gone - other : 0;
}

static __always_inline void add_time(struct carrier *cr, u32 seg, u64 ns)
{
	if (seg >= SEG_MAX)
		return;
	/*
	 * The checked register is the one used: compiled, the check and the
	 * index can be two copies of seg, and verifiers before 6.2 do not carry
	 * the bound from one to the other.
	 */
	barrier_var(seg);
	if (cr->req_id)
		cr->acc.ns[seg] += ns;
	else
		cr->pend.ns[seg] += ns;
	/* A thread of an OpenMP team between its pieces of work (runtime/omp.h). */
	if (seg == SEG_CPU && cr->omp_team && !cr->req_id)
		bump_by(OMP_TEAM_IDLE_CPU_NS, ns);
}

/*
 * A thread of an OpenMP team (runtime/omp.h) that works for no request right
 * now waited for a CPU from `from` to `now`. If the thread whose team it is
 * has a region open, it was most likely woken for it: the wait is kept, and
 * is the region's once the thread takes up a piece of its work (up_omp_fn).
 * Not before: libgomp wakes a whole team for a region that needs part of it
 * and sends the rest away, and a thread on its way back to idle waits too.
 */
static __always_inline void omp_team_wait(struct carrier *cr, u64 from, u64 now)
{
	struct omp_key key = { .at = cr->omp_team, .tgid = cr->unit.tgid };
	struct omp_region *open = bpf_map_lookup_elem(&OMP_OPEN, &key);

	if (!open)
		return;
	if (from < open->open_ns)
		from = open->open_ns;
	if (now <= from)
		return;
	if (cr->omp_wait_open != open->open_ns) {
		cr->omp_wait_open = open->open_ns;
		cr->omp_wait_ns = 0;
	}
	cr->omp_wait_ns += now - from;
}

/*
 * The interrupt time of the current thread that has not been charged yet,
 * with what the stretch that is open has run so far if this is asked from
 * inside it.
 */
static __always_inline u64 irq_pending(struct carrier *cr, u64 now)
{
	u64 from = cr->irq_from;

	if (cr->irq_depth && from && now > from) {
		cr->irq_total += now - from;
		cr->irq_from = now;
	}
	return cr->irq_total - cr->irq_seen;
}

/*
 * The time up to now is nobody's: so are the interrupts in it. Out of line,
 * as settle_cpu_do.
 */
static __noinline int irq_skip(struct carrier *cr, u64 now)
{
	if (!cr)
		return 0;
	irq_pending(cr, now);
	cr->irq_seen = cr->irq_total;
	return 0;
}

/*
 * Charge the time on a CPU up to now, before the binding changes: what its
 * CPU spent handling interrupts meanwhile as that, the rest as the thread's
 * own. The two add up to the time gone by, whatever came in between this
 * program's reading of the clock and here: an interrupt that did is after
 * `now`, and what of it does not fit before `now` stays for the next time.
 * Never backwards: a program that read the clock before one that has
 * settled since (one that ran in an interrupt) has nothing left to charge.
 * Out of line: it is inlined into programs whose frames have no room to spare.
 */
static __noinline int settle_cpu_do(struct carrier *cr, u64 now)
{
	u64 gone, irq;

	if (!cr || !cr->on_ns || now <= cr->on_ns)
		return 0;
	gone = now - cr->on_ns;
	irq = irq_pending(cr, now);
	if (irq > gone)
		irq = gone;
	cr->irq_seen += irq;
	if (irq)
		add_time(cr, SEG_IRQ, irq);
	if (gone > irq)
		add_time(cr, SEG_CPU, gone - irq);
	if (gone > irq && cr->memstall) {
		if (cr->req_id)
			cr->acc.reclaim_ns += gone - irq;
		else
			cr->pend.reclaim_ns += gone - irq;
	}
	cr->on_ns = now;
	return 0;
}

static __always_inline void settle_cpu(struct carrier *cr, u64 now)
{
	if (cr->on_ns && now > cr->on_ns)
		settle_cpu_do(cr, now);
}

/* Whether a unit's binding has to outlive its stay on one thread. */
static __always_inline bool unit_moves(const struct unit_key *unit)
{
	return unit->kind == UNIT_GOROUTINE || unit->kind == UNIT_TOKIO_TASK;
}

static __always_inline void unbind(struct carrier *cr)
{
	/* A key on the stack: verifiers before 6.2 take none in a global function's argument (unbind_once). */
	struct unit_key unit;

	if (!cr->req_id)
		return;
	req_add(cr->req_id, &cr->acc, cr->source);
	unit = cr->unit;
	if (unit_moves(&unit))
		bpf_map_delete_elem(&UNIT_BINDING, &unit);
	cr->req_id = 0;
	cr->req_sk = 0;
	cr->source = SRC_NONE;
}

/*
 * unbind() as a global function, checked once on its own: for a loop that
 * may unbind at any of its turns (http1.h: on_client_write), where inlined
 * it was walked again at every one.
 */
__noinline int unbind_once(struct carrier *cr)
{
	if (cr)
		unbind(cr);
	return 0;
}

/*
 * The request an unbound thread was handed work of (carrier.relay_req), if
 * it is still in flight: a thread it wakes is handed that work in turn.
 */
static __always_inline u64 relay_of(struct carrier *waker)
{
	u64 id = waker->relay_req;

	if (id && !bpf_map_lookup_elem(&REQ_TABLE, &id))
		waker->relay_req = id = 0;
	return id;
}

/*
 * The binding of `cr`'s unit to the request it read, `req_id` on socket
 * `sk`, on thread `tid`. A global function, so that the binding it builds
 * is on a frame of its own: in the parsers it was on theirs, which a TLS
 * read's chain of calls has at its deepest (512 bytes in all). The thread
 * is the caller's to find, for the same reason (pidns_nested).
 */
__noinline int bind_observed_unit(struct carrier *cr, u64 req_id, u64 sk, u32 tid)
{
	/* A key on the stack: verifiers before 6.2 take none in a global function's argument (unbind_once). */
	struct unit_key unit;
	struct binding b = {};

	if (!cr)
		return 0;
	unit = cr->unit;
	if (!unit_moves(&unit))
		return 0;
	b.req_id = req_id;
	b.req_sk = sk;
	b.source = SRC_OBSERVED;
	/*
	 * It is on this thread: it read the request here, and has been
	 * running since the thread's time was last settled.
	 */
	b.on_tid = tid;
	if (cr->on_ns) {
		b.since = cr->on_ns;
		b.doing = BIND_RUNNING;
		b.memstall = cr->memstall;
	}
	bpf_map_update_elem(&UNIT_BINDING, &unit, &b, BPF_ANY);
	return 0;
}

/* The unit read the request itself. What it did before was not for it. */
static __always_inline void bind_observed(struct carrier *cr, u64 req_id, u64 sk)
{
	unbind(cr);
	acc_clear(&cr->pend);
	cr->relay_req = 0;
	cr->req_id = req_id;
	cr->req_sk = sk;
	cr->source = SRC_OBSERVED;
	if (unit_moves(&cr->unit))
		bind_observed_unit(cr, req_id, sk, (u32)cur_pid_tgid());
}

/*
 * The process's entry in REQ_PROCS, refreshed when user space changed it.
 * A thread can get here before the entry is there (probes are attached to
 * a process before its entry is written): it asks again until it is.
 */
static __always_inline void carrier_cfg(struct carrier *cr)
{
	if (cr->rt_gen != rt_gen) {
		struct proc_cfg *cfg = bpf_map_lookup_elem(&REQ_PROCS, &cr->unit.tgid);

		if (!cfg)
			return;
		cr->rt = *cfg;
		cr->rt_gen = rt_gen;
	}
}

/*
 * Where a request's own goroutine was while it was on no thread (Go, with
 * the park and execute probes, which say exactly when it leaves a thread
 * and when it is back). Its binding holds since when and why it left: why it
 * parked, set by the park probe; if it left without parking (preempted,
 * yielding, back from a syscall whose P was taken), it was waiting to be
 * run again. When it is back, that time goes
 * to the request. Units spawned for a request run beside its handler: their
 * waits are not the handler's, and are not counted.
 */
static __always_inline bool park_followed(const struct carrier *cr)
{
	return (cr->rt.flags & PROC_F_PARK) &&
	       (cr->unit.kind == UNIT_GOROUTINE || cr->unit.kind == UNIT_TOKIO_TASK);
}

/*
 * Probes in the runtime report every switch (PROC_F_UNIT_PROBES, and Go's
 * PROC_F_GO_EXECUTE): when a
 * request's handler first ran for it and when it last left its thread are
 * exact, and give the parts of the request it was not in its handler's
 * hands (request_event.before_handler_ns, after_handler_ns).
 */
static __always_inline bool switches_exact(const struct carrier *cr)
{
	return cr->rt.flags & (PROC_F_UNIT_PROBES | PROC_F_GO_EXECUTE);
}

/*
 * What a unit leaving its thread notes of its request, to tell when it is
 * back what was its own wait (park_own) and whether it waited for its
 * helpers (request/core.h). Out of line: unit_off is inlined into programs
 * whose frames have no room to spare.
 */
static __noinline int unit_off_note(struct binding *b, const struct carrier *cr, u64 now)
{
	struct req_state *req;

	if (!b || !cr)
		return 0;
	req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
	/* With what this thread has for the request and has not handed it yet. */
	b->cov0 = (req ? req_cov(req) : 0) + acc_total(&cr->acc) +
		  (cr->on_ns && now > cr->on_ns ? now - cr->on_ns : 0);
	b->hcov0 = req ? acc_total(&req->helper) : 0;
	if (req && b->source == SRC_RUNTIME) {
#pragma unroll
		for (int k = 0; k < TL_KINDS; k++)
			req->helper_wait0[k] = req->helper_wait[k];
	}
	return 0;
}

/* The thread's unit leaves it now (`why`: if no probe said it parked). */
static __always_inline void unit_off(struct carrier *cr, u64 now, u8 why)
{
	bool park = park_followed(cr), exact = switches_exact(cr), other;
	struct binding *b;
	u64 taken;

	if (!cr->req_id || !unit_moves(&cr->unit) || (!park && !exact))
		return;
	b = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);
	if (!b)
		return;
	/*
	 * Whether another thread has it (or had it and left it), then whether
	 * it took it from this one: the taker writes those in the other order,
	 * with a barrier between (unit_on), so a take is seen if its owner is.
	 */
	other = b->off_ns || (b->on_tid && b->on_tid != (u32)cur_pid_tgid());
	taken = __sync_fetch_and_add(&b->taken_ns, 0);
	/*
	 * Taken by another thread after this one left it (`now`), before this
	 * one got to say so: kept off its CPU in between, inside the probe.
	 * The unit waited to be run from `now` to the take.
	 */
	if (taken && cr->self_tid && b->taken_from == cr->self_tid) {
		if (park && taken > now) {
			struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);

			if (req)
				__sync_fetch_and_add(&req->park[PARK_QUEUE], taken - now);
		}
		b->taken_ns = 0;
		return;
	}
	if (other)
		return;
	if ((park && b->source != SRC_SPAWN) || (exact && b->source == SRC_RUNTIME)) {
		b->off_why = why;
		b->doing = BIND_OFF;
		unit_off_note(b, cr, now);
		/*
		 * A take can still come in between the look above and here (this
		 * thread kept off its CPU inside the probe): the taker found the
		 * unit on, and an off written after it would stand for the rest of
		 * the request, the unit's later runs and its last leave on the
		 * other thread unseen (that one finds it off already). So the off
		 * is written first, with a barrier, and the take looked for after:
		 * the taker writes taken_ns first and reads off_ns last (unit_on),
		 * so one of the two sees the other. Taken unseen by the taker: the
		 * off is taken back, as if the take had been seen above. Seen by it
		 * (it is 0 again): the taker counted the wait from it.
		 */
		__sync_lock_test_and_set(&b->off_ns, now);
		taken = __sync_fetch_and_add(&b->taken_ns, 0);
		if (!taken || !cr->self_tid || b->taken_from != cr->self_tid)
			return;
		if (__sync_val_compare_and_swap(&b->off_ns, now, 0) == now) {
			__sync_val_compare_and_swap(&b->doing, BIND_OFF, BIND_RUNNING);
			if (park && taken > now) {
				struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);

				if (req)
					__sync_fetch_and_add(&req->park[PARK_QUEUE], taken - now);
			}
		}
		b->taken_ns = 0;
	}
}

/*
 * The thread a request's unit is on says what it does with it from now on,
 * and hands the request what it has done so far.
 */
static __always_inline void unit_doing(struct carrier *cr, u64 now, u8 doing)
{
	struct binding *b;

	if (!cr->req_id || !unit_moves(&cr->unit) || !cr->self_tid || cr->taken)
		return;
	b = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);
	if (b && b->on_tid == cr->self_tid && !b->off_ns) {
		b->since = now;
		b->doing = doing;
		b->irq_open = 0;
		b->memstall = cr->memstall;
	}
	if (!req_add(cr->req_id, &cr->acc, cr->source))
		unbind(cr);
}

/*
 * The CPU of the current thread begins to handle an interrupt, or is done
 * with one. An interrupt can come in while the work another left is being
 * done: the time from the first's beginning to the end of the last is one
 * stretch. It is the request's too (its thread could not go on meanwhile),
 * as time of a kind of its own.
 *
 * These run in the middle of anything, the other programs here included,
 * which read the clock once and then change what the thread has: so they
 * change none of it. They add up the stretches (irq_total), and whoever
 * charges the thread's time on a CPU takes them out of it (settle_cpu).
 * And they can interrupt each other, a device's handler the work another
 * left: the depth is raised before the clock is read and lowered after the
 * stretch is counted, so one that comes in between finds a stretch open
 * and only counts itself in and out.
 */
static __always_inline void irq_enter(void)
{
	struct carrier *cr = carrier_of_current(false);

	/* Not on a CPU by its own account: followed from its next switch on. */
	if (!cr || !cr->on_ns)
		return;
	if (cr->irq_depth) {
		if (cr->irq_depth < 255)
			cr->irq_depth++;
		return;
	}
	cr->irq_from = 0;
	cr->irq_depth = 1;
	cr->irq_from = bpf_ktime_get_boot_ns();
}

static __always_inline void irq_leave(void)
{
	struct carrier *cr = carrier_of_current(false);
	u64 now, from, ns;

	/* 0: begun before the programs were on, or before the thread was followed. */
	if (!cr || !cr->irq_depth)
		return;
	if (cr->irq_depth > 1) {
		cr->irq_depth--;
		return;
	}
	from = cr->irq_from;
	cr->irq_from = 0;
	now = bpf_ktime_get_boot_ns();
	ns = from && now > from ? now - from : 0;
	cr->irq_total += ns;
	/*
	 * A unit's request can end on another thread, which counts what this
	 * one has been doing since it last said (request/core.h): how much of
	 * that was this.
	 */
	if (ns && cr->req_id && unit_moves(&cr->unit) && cr->self_tid && !cr->taken) {
		struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);

		if (b && b->on_tid == cr->self_tid && !b->off_ns && b->doing == BIND_RUNNING &&
		    ns < (u32)-1 - b->irq_open)
			__sync_fetch_and_add(&b->irq_open, (u32)ns);
	}
	cr->irq_depth = 0;
}

/* `b`, the binding of the unit the thread runs from now on: it is back. */
static __always_inline void unit_on(const struct carrier *cr, struct binding *b, u64 now)
{
	struct req_state *req;
	u64 off;
	u8 why;

	if (!b)
		return;
	/* The thread it was taken from has it again: that is over. */
	if (b->taken_ns && b->taken_from == (u32)cur_pid_tgid())
		b->taken_ns = 0;
	/* On a thread by its own account, and that thread is not this one. */
	if (!b->off_ns && b->on_tid && b->on_tid != (u32)cur_pid_tgid()) {
		u32 doing = b->doing;
		u8 paid = 0;

		/*
		 * That thread is off its CPU: the unit has waited to be run since
		 * it left the CPU. Counted now, not when that thread gets a CPU
		 * again: by then the request may be over.
		 */
		if ((doing == BIND_WAITING || doing == BIND_ASLEEP) && b->since && now > b->since &&
		    __sync_val_compare_and_swap(&b->doing, doing, BIND_TAKEN) == doing) {
			struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);

			if (req && park_followed(cr))
				__sync_fetch_and_add(&req->park[PARK_QUEUE], now - b->since);
			paid = 1;
		}
		/*
		 * The take is seen by that thread on another CPU, which reads
		 * taken_paid once it sees taken_ns: the rest first, taken_ns
		 * last, with a barrier.
		 */
		b->taken_from = b->on_tid;
		b->taken_paid = paid;
		__sync_lock_test_and_set(&b->taken_ns, now);
	}
	b->on_tid = (u32)cur_pid_tgid();
	b->since = now;
	b->irq_open = 0;
	b->memstall = cr->memstall;
	b->doing = BIND_RUNNING;
	if (b->source == SRC_RUNTIME && !b->ran && switches_exact(cr)) {
		b->ran = 1;
		req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
		if (req && !req->handler_on_ns) {
			/*
			 * This run of it, if the thread is still in the one its
			 * runtime put it on (it may be named from inside it), and
			 * when it was made runnable before, as its path says
			 * (path_run).
			 */
			bool run = cr->run_at && cr->run_at <= now && cr->run_unit == cr->unit.id &&
				   cr->run_woken && cr->run_woken <= cr->run_at;

			/* Spawned for the request: all its waits for a thread are the request's. */
			if (run && cr->run_spawned && cr->run_spawned >= req->start_ns) {
				req->handler_queued_ns = cr->run_queued;
				req->handler_queued_known = 1;
			} else if (run) {
				u64 from = cr->run_woken > req->start_ns ? cr->run_woken :
									   req->start_ns;

				req->handler_queued_ns = cr->run_at > from ? cr->run_at - from : 0;
				req->handler_queued_known = 1;
			}
			req->handler_on_ns = now;
		}
	}
	off = off_since(b);
	b->woke = 0;
	/*
	 * Its wait since it left is counted by whoever ends it: here, or by
	 * the thread that left it, which takes the leave back when the unit
	 * was taken before it had said so (unit_off) and counts the wait up to
	 * the take itself. One of the two, by who changes off_ns first.
	 */
	if (!off || __sync_val_compare_and_swap(&b->off_ns, off, 0) != off)
		return;
	/* The leave stands: what it wrote before it (unit_off), this run comes after. */
	b->doing = BIND_RUNNING;
	why = b->off_why;
	if (park_followed(cr) && now > off && why < PARK_MAX) {
		req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
		if (req) {
			u64 own = park_own(req, b, now - off);

			if (own)
				__sync_fetch_and_add(&req->park[why], own);
		}
	}
}

/*
 * Another thread took the unit before this one said it had left it: a tokio
 * task becomes idle inside its poll, and can be polled again elsewhere while
 * this thread is kept off its CPU on its way out of the poll; a goroutine
 * queued on its way back from a system call can be run elsewhere before this
 * thread has gone on to anything else. What this thread did since then was
 * not the unit's. Called when the thread turns to another unit, before what
 * it ran is settled.
 */
static __always_inline void taken_settle(struct carrier *cr, u64 now)
{
	if (cr->taken) {
		/* It was off its CPU then, or left it since: settled there (req_switch). */
		cr->taken = 0;
		if (cr->on_ns && cr->on_ns < now) {
			cr->on_ns = now;
			irq_skip(cr, now);
		}
	} else if (unit_moves(&cr->unit) && cr->self_tid) {
		struct binding *was = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);

		if (was && was->taken_ns && was->taken_from == cr->self_tid) {
			if (was->taken_ns >= now) {
				/*
				 * It left before the unit was taken, and gets to
				 * say so only now: the unit waited to be run in
				 * between, and nothing is to be taken back.
				 */
				struct req_state *req =
					bpf_map_lookup_elem(&REQ_TABLE, &was->req_id);

				if (req && park_followed(cr))
					__sync_fetch_and_add(&req->park[PARK_QUEUE],
							     was->taken_ns - now);
				was->taken_ns = 0;
				return;
			}
			/* It was running then: the unit's until then, nobody's since. */
			if (cr->on_ns && was->taken_ns > cr->on_ns)
				settle_cpu(cr, was->taken_ns);
			was->taken_ns = 0;
			if (cr->on_ns && cr->on_ns < now) {
				cr->on_ns = now;
				irq_skip(cr, now);
			}
		}
	}
}

static __noinline int rs_tx_park(struct carrier *cr);

/*
 * A probe in the runtime says the thread runs `unit` from now on: what it
 * did until now was the previous unit's, and the new unit's binding is
 * taken over. Exact, unlike what unit_sync() has to work out.
 */
static __always_inline void unit_set(struct carrier *cr, const struct unit_key *unit, u64 now)
{
	struct binding *b = unit_moves(unit) ? bpf_map_lookup_elem(&UNIT_BINDING, unit) : NULL;
	u64 req_id = b ? b->req_id : 0;

	if (unit->kind == cr->unit.kind && unit->id == cr->unit.id && req_id == cr->req_id)
		return;
	taken_settle(cr, now);
	settle_cpu(cr, now);
	if (unit->kind != cr->unit.kind || unit->id != cr->unit.id) {
		unit_off(cr, now, PARK_QUEUE);
		/* What it gave rustls to send and has not written goes with it (tls/rustls.h). */
		if (cr->rs_tx)
			rs_tx_park(cr);
	}
	/*
	 * The request the thread was working for is gone: so is the binding
	 * that led to it, unless the unit has been handed another since (a
	 * pooled handler picks up its next request the moment it is done).
	 */
	if (cr->req_id && !req_add(cr->req_id, &cr->acc, cr->source) && unit_moves(&cr->unit)) {
		struct binding *old = bpf_map_lookup_elem(&UNIT_BINDING, &cr->unit);

		if (old && old->req_id == cr->req_id)
			bpf_map_delete_elem(&UNIT_BINDING, &cr->unit);
	}
	if (unit->kind != cr->unit.kind || unit->id != cr->unit.id)
		acc_clear(&cr->pend);
	cr->would_block = 0;
	cr->last_sk = 0;
	cr->unit = *unit;
	cr->req_id = req_id;
	cr->req_sk = b ? b->req_sk : 0;
	cr->source = b ? b->source : SRC_NONE;
	/*
	 * The thread it was on said it left later than `now`: this thread
	 * was kept off its CPU between reading the time and getting here, and
	 * the unit was still on the other thread meanwhile. It is this one's
	 * from then on.
	 */
	if (b && cr->on_ns) {
		u64 off = off_since(b);

		if (off > now) {
			cr->on_ns = off;
			irq_skip(cr, now);
		}
	}
	unit_on(cr, b, now);
}

/*
 * The runtime handed a request to `unit`: its time is the request's from
 * its next step on, wherever it runs. The request is shown with it.
 */
static __always_inline void bind_handler(const struct unit_key *unit, u64 req_id, u64 sk)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &req_id);
	struct binding b = {}, *old;

	if (!req)
		return;
	old = bpf_map_lookup_elem(&UNIT_BINDING, unit);
	/*
	 * Told a second time: Go starts a function over once it has grown the
	 * stack for it, and the probe at its entry is hit again. The binding
	 * holds what has happened since the first time (the handler ran).
	 */
	if (old && old->source == SRC_RUNTIME && old->req_id == req_id) {
		return;
	}
	/* A handler moving on from a request still in flight: it left that one now. */
	if (old && old->source == SRC_RUNTIME && old->ran && old->req_id != req_id) {
		struct req_state *prev = bpf_map_lookup_elem(&REQ_TABLE, &old->req_id);

		if (prev && !prev->handler_left_ns)
			prev->handler_left_ns = old->off_ns ? old->off_ns : bpf_ktime_get_boot_ns();
	}
	req->first_unit = *unit;
	b.req_id = req_id;
	b.req_sk = sk;
	b.source = SRC_RUNTIME;
	bpf_map_update_elem(&UNIT_BINDING, unit, &b, BPF_ANY);
}

/*
 * A unit bound to `req_id` (directly or as a helper) spawned `unit`: the new
 * unit works for the same request, as a helper, from its first step on and
 * wherever it runs, until the request is over. What it spawns in turn is
 * the request's too. The request is the one of the spawning unit at the
 * moment it spawned, not when the new unit first runs: by then a pooled
 * handler may have moved on to another request.
 */
static __always_inline void bind_spawned(const struct unit_key *unit, u64 req_id)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &req_id);
	struct binding b = {};

	if (!req)
		return;
	b.req_id = req_id;
	b.source = SRC_SPAWN;
	if (bpf_map_update_elem(&UNIT_BINDING, unit, &b, BPF_ANY))
		return;
	__sync_fetch_and_add(&req->helpers, 1);
	bump(SPAWN_FOLLOWED);
}

/*
 * Ask the runtime which unit `task` (the current thread) is running, and
 * take over that unit's binding. Runtimes switch units without telling the
 * kernel, so this is asked at every event, and when the answer has changed
 * the switch happened somewhere since the last event. Whose that stretch of
 * CPU time was:
 * - a unit, then the runtime itself (the thread is about to idle): the
 *   unit's. It ran until it parked; the scheduler found nothing after it.
 * - the runtime, then a unit: the unit's. It was picked up and got here.
 * - one unit, then another: the first parked and the second was resumed
 *   with no kernel event in between. If the second parked on a socket and is
 *   now repeating the call (`resumed`), it has done nothing else yet: the
 *   first unit's. If the first unit's last act was a socket call that found
 *   nothing to do, it parked right there: the second's. Otherwise where one
 *   stopped and the other started is not visible from here (a unit that
 *   computes and then parks on a lock, a channel or a timer, next to one
 *   resumed from the same): the stretch is charged to neither and added up
 *   in unit_cpu_unseen_ns.
 *
 * `in_call`: asked on entry to a socket call, which is where a unit that
 * parked on a socket picks up again.
 */
static __always_inline void unit_sync(struct carrier *cr, struct task_struct *task, u64 now,
				      bool in_call)
{
	bool resumed = false;
	struct unit_key unit = cr->unit;
	struct binding *b = NULL;
	u64 id, req_id;
	u8 kind;

	carrier_cfg(cr);
	/* Probes keep cr->unit exact; what the runtime would say is less so. */
	if (cr->rt.flags & PROC_F_UNIT_PROBES)
		return;
	if (cr->rt.runtime == RT_GO) {
		id = go_goid(&cr->rt, &cr->go_m, &cr->go_tid, task);
		/* Not told: the thread runs what it ran, as far as is known. */
		if (id == GO_GOID_UNKNOWN) {
			bump(UNIT_READ);
			return;
		}
		/*
		 * runtime.execute says exactly when a goroutine goes on a
		 * thread, and the thread's memory lags behind the probes: it
		 * still names a goroutine for a moment after runtime.gopark
		 * took the thread off it, and names none for the first
		 * instructions of runtime.execute, after its probe put one
		 * on. An event in that moment (the thread preempted on its
		 * way back from the probe) must not undo what the probe
		 * said. So memory never puts a thread on a goroutine here,
		 * and does not take it off one while the thread is at the
		 * start of runtime.execute.
		 */
		if (cr->rt.flags & PROC_F_GO_EXECUTE) {
			if (id && !(cr->unit.kind == UNIT_GOROUTINE && cr->unit.id == id)) {
				bump(UNIT_READ);
				return;
			}
			if (!id && cr->go_execute_pc) {
				u64 pc = go_user_pc(task);

				if (pc >= cr->go_execute_pc &&
				    pc < cr->go_execute_pc + GO_EXECUTE_HEAD) {
					bump(UNIT_READ);
					return;
				}
			}
		}
		kind = UNIT_GOROUTINE;
	} else if (cr->rt.runtime == RT_TOKIO) {
		id = tokio_task_id(&cr->rt, task);
		kind = UNIT_TOKIO_TASK;
	} else {
		return;
	}
	bump(UNIT_READ);
	unit.kind = id ? kind : UNIT_RUNTIME;
	unit.id = id;
	if (id)
		b = bpf_map_lookup_elem(&UNIT_BINDING, &unit);
	req_id = b ? b->req_id : 0;
	if (b && b->io_parked) {
		resumed = true;
		if (in_call)
			b->io_parked = 0;
	}
	if (unit.kind == cr->unit.kind && unit.id == cr->unit.id && req_id == cr->req_id)
		return;
	taken_settle(cr, now);
	if (unit_moves(&cr->unit)) {
		if (unit.kind == UNIT_RUNTIME || (unit.id != cr->unit.id && resumed)) {
			settle_cpu(cr, now);
		} else if (unit.id != cr->unit.id && !cr->would_block && cr->on_ns &&
			   now > cr->on_ns) {
			bump_by(UNIT_CPU_UNSEEN_NS, now - cr->on_ns);
			cr->on_ns = now;
			irq_skip(cr, now);
		}
	}
	cr->would_block = 0;
	cr->last_sk = 0;
	/* What was settled stays with the unit seen before; a binding to a request that is gone is dropped. */
	if (cr->req_id && !req_add(cr->req_id, &cr->acc, cr->source) && unit_moves(&cr->unit))
		bpf_map_delete_elem(&UNIT_BINDING, &cr->unit);
	if (unit.kind != cr->unit.kind || unit.id != cr->unit.id) {
		acc_clear(&cr->pend);
		unit_off(cr, now, PARK_QUEUE);
	}
	cr->unit = unit;
	cr->req_id = req_id;
	cr->req_sk = b ? b->req_sk : 0;
	cr->source = b ? b->source : SRC_NONE;
	settle_cpu(cr, now);
	/*
	 * The thread it was on said it left later than `now`: this thread
	 * was kept off its CPU between reading the time and getting here, and
	 * the unit was still on the other thread meanwhile. It is this one's
	 * from then on.
	 */
	if (b && cr->on_ns) {
		u64 off = off_since(b);

		if (off > now) {
			cr->on_ns = off;
			irq_skip(cr, now);
		}
	}
	unit_on(cr, b, now);
}

#endif
