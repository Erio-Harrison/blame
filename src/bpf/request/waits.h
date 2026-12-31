/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Where a request's goroutine or task waits (--where): its user stack at the
 * moment it leaves its thread to wait, and the time of that wait.
 *
 * - Go: runtime.gopark runs on the goroutine's own stack, so the stack at its
 *   probe is the goroutine's, down to the handler and the function that
 *   started the goroutine (runtime/go_park.h). Go keeps frame pointers.
 * - tokio: a task that returns Pending has no stack left to look at. But a
 *   future that is about to wait first makes a copy of the task's waker, to
 *   hand to what will wake it (runtime::task::waker::clone_waker, whose
 *   argument is the task's header), and it does so from inside its poll, with
 *   the futures that polled it still on the stack. The last copy made in a
 *   poll is where the task waits after it, not the first: a future that is
 *   done may hand over the waker once more before it finds out (tokio's
 *   timer registers the waker, then looks whether it has fired), and the
 *   one the task goes on to wait for comes after it. A poll that makes none
 *   (what it waits for has its waker already) waits where the last one did
 *   (runtime/tokio_tasks.h). By the binary's unwind rules on x86-64 (below),
 *   else as far as the program keeps frame pointers, which Rust does by
 *   default on arm64.
 *
 * The stack is kept once in WAIT_FRAMES, whatever the number of waits there,
 * and its id is noted for the unit (UNIT_WAIT). When the unit is back on
 * a thread, the wait's time goes to that place in its request
 * (req_state.at), up to when it was woken; what it then waited to be run
 * is kept apart (req_state.at_run_ns; wait_back). Together the same time,
 * to the nanosecond, that goes to req_state.park by reason; so the places
 * of a request and that add up to its parks, less the waits that are not
 * parks (a goroutine taken off its thread and waiting to be run again was
 * not waiting anywhere). User space names the frames (src/places.rs).
 *
 * A stack taken at a function's entry starts at the frame pointer, which is
 * still the caller's: its first frames are the function, then where the
 * caller returns to. The caller itself is the return address
 * (wait_from.caller).
 *
 * Only a request's own units: a goroutine or task it spawned waits beside
 * its handler, and what the handler waits for then is that one.
 */
#ifndef BLAME_REQUEST_WAITS_H
#define BLAME_REQUEST_WAITS_H

/* Frames kept of a stack, innermost first: the rest is cut off at the outer end. */
#define WAIT_STACK_DEPTH 64

/*
 * Where a unit was when it last left its thread to wait: the stack's id, and
 * the caller a stack walked by frame pointers lacks (0 for one walked by the
 * binary's rules: its caller is on it). Apart from its binding, which other
 * programs keep on their stacks: those have no room to spare.
 */
struct wait_from {
	u64 caller;
	/*
	 * tokio: the poll it was noted in (when the poll began). A task that
	 * waits for several things at once (select!, join!, a FuturesUnordered)
	 * has its waker copied for each of them in one poll, and which comes
	 * last says nothing: the stacks of the earlier ones are kept too
	 * (`also`, the latest WAIT_ALSO that differ), and are the place's when
	 * a request first waits there.
	 */
	u64 poll;
	u32 stack;
	u32 also[WAIT_ALSO];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct unit_key);
	__type(value, struct wait_from);
} UNIT_WAIT SEC(".maps");

/*
 * Without frame pointers (Rust on x86-64, unless built with them) the
 * kernel's walk gets nowhere. The binary says itself how to walk its
 * stack: .eh_frame, written by the compiler for unwinding, has for every
 * instruction where the caller's frame is (the canonical frame address, CFA:
 * a register and an offset), and where the registers it saved are. User
 * space reads that into rows sorted by address (src/unwind.rs), one table
 * for each binary, all in UNWIND_ROWS; a process that runs one says where
 * its rows are and where its code is mapped (UNWIND_PROCS). x86-64 only,
 * and the binary's own code only: the walk ends where it leaves it (a
 * thread's first function is called from libc).
 */
#define UNWIND_NONE 0
#define UNWIND_RSP 1
#define UNWIND_RBP 2

/* From `pc`, an address in the file less the table's first, on. */
struct unwind_row {
	u32 pc;
	/* The CFA: UNWIND_* in the two high bits (NONE: no rule here), the offset from that register in words below. */
	u16 cfa;
	/* Where the caller's rbp is saved, from the CFA; 0: it is unchanged. */
	__s16 rbp_off;
};

struct unwind_proc {
	/* Where the binary's code is mapped, and what to take off an address there for a row's pc. */
	u64 lo;
	u64 hi;
	u64 base;
	/* Its rows in UNWIND_ROWS. */
	u32 first;
	u32 n;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	/* Set when loading: with --where, as many as are asked for. */
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct unwind_row);
} UNWIND_ROWS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u32);
	__type(value, struct unwind_proc);
} UNWIND_PROCS SEC(".maps");

struct wait_frames {
	/* Innermost first; ends at a 0 if shorter. */
	u64 pc[WAIT_STACK_DEPTH];
};

/* The stacks, walked either way, by a hash of their addresses with the top bit set (an id is never 0). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, u32);
	__type(value, struct wait_frames);
} WAIT_FRAMES SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct wait_frames);
} WAIT_FRAMES_NOW SEC(".maps");

/*
 * The key in UNWIND_ROWS of the last row of `up`'s at or before `pc`, plus
 * one; 0 if none. 21 halvings: UNWIND_ROWS has no more rows than that finds
 * among. A global function, checked once: inlined in the walk of a stack,
 * its halvings were checked again at every frame of it, for every way the
 * probe got there.
 */
__noinline u32 unwind_at(const struct unwind_proc *up, u32 pc)
{
	u32 a = 0, b, mid, at;
	struct unwind_row *r;

	if (!up)
		return 0;
	b = up->n;
	for (int i = 0; i < 21 && a < b; i++) {
		mid = (a + b) / 2;
		at = up->first + mid;
		r = bpf_map_lookup_elem(&UNWIND_ROWS, &at);
		if (!r)
			return 0;
		if (r->pc <= pc)
			a = mid + 1;
		else
			b = mid;
	}
	if (!a)
		return 0;
	return up->first + a;
}

/* The row unwind_at() found, or NULL. */
static __always_inline struct unwind_row *unwind_find(const struct unwind_proc *up, u32 pc)
{
	u32 at = unwind_at(up, pc);

	if (!at)
		return NULL;
	at--;
	return bpf_map_lookup_elem(&UNWIND_ROWS, &at);
}

/*
 * The user stack at `ctx` by `up`'s rows, kept in WAIT_FRAMES: its key
 * there, or 0 if not one frame's caller was found.
 */
static __noinline u32 wait_unwind(struct pt_regs *ctx, const struct unwind_proc *up, u32 slot)
{
	u64 pc, sp, bp, h = 0xcbf29ce484222325ULL;
	struct return_instance *ri = NULL;
	struct task_struct *task;
	struct wait_frames *f;
	u32 id, len = 0;
	bool whole = false;

	if (!ctx || !up)
		return 0;
	f = bpf_map_lookup_elem(&WAIT_FRAMES_NOW, &slot);
	if (!f)
		return 0;
	pc = reg_pc(ctx);
	sp = reg_sp(ctx);
	bp = reg_fp(ctx);
	/*
	 * Functions on the stack with a return probe (the polls of tokio's
	 * tasks have blame's own) do not have their return address there: the
	 * kernel keeps it, innermost first.
	 */
	task = bpf_get_current_task_btf();
	if (bpf_core_field_exists(task->utask))
		ri = BPF_CORE_READ(task, utask, return_instances);
	for (int i = 0; i < WAIT_STACK_DEPTH; i++) {
		struct unwind_row *r;
		u64 cfa, ra = 0;
		u32 kind;

		if (pc < up->lo || pc >= up->hi) {
			/* Out of the binary: the function that called its outermost one, and the end. */
			f->pc[i] = pc;
			h = (h ^ pc) * 0x100000001b3ULL;
			len = i + 1;
			whole = true;
			break;
		}
		f->pc[i] = pc;
		h = (h ^ pc) * 0x100000001b3ULL;
		len = i + 1;
		/* A return address is after its call, perhaps in the next function: the call's rules are the ones. */
		r = unwind_find(up, (u32)(pc - up->base) - (i ? 1 : 0));
		if (!r)
			break;
		kind = r->cfa >> 14;
		if (kind == UNWIND_NONE)
			break;
		cfa = (kind == UNWIND_RSP ? sp : bp) + (u64)(r->cfa & 0x3fff) * 8;
		if (bpf_probe_read_user(&ra, sizeof(ra), (void *)(cfa - 8)) || !ra)
			break;
		if (ri && BPF_CORE_READ(ri, stack) == cfa - 8) {
			ra = BPF_CORE_READ(ri, orig_ret_vaddr);
			ri = BPF_CORE_READ(ri, next);
		}
		if (r->rbp_off && bpf_probe_read_user(&bp, sizeof(bp), (void *)(cfa + r->rbp_off)))
			break;
		sp = cfa;
		pc = ra;
	}
	bump(WAIT_UNWOUND);
	if (!whole)
		bump(WAIT_UNWIND_CUT);
	if (len < 2)
		return 0;
	if (len < WAIT_STACK_DEPTH)
		f->pc[len & (WAIT_STACK_DEPTH - 1)] = 0;
	id = (u32)(h ^ (h >> 32)) | 0x80000000;
	/* Kept already, most times. Two stacks with one hash: the first one's stays. */
	bpf_map_update_elem(&WAIT_FRAMES, &id, f, BPF_NOEXIST);
	return id;
}

/*
 * The user stack at `ctx` as the kernel walks it, by frame pointers, kept
 * in WAIT_FRAMES: its key there, or 0 if the kernel got none.
 */
static __noinline u32 wait_walk(struct pt_regs *ctx, u32 slot)
{
	u64 tramp = 0, h = 0xcbf29ce484222325ULL;
	struct return_instance *ri = NULL;
	struct task_struct *task;
	struct wait_frames *f;
	u32 id, len;
	long got;

	if (!ctx)
		return 0;
	f = bpf_map_lookup_elem(&WAIT_FRAMES_NOW, &slot);
	if (!f)
		return 0;
	got = bpf_get_stack(ctx, f->pc, sizeof(f->pc), BPF_F_USER_STACK);
	if (got < (long)sizeof(u64))
		return 0;
	len = got / sizeof(u64);
	/*
	 * Where a function with a return probe returns to, the stack has the
	 * address of the kernel's trampoline, and the kernel's walk may give
	 * that: the address that was there is what the kernel keeps, innermost
	 * first.
	 */
	task = bpf_get_current_task_btf();
	if (bpf_core_field_exists(task->utask)) {
		ri = BPF_CORE_READ(task, utask, return_instances);
		if (ri)
			tramp = BPF_CORE_READ(task, mm, uprobes_state.xol_area, vaddr);
	}
	for (u32 i = 0; i < WAIT_STACK_DEPTH && i < len; i++) {
		u64 pc = f->pc[i];

		/* Twice: a probed function entered where the trampoline already was has it kept as its own. */
		for (int k = 0; k < 2 && ri && pc == tramp; k++) {
			pc = BPF_CORE_READ(ri, orig_ret_vaddr);
			ri = BPF_CORE_READ(ri, next);
			f->pc[i] = pc;
		}
		h = (h ^ pc) * 0x100000001b3ULL;
	}
	if (len < WAIT_STACK_DEPTH)
		f->pc[len & (WAIT_STACK_DEPTH - 1)] = 0;
	id = (u32)(h ^ (h >> 32)) | 0x80000000;
	/* Kept already, most times. Two stacks with one hash: the first one's stays. */
	bpf_map_update_elem(&WAIT_FRAMES, &id, f, BPF_NOEXIST);
	return id;
}

/*
 * `from` is where `unit` waits from here on. With what was noted for it
 * before in the same poll (`from->poll`; 0: nothing is kept), less the
 * stack that is noted now.
 */
static __noinline int wait_keep(const struct unit_key *unit, struct wait_from *from)
{
	struct wait_from *was;

	if (!unit || !from)
		return 0;
	was = from->poll ? bpf_map_lookup_elem(&UNIT_WAIT, unit) : NULL;
	if (was && was->poll == from->poll) {
		u32 stack = from->stack;

		if (was->stack == stack) {
			from->also[0] = was->also[0];
			from->also[1] = was->also[1];
			from->also[2] = was->also[2];
		} else {
			from->also[0] = was->stack;
			from->also[1] = was->also[0] == stack ? 0 : was->also[0];
			from->also[2] = was->also[1] == stack ? 0 : was->also[1];
		}
	}
	bpf_map_update_elem(&UNIT_WAIT, unit, from, BPF_ANY);
	return 0;
}

/*
 * The user stack at `ctx`, kept: by `up`'s rows if given and they find a
 * frame's caller (`*ruled`), else as the kernel walks it; 0 if neither got
 * one. The frames are gathered in a slot of scratch the thread claims for
 * the walk (scratch.h): these are probes in the process's code, which a
 * kernel that preempts its own takes off the CPU in the middle, and another
 * thread's walk there would leave its frames in the first one's.
 */
static __always_inline u32 wait_frames_at(struct pt_regs *ctx, const struct unwind_proc *up,
					  bool *ruled)
{
	struct carrier *cr = carrier_of_current(false);
	u32 slot, id = 0;

	*ruled = false;
	/* None free: no stack, not one that may be another's. */
	if (!cr || !scratch_claim(cr))
		return 0;
	slot = scratch_of(cr);
	if (up)
		id = wait_unwind(ctx, up, slot);
	if (id)
		*ruled = true;
	else
		id = wait_walk(ctx, slot);
	scratch_release(cr);
	return id;
}

/*
 * At the entry of the function a unit waits through (`ctx`: its probe's
 * registers), in the unit's own thread: note where for `unit`. `rules`: by
 * the binary's unwind rules if its process has them. `poll`: see wait_from.
 */
static __always_inline void wait_note(struct pt_regs *ctx, const struct unit_key *unit, bool rules,
				      u64 poll)
{
	struct wait_from from = {};
	struct unwind_proc *up = NULL;
	bool ruled;

	if (!req_where)
		return;
	from.poll = poll;
	if (rules) {
		u32 tgid = unit->tgid;

		up = bpf_map_lookup_elem(&UNWIND_PROCS, &tgid);
	}
	from.stack = wait_frames_at(ctx, up, &ruled);
	if (ruled) {
		/* Its caller is on it. */
		wait_keep(unit, &from);
		return;
	}
	if (!from.stack) {
		/* Not where it was the last time, either. */
		bump(WAIT_STACK_FAILED);
		bpf_map_delete_elem(&UNIT_WAIT, unit);
		return;
	}
	from.caller = reg_link(ctx);
	if (!from.caller)
		from.caller = user_u64(reg_sp(ctx));
	wait_keep(unit, &from);
}

/*
 * `ns` of a wait of `unit`, one of `req`'s own, go to the place noted for it:
 * to its entry among the request's places, a free one, or, with none left
 * or no place noted, to what was waited elsewhere. Units of one request can
 * be back on two threads at once: an entry is taken by writing the stack.
 * `by`, `by_stack`: what woke it from this wait (wait_at.by; 0: not known).
 */
static __always_inline int wait_add_here(struct req_state *req, const struct unit_key *unit, u64 ns,
					 u8 by, u32 by_stack)
{
	struct wait_from *from;

	if (!req || !ns || !req_where)
		return 0;
	from = bpf_map_lookup_elem(&UNIT_WAIT, unit);
	if (from && from->stack) {
		u32 stack = from->stack;

#pragma unroll
		for (int i = 0; i < WAIT_PLACES; i++) {
			u32 was = __sync_val_compare_and_swap(&req->at[i].stack, 0, stack);

			if (!was) {
				req->at[i].caller = from->caller;
				req->at[i].also[0] = from->also[0];
				req->at[i].also[1] = from->also[1];
				req->at[i].also[2] = from->also[2];
			}
			if (!was || was == stack) {
				__sync_fetch_and_add(&req->at[i].ns, ns);
				/* Not exact with two units at once: either one's is true. */
				if (by && ns > req->at[i].by_ns) {
					req->at[i].by_ns = ns;
					req->at[i].by_stack = by_stack;
					req->at[i].by = by;
				}
				return 0;
			}
		}
	}
	__sync_fetch_and_add(&req->at_other_ns, ns);
	return 0;
}

static __noinline int wait_add(struct req_state *req, const struct unit_key *unit, u64 ns, u8 by,
			       u32 by_stack)
{
	if (!unit)
		return 0;
	return wait_add_here(req, unit, ns, by, by_stack);
}

/*
 * The user stack of the current thread at `ctx`, kept: its id as in
 * wait_from.stack, or 0. For the thread that wakes a task: what it was
 * doing says what the task waited for (a send on a channel, a lock given
 * back, a notify), and where in the program that was done.
 *
 * Not static: the verifier then checks it once, by itself. As part of its
 * caller it is walked again for every way the caller can get to the call,
 * and the walk of a stack is long: up_tokio_wake ran out of the million
 * instructions the verifier follows.
 *
 * Its context is tagged so (__arg_ctx): verifiers before 6.8 take a global
 * function's `struct pt_regs *` for memory, and bpf_get_stack refuses it;
 * libbpf rewrites the tagged argument to the type such a kernel expects.
 */
__noinline int wait_stack(struct pt_regs *ctx __arg_ctx, u32 tgid)
{
	struct unwind_proc *up;
	bool ruled;

	if (!ctx)
		return 0;
	up = bpf_map_lookup_elem(&UNWIND_PROCS, &tgid);
	return wait_frames_at(ctx, up, &ruled);
}

/*
 * `req` is over with its handler still waiting, and req_handler_settle()
 * has left in it what that wait comes to (req_state.at_due_ns): it goes to
 * its place here. Handed over through the request and called last: that
 * function is the end of a chain of calls that has the whole stack the
 * verifier lets a chain have, and neither its frame nor this one may grow.
 */
static __noinline int wait_settle(struct req_state *req)
{
	if (req && req_where && req->at_due_ns) {
		wait_add_here(req, &req->first_unit, req->at_due_ns, 0, 0);
		req->at_due_ns = 0;
	}
	return 0;
}

/*
 * `unit` is about to be put on a thread again at `now`, before anything of
 * its wait has been counted by reason: what of it is its own
 * (units.h: park_own) goes to where it was noted, up to when it was woken
 * (`woken`; 0: not seen). The rest it waited for a thread of its runtime,
 * whatever it had waited for before: with the runtime's threads all busy
 * or blocked that is long, and says nothing of the place
 * (req_state.at_run_ns). A tokio task's wait up to the wake was counted
 * when it was woken (binding.woke), so all of this one is the rest.
 * `parks_only`: a unit that was taken off its thread without parking
 * (PARK_QUEUE) waited nowhere; tokio's leave their thread that way every
 * time (the reason comes with the wake), so there it is not asked.
 */
static __noinline int wait_back(const struct unit_key *unit, u64 now, u64 woken, bool parks_only)
{
	struct req_state *req;
	struct binding *b;
	u64 own, off, run = 0;

	if (!req_where || !unit)
		return 0;
	b = bpf_map_lookup_elem(&UNIT_BINDING, unit);
	off = b ? off_since(b) : 0;
	if (!b || b->source == SRC_SPAWN || !off || now <= off)
		return 0;
	if (parks_only && b->off_why == PARK_QUEUE)
		return 0;
	req = bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);
	if (!req)
		return 0;
	own = park_own(req, b, now - off);
	if (b->woke)
		run = own;
	/* Woken when it left (as it did: tokio_poll_leave, deferred): all of it. */
	else if (woken >= off && woken < now)
		run = now - woken;
	if (run > own)
		run = own;
	if (run)
		__sync_fetch_and_add(&req->at_run_ns, run);
	wait_add_here(req, unit, own - run, 0, 0);
	return 0;
}

/*
 * A unit that will never run again (a goroutine that has returned, a task
 * that was freed; neither runtime gives its number to another): its records
 * go with it. Left there, they stay until newer ones push them out, and
 * what the tables push out first is what was touched longest ago: the
 * records of units that have waited long, whose requests then cannot say
 * what they waited for (all of it not_seen, once a server had started 65536
 * units meanwhile). Not the binding of a request's own unit while the
 * request is in flight: the request reads it when it ends, which can be
 * after the unit did (an HTTP/2 handler whose response another unit
 * writes), and takes it away then (core.h: req_end_of).
 */
static __always_inline void unit_gone(const struct unit_key *unit)
{
	struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, unit);
	struct tl_key tl = {};

	if (b) {
		struct req_state *req =
			b->source == SRC_SPAWN ? NULL : bpf_map_lookup_elem(&REQ_TABLE, &b->req_id);

		if (!req || req->first_unit.kind != unit->kind || req->first_unit.id != unit->id ||
		    req->first_unit.tgid != unit->tgid)
			bpf_map_delete_elem(&UNIT_BINDING, unit);
	}
	bpf_map_delete_elem(&UNIT_PATH, unit);
	bpf_map_delete_elem(&UNIT_WAIT, unit);
	bpf_map_delete_elem(&UNIT_READS, unit);
	bpf_map_delete_elem(&UNIT_FOR, unit);
	tl.unit = *unit;
	/* And the one of its waits for a CPU (TL_CPU, the kind after the last). */
	for (u32 k = 0; k <= TL_KINDS; k++) {
		tl.kind = k;
		bpf_map_delete_elem(&WAIT_TL, &tl);
	}
}

#endif
