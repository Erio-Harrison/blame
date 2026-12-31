/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * The requests in flight, as they are when user space asks: for each, the
 * record it has come to so far (request_event with REQ_B_IN_FLIGHT), by an
 * iterator over REQ_TABLE. Nothing is changed: the request goes on, and has
 * its record when it ends.
 *
 * What is closed is the request's as it stands. What its own unit is in the
 * middle of is told apart (request_event.open, open_at.ns): running or
 * waiting for a CPU, that time is in the record's parts as well; a wait is
 * in none of them, since what it is for is settled when it ends. Only for a
 * goroutine or a task: a thread that serves a request is bound to it while
 * it works for it, and while the request waits there may be none.
 */
#ifndef BLAME_REQUEST_FLIGHT_H
#define BLAME_REQUEST_FLIGHT_H

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct request_event);
} FLIGHT_EVENT SEC(".maps");

/*
 * The binding of `req`'s own unit, while it is this request's, in a process
 * where the binding is told when the unit leaves its thread (unit_off: why
 * units wait is followed, or every switch of a handler its runtime bound).
 * Where it is not, the binding stays as it was when the unit last ran, and
 * a task asleep since would be told as running all that time.
 */
static __always_inline struct binding *flight_unit(u64 id, const struct req_state *req)
{
	struct unit_key unit = req->first_unit;
	struct proc_cfg *cfg;
	struct binding *b;

	if (!unit_moves(&unit))
		return NULL;
	b = bpf_map_lookup_elem(&UNIT_BINDING, &unit);
	if (!b || b->req_id != id || (b->source != SRC_RUNTIME && b->source != SRC_OBSERVED))
		return NULL;
	cfg = bpf_map_lookup_elem(&REQ_PROCS, &unit.tgid);
	if (!cfg)
		return NULL;
	if (!(cfg->flags & PROC_F_PARK) &&
	    !(b->source == SRC_RUNTIME && (cfg->flags & (PROC_F_UNIT_PROBES | PROC_F_GO_EXECUTE))))
		return NULL;
	return b;
}

/*
 * A number that is another once a part of `req` has grown or its unit has
 * gone on to something else: the programs that do that run on other CPUs.
 */
static __always_inline u64 flight_mark(const struct req_state *req, struct binding *b)
{
	u64 mark = req->end_ns;

	for (int i = 0; i < SEG_MAX; i++)
		mark += req->acc.ns[i];
	for (int i = 0; i < PARK_MAX; i++)
		mark += req->park[i];
	if (b)
		mark += off_since(b) * 3 + b->since * 5 + b->doing;
	return mark;
}

/* What the unit of binding `b` is in the middle of at `now`, into `event`. */
static __always_inline void flight_open(struct request_event *event, const struct req_state *req,
					struct binding *b, u64 now)
{
	u64 off = off_since(b), since = b->since, ns = 0;
	u32 doing = b->doing;

	/* What it ran before the request began was not for it. */
	if (since < req->start_ns)
		since = req->start_ns;
	if (off) {
		if (now > off)
			ns = park_own(req, b, now - off);
		event->open = OPEN_OFF;
		event->open_why = req->first_unit.kind == UNIT_TOKIO_TASK && !b->woke ?
					  OPEN_WHY_UNKNOWN :
					  b->off_why;
		/* Not the time after a handler that was done: it may be back yet. */
		event->after_handler_ns = 0;
		/* Where it left its thread, unless it only waits to be run again. */
		if (req_where && event->open_why != PARK_QUEUE) {
			struct unit_key unit = req->first_unit;
			struct wait_from *from = bpf_map_lookup_elem(&UNIT_WAIT, &unit);

			if (from) {
				event->open_at.stack = from->stack;
				event->open_at.caller = from->caller;
				__builtin_memcpy(event->open_at.also, from->also,
						 sizeof(event->open_at.also));
			}
		}
	} else if (!b->since || now <= since) {
		/* Handed to a handler that no thread has run yet. */
		if (b->source == SRC_RUNTIME && !b->on_tid && now > req->start_ns) {
			event->open = OPEN_NOT_STARTED;
			ns = now - req->start_ns;
		}
	} else if (doing == BIND_RUNNING) {
		u64 irq = b->irq_open;

		ns = now - since;
		if (irq > ns)
			irq = ns;
		event->open = OPEN_RUNNING;
		event->irq_ns += irq;
		event->cpu_ns += ns - irq;
		if (b->memstall)
			event->reclaim_ns += ns - irq;
	} else if (doing == BIND_WAITING) {
		ns = now - since;
		event->open = OPEN_RUNQ;
		event->runq_ns += ns;
	} else if (doing == BIND_ASLEEP) {
		ns = now - since;
		event->open = OPEN_ASLEEP;
	}
	event->open_at.ns = ns;
	event->observed_ns += ns;
}

/*
 * The record of request `id` as it is now, into `event`. 0: the request or
 * its unit changed while it was read, and the record is not to be used.
 * Out of line: it is tried more than once.
 */
static __noinline int flight_fill(struct request_event *event, u64 id, const struct req_state *req)
{
	struct binding *b = flight_unit(id, req);
	u64 mark = flight_mark(req, b), now = bpf_ktime_get_boot_ns();
	/* A key on the stack: `req` is the iterator's (handler_times). */
	struct unit_key unit = req->first_unit;

	req_event_fill(event, id, req, now);
	event->bits = REQ_B_IN_FLIGHT;
	req_event_handler(event, id, req, &unit, now);
	if (b)
		flight_open(event, req, b, now);
	return flight_unit(id, req) == b && flight_mark(req, b) == mark;
}

SEC("iter/bpf_map_elem")
int flight_requests(struct bpf_iter__bpf_map_elem *ctx)
{
	u64 *key = ctx->key;
	struct req_state *req = ctx->value;
	struct request_event *event;
	u32 zero = 0;

	/* One whose end has begun has its record on the way. */
	if (!key || !req || req->end_ns)
		return 0;
	event = bpf_map_lookup_elem(&FLIGHT_EVENT, &zero);
	if (!event)
		return 0;
	/* One that changes at every look is left out. */
	for (int i = 0; i < 3; i++) {
		if (flight_fill(event, *key, req)) {
			bpf_seq_write(ctx->meta->seq, event, sizeof(*event));
			break;
		}
	}
	return 0;
}

#endif
