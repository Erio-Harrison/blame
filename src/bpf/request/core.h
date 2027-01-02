/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* A request's life: started, finished or given up. */
#ifndef BLAME_REQUEST_CORE_H
#define BLAME_REQUEST_CORE_H

/* cgroup id -> request latency histogram, with the run-queue bucket layout. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, struct runq_hist);
} REQ_GROUP_HIST SEC(".maps");

/*
 * A request begins on `c`: its id, 0 if it could not be kept. A global
 * function, checked once on its own: inlined, it was walked again for each
 * turn of the loop that starts the requests a read brought (up to
 * HTTP_BATCH), on each path there, and 6.2's verifier, which prunes far
 * less there than the kernels before and after it, went past the 1,000,000
 * instructions it allows on every program that reads a call. `pid_tgid`
 * (cur_pid_tgid) is the caller's: what that calls is not stacked on this
 * one's frame, at the bottom of the deepest calls a TLS read makes.
 */
__noinline u64 req_start(const struct conn *c, const struct carrier *cr, u64 now, u64 ready,
			 u64 pid_tgid)
{
	u32 slot;
	struct req_state *req;
	u64 id;

	if (!c || !cr)
		return 0;
	slot = scratch_of(cr);
	req = bpf_map_lookup_elem(&REQ_SCRATCH_REQ, &slot);
	if (!req)
		return 0;
	/*
	 * In two halves: the compiler writes out a clearing of up to 1024 bytes
	 * and calls a function for more, which a BPF program has none of.
	 */
	_Static_assert(sizeof(*req) > 1024 && sizeof(*req) <= 2048,
		       "req_state is cleared in two halves");
	__builtin_memset(req, 0, 1024);
	/* Kept apart, or it makes one of the two again. */
	asm volatile("");
	__builtin_memset((char *)req + 1024, 0, sizeof(*req) - 1024);
	req->start_ns = now;
	req->ready_ns = ready;
	req->cgroup_id = bpf_get_current_cgroup_id();
	req->first_unit = cr->unit;
	req->tgid = pid_tgid >> 32;
	req->first_tid = (u32)pid_tgid;
	req->lport = c->lport;
	req->rport = c->rport;
	if (c->tls)
		req->flags = REQ_F_TLS;
	id = __sync_fetch_and_add(&req_next_id, 1) + 1;
	if (bpf_map_update_elem(&REQ_TABLE, &id, req, BPF_NOEXIST)) {
		bump(REQ_INSERT_FAILED);
		return 0;
	}
	bump(REQ_STARTED);
	return id;
}

static __always_inline void req_abort(u64 id)
{
	if (!req_running)
		return;
	if (!bpf_map_delete_elem(&REQ_TABLE, &id))
		bump(REQ_ABORTED);
}

/*
 * The parts of a request its handler had nothing to do with, when a runtime
 * bound one to it (SRC_RUNTIME) and its switches are exact (units.h): until
 * the handler first ran, and from when it last left its thread to the end,
 * if it did not run again. While it is off its thread at the end, the time
 * since is no park of it (that would be counted when it is back, after the
 * request is gone), so the two never overlap with request_event.parked_ns.
 * REQ_F_HANDLER_TIMED if known.
 *
 * Unless it was not done but waiting: it parked for a reason (a channel, a
 * lock; not merely taken off its thread), and the units it spawned were given
 * time for the request after it left. A streaming handler that hands the
 * stream to a goroutine and waits for it to end is such a one (etcd's
 * LeaseKeepAlive), and the request can be over, answered by that goroutine,
 * with the handler never back. That wait is its reason's, as it would have
 * been had it come back in time.
 *
 * `unit` is req->first_unit where a map takes it as a key: the request's
 * entry itself, or a copy on the stack of one a map iterator gave
 * (flight.h), which verifiers before 6.2 take as no map's key. A copy here
 * would be on the frame of req_end_of(), which is at the bottom of a TLS
 * read's chain of calls (bpf_stack.rs).
 */
static __always_inline u8 handler_times(u64 id, const struct req_state *req,
					const struct unit_key *unit, u64 end_ns, u64 *before,
					u64 *after, u64 *runnable)
{
	struct binding *b;
	u64 on = req->handler_on_ns;

	u64 left;

	*before = 0;
	*after = 0;
	*runnable = (u64)-1;
	if (!on || !unit_moves(unit))
		return 0;
	b = bpf_map_lookup_elem(&UNIT_BINDING, unit);
	if (b && b->req_id == id && b->source == SRC_RUNTIME && b->ran)
		left = b->off_ns;
	else if (req->handler_left_ns)
		/* It moved on to another request. */
		left = req->handler_left_ns;
	else
		return 0;
	*before = on > req->start_ns ? on - req->start_ns : 0;
	/* Of that, what the handler waited for a thread (units.h: unit_on). */
	if (req->handler_queued_known)
		*runnable = req->handler_queued_ns < *before ? req->handler_queued_ns : *before;
	if (!req->handler_waiting && left && left >= on && left < end_ns)
		*after = end_ns - left;
	return REQ_F_HANDLER_TIMED;
}

/*
 * A request is over with its handler off its thread: was it waiting? See
 * handler_times. Also for a unit that is the request's own by having read it,
 * with no handler pointed out: its wait would be counted nowhere. Its wait is counted here, less what other units of the
 * request account for (units.h: park_own); of it, what its helpers waited
 * for meanwhile, by kind (path.h), and the rest by its reason.
 *
 * A function of its own, called before req_end_of() and not from it: that
 * one's frame has no room left in the chain of calls it is at the end of.
 */
__noinline int req_handler_settle(u64 id)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &id);
	struct binding *b;
	u64 own, left, end_ns;
	u8 why;

	if (!req || !unit_moves(&req->first_unit))
		return 0;
	/*
	 * The request's own unit: the handler a runtime bound to it, or the
	 * unit that read it (an HTTP/1 handler in Go is the goroutine that
	 * read the request).
	 */
	b = bpf_map_lookup_elem(&UNIT_BINDING, &req->first_unit);
	if (!b || b->req_id != id || (b->source != SRC_RUNTIME && b->source != SRC_OBSERVED))
		return 0;
	why = b->off_why;
	left = b->off_ns;
	end_ns = req->end_ns;
	if (!left || left >= end_ns || why == PARK_QUEUE || why >= PARK_MAX ||
	    acc_total(&req->helper) <= b->hcov0)
		return 0;
	own = park_own(req, b, end_ns - left);
	/* All of it goes to where it has been waiting since, below. */
	req->at_due_ns = own;
#pragma unroll
	for (int k = 0; k < TL_KINDS; k++) {
		u64 d = req->helper_wait[k] > req->helper_wait0[k] ?
				req->helper_wait[k] - req->helper_wait0[k] :
				0;

		if (d > own)
			d = own;
		if (d)
			__sync_fetch_and_add(&req->park[PARK_WAKER_DISK + k], d);
		own -= d;
	}
	if (own) {
		why = b->off_why;
		if (why < PARK_MAX)
			__sync_fetch_and_add(&req->park[why], own);
	}
	req->handler_waiting = 1;
	wait_settle(req);
	return 0;
}

enum {
	RESP_PART = 0,
	RESP_BODY,
	RESP_HEAD,
};

/*
 * Bytes of request `id`'s response were written at `now`; `body`: of its
 * body too (RESP_BODY), or a head that something follows (RESP_HEAD: an
 * HTTP/2 HEADERS frame that does not end its stream). Such a head after
 * another, with no body between them, is the response's own, and the one
 * before was an interim one (103 Early Hints, 100 Continue): only trailers
 * come after a response's head, and those end the stream. The response
 * begins here then, as it does over HTTP/1, where an interim response is
 * not taken for it either (proto/http1.h); told from the interim one, it
 * began when the hints went out and stalled until it was ready.
 */
static __noinline int resp_wrote(u64 id, u64 now, u32 body)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &id);

	if (!req)
		return 0;
	if (body == RESP_HEAD && req->resp_ns && !req->resp_body_ns) {
		req->resp_ns = 0;
		req->resp_last_ns = 0;
		req->resp_gap_ns = 0;
		req->resp_gap_at_ns = 0;
	}
	body = body == RESP_BODY;
	if (!req->resp_ns)
		req->resp_ns = now;
	if (body && !req->resp_body_ns)
		req->resp_body_ns = now;
	if (req->resp_last_ns && now > req->resp_last_ns &&
	    now - req->resp_last_ns > req->resp_gap_ns) {
		req->resp_gap_ns = now - req->resp_last_ns;
		req->resp_gap_at_ns = req->resp_last_ns;
	}
	req->resp_last_ns = now;
	return 0;
}

/*
 * `event` is the record of request `id` as its state `req` stands, up to
 * `end_ns`. Left to the caller: the handler's times (req_event_handler, with
 * its flag and bit), and what is open of its own unit.
 */
static __always_inline void req_event_fill(struct request_event *event, u64 id,
					   const struct req_state *req, u64 end_ns)
{
	event->hdr.version = EVENT_VERSION;
	event->hdr.kind = EVENT_REQUEST;
	event->hdr.cpu = bpf_get_smp_processor_id();
	event->hdr._pad = 0;
	event->hdr.ts_boot_ns = req->start_ns;
	event->hdr.cgroup_id = req->cgroup_id;
	event->hdr.netns_id = 0;
	event->hdr.ifindex = 0;
	event->hdr.pid = req->tgid;
	event->hdr.tid = req->first_tid;
	event->req_id = id;
	event->end_boot_ns = end_ns;
	event->ready_boot_ns = req->ready_ns;
	event->first_unit = req->first_unit;
	event->last_unit = req->end_unit;
	event->cpu_ns = req->acc.ns[SEG_CPU];
	event->runq_ns = req->acc.ns[SEG_RUNQ];
	event->blocked_down_ns = req->acc.ns[SEG_BLK_DOWN];
	event->blocked_client_ns = req->acc.ns[SEG_BLK_CLIENT];
	event->blocked_io_ns = req->acc.ns[SEG_BLK_IO];
	event->blocked_mem_ns = req->acc.ns[SEG_BLK_MEM];
	event->blocked_other_ns = req->acc.ns[SEG_BLK_OTHER];
	event->blocked_fsvc_ns = req->acc.ns[SEG_BLK_FSVC] + req->acc.ns[SEG_BLK_FSVC_LOCK];
	event->blocked_fsvc_lock_ns = req->acc.ns[SEG_BLK_FSVC_LOCK];
	event->observed_ns = req->observed_ns;
	event->retro_ns = req->retro_ns;
	event->down_wait_ns = req->down_wait_ns;
	event->down_service_ns = req->down_service_ns;
	event->down_transfer_ns = req->down_transfer_ns;
	event->down_calls = (u32)req->down_calls;
	event->last_tid = req->end_tid;
	event->stream_id = req->stream_id;
	event->open = OPEN_NONE;
	event->open_why = 0;
	event->_pad2[0] = 0;
	event->_pad2[1] = 0;
	event->lport = req->lport;
	event->rport = req->rport;
	event->status = req->end_status;
	event->flags = req->flags | req->end_flags;
	event->line_len = req->line_len;
	__builtin_memcpy(event->line, req->line, REQ_LINE_LEN);
	event->conn = req->conn;
	event->helper_cpu_ns = req->helper.ns[SEG_CPU];
	event->helper_runq_ns = req->helper.ns[SEG_RUNQ];
	event->helper_down_ns = req->helper.ns[SEG_BLK_DOWN];
	event->helper_client_ns = req->helper.ns[SEG_BLK_CLIENT];
	event->helper_io_ns = req->helper.ns[SEG_BLK_IO];
	event->helper_mem_ns = req->helper.ns[SEG_BLK_MEM];
	event->helper_other_ns = req->helper.ns[SEG_BLK_OTHER];
	event->helper_fsvc_ns = req->helper.ns[SEG_BLK_FSVC] + req->helper.ns[SEG_BLK_FSVC_LOCK];
	event->helper_fsvc_lock_ns = req->helper.ns[SEG_BLK_FSVC_LOCK];
	for (int i = 0; i < PARK_TASK; i++)
		event->parked_ns[i] = req->park[i];
	event->parked_task_ns = req->park[PARK_TASK];
	event->parked_blocking_ns = req->park[PARK_BLOCKING];
	event->parked_waker_ns = req->park[PARK_WAKER];
	event->parked_busy_ns = req->park[PARK_BUSY];
	event->parked_waker_gc_ns = req->park[PARK_WAKER_GC];
	event->parked_waker_disk_ns = req->park[PARK_WAKER_DISK];
	event->parked_waker_down_ns = req->park[PARK_WAKER_DOWN];
	event->parked_waker_sleep_ns = req->park[PARK_WAKER_SLEEP];
	event->parked_waker_client_ns = req->park[PARK_WAKER_CLIENT];
	event->parked_client_ns = req->park[PARK_CLIENT];
	event->parked_down_ns = req->park[PARK_DOWN];
	event->resp_ns = req->resp_ns;
	event->resp_body_ns = req->resp_body_ns;
	event->resp_last_ns = req->resp_last_ns;
	event->resp_gap_ns = req->resp_gap_ns;
	event->resp_gap_at_ns = req->resp_gap_at_ns;
	event->irq_ns = req->acc.ns[SEG_IRQ];
	event->helper_irq_ns = req->helper.ns[SEG_IRQ];
	event->reclaim_ns = req->acc.reclaim_ns;
	event->helper_reclaim_ns = req->helper.reclaim_ns;
	__builtin_memcpy(event->waited_at, req->at, sizeof(event->waited_at));
	event->waited_elsewhere_ns = req->at_other_ns;
	event->waited_to_run_ns = req->at_run_ns;
	event->helpers = (u32)req->helpers;
	__builtin_memcpy(event->trace, req->trace, 16);
	event->bits = 0;
	event->before_handler_runnable_ns = 0;
	event->before_handler_ns = 0;
	event->after_handler_ns = 0;
	__builtin_memset(&event->open_at, 0, sizeof(event->open_at));
}

/*
 * The handler's times of request `id` up to `end_ns`, into `event` (filled by
 * req_event_fill). handler_times() writes them there itself, not to the
 * stack: on req_end_of()'s frame, at the bottom of a TLS read's chain of
 * calls, they took a rounding step of its 512 bytes with some compilers
 * (bpf_stack.rs). `unit` as handler_times() takes it.
 */
static __always_inline void req_event_handler(struct request_event *event, u64 id,
					      const struct req_state *req,
					      const struct unit_key *unit, u64 end_ns)
{
	u8 timed = handler_times(id, req, unit, end_ns, &event->before_handler_ns,
				 &event->after_handler_ns, &event->before_handler_runnable_ns);

	event->flags |= timed;
	if (timed && event->before_handler_runnable_ns != (u64)-1)
		event->bits |= REQ_B_HANDLER_RUNNABLE;
	else
		event->before_handler_runnable_ns = 0;
}

/*
 * The request is over: report it if slow, forget it. `answered`: its
 * response is complete, and it counts in its service's latencies. Otherwise
 * it was given up while in flight (an HTTP/2 stream that was reset): it is
 * reported all the same, since the calls a client gives up on are often
 * the slowest, and counted apart.
 */
/*
 * Not inlined, and not static: the verifier checks a global function once,
 * on its own, and at each call only its arguments. Inlined into every exit
 * of a socket call, in the loops that end several requests at once, this was
 * walked again on each path that got there, and req_exit_readv took 927,271
 * of the 1,000,000 instructions the verifier allows a program: four more
 * counters here, and nothing loaded.
 *
 *
 * It is handed the request's id and reads how the request ended from its
 * state (req_end() writes that first): arguments to carry, on the stack or
 * in registers that then spill to it, add to a chain of frames that has 512
 * bytes in all, and with them it had 544.
 */
__noinline int req_end_of(u64 id)
{
	struct req_state *req;
	struct request_event *event;
	u64 end_ns, latency, unread;
	bool answered;

	req = bpf_map_lookup_elem(&REQ_TABLE, &id);
	if (!req)
		return 0;
	end_ns = req->end_ns;
	answered = req->end_answered;
	latency = end_ns > req->start_ns ? end_ns - req->start_ns : 0;
	if (answered)
		hist_add(&REQ_GROUP_HIST, req->cgroup_id, runq_bucket(latency),
			 REQ_GROUP_INSERT_FAILED);
	/*
	 * Slow requests are reported; HTTP/2 requests all are. What an HTTP/2
	 * request was is only known in user space, which sums them up by that.
	 * `blame` sets req_slow_ns to 0: it sums up HTTP/1 requests by
	 * route too, and lists the slow ones itself.
	 */
	if (latency >= req_slow_ns || (req->flags & REQ_F_HTTP2)) {
		event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
		if (!event) {
			bump(RINGBUF_FULL);
		} else {
			/*
			 * A handler the runtime pointed out can be on its thread
			 * still when another unit writes the last of its response:
			 * what it is doing there since that thread last said so is
			 * the request's up to here, and followed: a handler that
			 * never left its thread has no other time.
			 */
			u64 open = 0;

			if (unit_moves(&req->first_unit)) {
				struct binding *hb =
					bpf_map_lookup_elem(&UNIT_BINDING, &req->first_unit);

				if (hb && hb->req_id == id && hb->source == SRC_RUNTIME &&
				    !hb->off_ns && hb->since && end_ns > hb->since) {
					open = end_ns - hb->since;

					if (hb->doing == BIND_RUNNING) {
						u64 irq = hb->irq_open;

						if (irq > open)
							irq = open;
						req->acc.ns[SEG_IRQ] += irq;
						req->acc.ns[SEG_CPU] += open - irq;
						if (hb->memstall)
							req->acc.reclaim_ns += open - irq;
					} else if (hb->doing == BIND_WAITING)
						req->acc.ns[SEG_RUNQ] += open;
					else if (hb->doing == BIND_ASLEEP)
						req->acc.ns[SEG_BLK_OTHER] += open;
					else
						open = 0;
				}
			}
			req_event_fill(event, id, req, end_ns);
			event->observed_ns += open;
			req_event_handler(event, id, req, &req->first_unit, end_ns);
			/*
			 * A wakeup per request costs more than everything else here, so
			 * the agent polls. It is woken early only when the buffer is
			 * filling up: by the record that takes the unread bytes past a
			 * multiple of REQ_WAKE_BYTES, not by every one after it.
			 */
			unread = bpf_ringbuf_query(&EVENTS, BPF_RB_AVAIL_DATA);
			bpf_ringbuf_submit(event,
					   unread / REQ_WAKE_BYTES != (unread - REQ_EVENT_BYTES) /
									      REQ_WAKE_BYTES ?
						   BPF_RB_FORCE_WAKEUP :
						   BPF_RB_NO_WAKEUP);
			bump(EVENTS_PRODUCED);
		}
	}
	/*
	 * Its own unit, off every thread: the binding leads nowhere from here,
	 * and the unit may never run again to have it taken away (units.h does
	 * that when a unit leaves a thread; waits.h: unit_gone).
	 */
	if (unit_moves(&req->first_unit)) {
		struct binding *hb = bpf_map_lookup_elem(&UNIT_BINDING, &req->first_unit);

		if (hb && hb->req_id == id && off_since(hb))
			bpf_map_delete_elem(&UNIT_BINDING, &req->first_unit);
	}
	bpf_map_delete_elem(&REQ_TABLE, &id);
	bump(answered ? REQ_FINISHED : REQ_RESET);
	return 0;
}

/* How the request ended, written into its state for req_end_of(). False: no such request. */
static __always_inline bool req_end_mark(u64 id, u64 end_ns, u16 status, u8 flags,
					 const struct unit_key *last_unit, u32 last_tid,
					 bool answered)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &id);

	if (!req || !req_running)
		return false;
	req->end_ns = end_ns;
	req->end_status = status;
	req->end_flags = flags;
	req->end_tid = last_tid;
	req->end_answered = answered;
	if (last_unit)
		req->end_unit = *last_unit;
	else
		__builtin_memset(&req->end_unit, 0, sizeof(req->end_unit));
	return true;
}

static __always_inline void req_end(u64 id, u64 end_ns, u16 status, u8 flags,
				    const struct unit_key *last_unit, u32 last_tid, bool answered)
{
	if (!req_end_mark(id, end_ns, status, flags, last_unit, last_tid, answered))
		return;
	req_handler_settle(id);
	req_end_of(id);
}

static __always_inline void req_finish(u64 id, u64 end_ns, u16 status, u8 flags,
				       const struct unit_key *last_unit, u32 last_tid)
{
	req_end(id, end_ns, status, flags, last_unit, last_tid, true);
}

#endif
