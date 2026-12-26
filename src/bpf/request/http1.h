/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * What a call's bytes mean for HTTP/1.1: client reads and writes become
 * requests (the parser is proto/http1.h), downstream writes and reads
 * become calls.
 */
#ifndef BLAME_REQUEST_HTTP1_H
#define BLAME_REQUEST_HTTP1_H

/* Run one direction's parser over the call. NULL if there is no scratch. */
static __always_inline struct http_run *http_parse(struct conn *c, struct call_data *d, bool resp)
{
	u32 zero = 0;
	struct http_run *x = bpf_map_lookup_elem(&REQ_SCRATCH_HTTP, &zero);

	if (!x)
		return NULL;
	x->h = resp ? c->tx : c->rx;
	x->is_resp = resp;
	x->nstart = 0;
	x->head_new = 0;
	x->nlines = 0;
	x->trace_mask = 0;
	x->trace_prev_ok = 0;
	x->ndone = 0;
	x->desync = 0;
	x->upgraded = 0;
	x->si = 0;
	x->so = 0;
	x->buf_si = ~0u;
	x->buf_len = 0;
	x->nseg = d->nseg > HTTP_SEGS ? HTTP_SEGS : d->nseg;
	for (int i = 0; i < HTTP_SEGS; i++) {
		x->seg_base[i] = d->base[i];
		x->seg_len[i] = d->len[i];
	}
	/*
	 * More iovecs than segments (call_iovecs): the last segment is the
	 * bytes of the others, which are fetched into it as the parser comes
	 * to them (http_step).
	 */
	x->iov_seg = HTTP_SEGS;
	x->iov_left = 0;
	x->iov_unread = 0;
	x->iov_kern = d->iov_kern;
	if (d->iov && d->truncated && x->nseg && !x->seg_base[(x->nseg - 1) & (HTTP_SEGS - 1)]) {
		x->iov = d->iov;
		x->iovcnt = d->iovcnt;
		x->iov_seg = x->nseg - 1;
		x->iov_next = x->nseg - 1;
		x->iov_left = x->seg_len[(x->nseg - 1) & (HTTP_SEGS - 1)];
		x->seg_len[(x->nseg - 1) & (HTTP_SEGS - 1)] = 0;
	}
	/* Which of the responses still to finish answer a HEAD. */
	x->head_mask = (c->head_mask >> (c->popped & (REQ_QUEUE - 1))) |
		       (c->head_mask << (REQ_QUEUE - (c->popped & (REQ_QUEUE - 1))));
	/* Only the queued ones are known; skipped requests are never a HEAD. */
	{
		u32 queued = c->pushed - c->popped;

		x->head_mask &= queued >= REQ_QUEUE ? (1u << REQ_QUEUE) - 1 : (1u << queued) - 1;
	}
	if (!resp && x->h.st == HS_LINE)
		__builtin_memcpy(x->cur_line, c->rx_line, REQ_LINE_LEN);

	/*
	 * Requests are looked for again only once the response side is between
	 * messages: until then, a response may still be owed to one not seen.
	 */
	if (x->h.st == HS_UNSYNC && (resp || c->tx.st == HS_START) && d->nseg && d->len[0] >= 4 &&
	    d->base[0]) {
		u32 word = 0;

		bpf_probe_read_user(&word, sizeof(word), (void *)d->base[0]);
		if (resp ? word == FOURCC('H', 'T', 'T', 'P') : http_method(word)) {
			http_reset(&x->h);
			bump(REQ_PARSE_RESYNC);
		}
	}
	bpf_loop(HTTP_STEPS, http_step, &x, 0);
	/* The last step may have used up a segment without moving past it. */
	for (int i = 0; i < HTTP_SEGS; i++) {
		if (x->si >= x->nseg || x->si >= HTTP_SEGS ||
		    x->so < x->seg_len[x->si & (HTTP_SEGS - 1)] ||
		    (x->si == x->iov_seg && x->iov_left))
			break;
		x->si++;
		x->so = 0;
	}
	/* Out of steps with data left: the rest of the call was not looked at. */
	if (x->si < x->nseg && x->h.st != HS_UNSYNC)
		http_lost(x);
	if (x->desync)
		bump(REQ_PARSE_DESYNC);
	if (x->iov_unread)
		bump(REQ_IOV_TRUNCATED);

	if (resp) {
		c->tx = x->h;
	} else {
		c->rx = x->h;
		if (x->h.st == HS_LINE)
			__builtin_memcpy(c->rx_line, x->cur_line, REQ_LINE_LEN);
	}
	return x;
}

/*
 * The requests whose lines a read on `c` began (x->nstart): started and
 * queued in order, for their answers to be matched to. 1: the connection
 * cannot be followed any more (a HEAD left out: where its response ends is
 * not known). A global function, checked once on its own: inlined, each of
 * its turns forked on whether the request was kept and was a HEAD, on every
 * path a read takes there, and 6.2's verifier, which keeps those apart far
 * longer than the kernels before and after it, walked most of 700,000
 * instructions here for a TLS read.
 */
__noinline int http_queue_starts(struct conn *c, const struct carrier *cr, const struct http_run *x,
				 u64 now, u64 ready)
{
	u64 pid_tgid = cur_pid_tgid();

	if (!c || !cr || !x)
		return 0;
	for (int i = 0; i < HTTP_BATCH; i++) {
		u64 id;

		if (i >= x->nstart)
			break;
		/* Once one request is left out, so are those behind it, to keep the order. */
		if (c->skip || c->pushed - c->popped >= REQ_QUEUE) {
			bump(REQ_QUEUE_FULL);
			id = 0;
		} else {
			id = req_start(c, cr, now, ready, pid_tgid);
		}
		if (!id) {
			/* A skipped HEAD: where its response ends is not known. */
			if ((x->head_new >> (i & (HTTP_BATCH - 1))) & 1) {
				bump(REQ_PARSE_DESYNC);
				return 1;
			}
			/* The writer side counts these down, possibly on another CPU. */
			__sync_fetch_and_add(&c->skip, 1);
			continue;
		}
		c->queue[c->pushed & (REQ_QUEUE - 1)] = id;
		if ((x->head_new >> (i & (HTTP_BATCH - 1))) & 1)
			c->head_mask |= 1u << (c->pushed & (REQ_QUEUE - 1));
		else
			c->head_mask &= ~(1u << (c->pushed & (REQ_QUEUE - 1)));
		c->pushed++;
	}
	return 0;
}

static __always_inline void on_client_read(struct conn *c, u64 sk, struct carrier *cr,
					   struct call_data *d, u64 now)
{
	/* A request line begun by an earlier call belongs to the last request started. */
	u32 carried = c->rx.st == HS_LINE && c->rx.lpos >= 4;
	bool carried_queued = !c->skip;
	u32 pushed_before = c->pushed;
	u64 ready = ready_take(c);
	struct http_run *x;

	x = http_parse(c, d, false);
	if (!x)
		return;
	if (x->nstart)
		c->proto = PROTO_HTTP1;

	if (x->desync || x->nstart > HTTP_BATCH) {
		/* A request start may have gone unseen, or more came than are acted on. */
		if (!x->desync)
			bump(REQ_PARSE_DESYNC);
		conn_lose(c);
		return;
	}
	if (http_queue_starts(c, cr, x, now, ready)) {
		conn_lose(c);
		return;
	}

	/* Lines complete in the order the requests started; queued ones come first. */
	for (int i = 0; i < REQ_QUEUE; i++) {
		struct req_state *req;
		u32 seq;
		u64 id;

		if (i >= x->nlines)
			break;
		if (i < carried) {
			if (!carried_queued)
				continue;
			seq = pushed_before - 1;
		} else {
			seq = pushed_before + (i - carried);
		}
		/* Not queued, or answered already. */
		if (seq - c->popped >= c->pushed - c->popped)
			continue;
		id = c->queue[seq & (REQ_QUEUE - 1)];
		req = bpf_map_lookup_elem(&REQ_TABLE, &id);
		if (!req)
			continue;
		__builtin_memcpy(req->line, x->lines[i & (REQ_QUEUE - 1)], REQ_LINE_LEN);
		req->line_len = x->line_len[i & (REQ_QUEUE - 1)];
		if (x->line_trunc[i & (REQ_QUEUE - 1)])
			req->flags |= REQ_F_LINE_TRUNCATED;
		if ((x->trace_mask >> i) & 1) {
			__builtin_memcpy(req->trace, x->traces[i & (REQ_QUEUE - 1)], 16);
			req->flags |= REQ_F_TRACE;
		}
	}
	/*
	 * A trace id in headers that came after the request's line, in a later
	 * call: the request is the last one started then, if it was queued and
	 * not answered.
	 */
	if (x->trace_prev_ok && carried_queued && pushed_before != c->popped &&
	    pushed_before - 1 - c->popped < c->pushed - c->popped) {
		u64 id = c->queue[(pushed_before - 1) & (REQ_QUEUE - 1)];
		struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &id);

		if (req) {
			__builtin_memcpy(req->trace, x->trace_prev, 16);
			req->flags |= REQ_F_TRACE;
		}
	}

	/*
	 * Reading a request, or more of one, is working for it: for the oldest
	 * request on this connection that has no response yet. That is the one
	 * just read, unless requests were pipelined.
	 */
	if (c->popped != c->pushed) {
		u64 head = c->queue[c->popped & (REQ_QUEUE - 1)];

		if (cr->req_id != head)
			bind_observed(cr, head, sk);
	}
}

/*
 * What an unbound thread did since it last had nothing to do, about to be
 * given to the request whose response it writes: no more of it than the
 * request has lasted can be the request's. The rest is from before (a
 * thread that waits for work by a timer, or is woken by one that cannot be
 * told to work for a request, was idle then), and is taken out: of the
 * waits first, which is what an idle thread does, then of the rest. Which
 * of its time that was is not known, so this is counted.
 */
static __noinline void retro_clip(u64 req_id, struct seg_acc *pend, u64 now)
{
	struct req_state *req;
	u64 total, lasted, over, cut;

	if (!pend || acc_empty(pend))
		return;
	req = bpf_map_lookup_elem(&REQ_TABLE, &req_id);
	if (!req)
		return;
	total = acc_total(pend);
	lasted = now > req->start_ns ? now - req->start_ns : 0;
	if (total <= lasted)
		return;
	over = total - lasted;
	bump(REQ_RETRO_CLIPPED);
#define RETRO_CUT(seg)                                     \
	cut = pend->ns[seg] < over ? pend->ns[seg] : over; \
	pend->ns[seg] -= cut;                              \
	over -= cut;
	RETRO_CUT(SEG_BLK_OTHER)
	RETRO_CUT(SEG_BLK_DOWN)
	RETRO_CUT(SEG_BLK_CLIENT)
	RETRO_CUT(SEG_BLK_IO)
	RETRO_CUT(SEG_BLK_FSVC)
	RETRO_CUT(SEG_BLK_FSVC_LOCK)
	RETRO_CUT(SEG_BLK_MEM)
	RETRO_CUT(SEG_RUNQ)
	RETRO_CUT(SEG_IRQ)
	RETRO_CUT(SEG_CPU)
#undef RETRO_CUT
	if (pend->reclaim_ns > pend->ns[SEG_CPU])
		pend->reclaim_ns = pend->ns[SEG_CPU];
}

/*
 * A response without a length ends with the connection, and its request with
 * the last write before that: which one was the last is known only at the
 * close (req_tcp_close), when it is over. What its unit did for it up to
 * this write is added now, as if this were its end; the unit stays bound.
 * A function of its own: the paths that write have no stack to spare.
 */
static __noinline int eof_body_written(struct conn *c, struct carrier *cr)
{
	if (!c || !cr)
		return 0;
	if (c->tx.st == HS_BODY_EOF && cr->req_id && c->popped != c->pushed &&
	    cr->req_id == c->queue[c->popped & (REQ_QUEUE - 1)])
		req_add(cr->req_id, &cr->acc, cr->source);
	return 0;
}

/*
 * The i-th response of the batch in `x` is complete on `c`: the request it
 * answers, its end written (req_end_mark), to be ended by the caller; 0 if
 * none. A global function, checked once on its own: inlined in the loop
 * over a batch, each of its 64 turns walked it again, and a write took up to
 * 650,000 of the 1,000,000 instructions the verifier follows on 7.0. It does
 * not end the request itself, which takes two more frames, nor does it
 * unbind the thread (the caller does, first): under a TLS library's probe
 * the chain of frames has 160 of its 512 bytes left for all below it.
 */
__noinline u64 http_answered(struct conn *c, struct carrier *cr, struct http_run *x, u32 i, u64 now)
{
	u64 id;

	if (!c || !cr || !x)
		return 0;
	if (c->popped == c->pushed) {
		if (c->skip)
			__sync_fetch_and_sub(&c->skip, 1);
		else
			bump(REQ_RESPONSE_UNMATCHED);
		return 0;
	}
	id = c->queue[c->popped & (REQ_QUEUE - 1)];
	c->popped++;
	return req_end_mark(id, now, i < REQ_QUEUE ? x->status[i & (REQ_QUEUE - 1)] : 0, 0,
			    &cr->unit, (u32)cur_pid_tgid(), true) ?
		       id :
		       0;
}

static __always_inline void on_client_write(struct conn *c, struct carrier *cr, struct call_data *d,
					    u64 now)
{
	struct http_run *x;

	c->last_tx_ns = now;
	if (c->popped != c->pushed) {
		u64 head = c->queue[c->popped & (REQ_QUEUE - 1)];

		/* Writing another request's response: no longer working for its own. */
		if (cr->req_id && cr->req_id != head)
			unbind(cr);
		/* Not bound: what it did since its last response was for this one. */
		if (!cr->req_id) {
			retro_clip(head, &cr->pend, now);
			req_add(head, &cr->pend, SRC_RETRO);
		}
	}

	x = http_parse(c, d, true);
	if (!x)
		return;
	if (x->desync || x->ndone > HTTP_BATCH) {
		/* Which response belongs to which request is no longer known. */
		if (!x->desync)
			bump(REQ_PARSE_DESYNC);
		conn_lose(c);
		return;
	}
	for (int i = 0; i < HTTP_BATCH; i++) {
		u64 id;

		if (i >= x->ndone)
			break;
		/* Done with it, as it was before it is ended. */
		if (c->popped != c->pushed && cr->req_id &&
		    cr->req_id == c->queue[c->popped & (REQ_QUEUE - 1)])
			unbind_once(cr);
		id = http_answered(c, cr, x, i, now);
		if (id) {
			req_handler_settle(id);
			req_end_of(id);
		}
	}
	eof_body_written(c, cr);
	if (x->upgraded) {
		/* Anything pipelined behind the upgrade is not HTTP after all. */
		bump(REQ_UPGRADED);
		conn_abort_pending(c);
		c->rx.st = HS_OPAQUE;
		c->tx.st = HS_OPAQUE;
	}
}

/*
 * A write on a downstream socket, entered at `start`. It opens a call unless
 * the answer to the one before is still outstanding: nothing of it read yet,
 * or bytes of it unread. Then it is more of the same call (a request sent in
 * pieces, or several pipelined), which is only timed if one request made all
 * of it.
 */
static __always_inline void on_down_write(struct sock *sk, struct conn *c, struct carrier *cr,
					  u64 start)
{
	/* Whose call it is: the writer's request, or the one it writes for. */
	u64 owner = works_for(cr);

	call_mark(cr, (u64)sk, start);
	if (c->sent_ns) {
		struct tcp_sock *tp = (struct tcp_sock *)sk;
		u32 unread = BPF_CORE_READ(tp, rcv_nxt) - BPF_CORE_READ(tp, copied_seq);

		if (!c->read_ns || unread) {
			if (c->owner_req != owner && !c->mixed) {
				c->mixed = 1;
				bump(REQ_DOWN_MIXED);
			}
			return;
		}
	}
	c->owner_req = owner;
	c->sent_ns = start;
	c->answer_ns = 0;
	c->arrived_ns = 0;
	c->read_ns = 0;
	c->read_arrived_ns = 0;
	c->read_answer_ns = 0;
	c->charged = 0;
	c->mixed = 0;
}

static __always_inline void down_charge(struct conn *c, struct req_state *req, u64 now);

/*
 * A read on a downstream socket. The call it belongs to may not be over, so
 * its request is charged as far as this read: the next one adds the rest.
 */
static __always_inline void on_down_read(struct conn *c, struct carrier *cr, u64 now)
{
	struct req_state *req;

	/*
	 * Reading another request's answer: no longer working for its own. Not
	 * a unit whose runtime says exactly what a thread runs: it is the same
	 * task or goroutine whatever it reads, and one connection carries the
	 * calls of many requests.
	 */
	if (cr->req_id && c->owner_req && c->owner_req != cr->req_id &&
	    !(unit_moves(&cr->unit) && switches_exact(cr)))
		unbind(cr);
	if (!c->sent_ns || now <= c->sent_ns)
		return;
	/*
	 * A call no request was known to make (its thread was serving one begun
	 * before the agent attached, or none): not timed, but its answer is being
	 * read, so the next write opens a call of its own. Left open, every later
	 * write would count as more of it, and the connection's calls would
	 * belong to no request for good.
	 */
	if (!c->owner_req) {
		c->read_ns = now;
		return;
	}
	/*
	 * A call more than one request wrote of: not timed, and never said to
	 * be over. Which of the answers a read brings is not known, so neither
	 * is when the last of them has come: a write after this read may come
	 * before another request's answer, and would be timed to that.
	 */
	if (c->mixed)
		return;
	req = bpf_map_lookup_elem(&REQ_TABLE, &c->owner_req);
	if (!req) {
		/* Its request is over (it answered before it read this): the call is no one's, and over too. */
		c->read_ns = now;
		return;
	}
	down_charge(c, req, now);
}

/*
 * The answer of `c`'s call, as far as it was read at `now`, is `req`'s wait:
 * the first read counts the call, a later one adds what came since.
 */
static __always_inline void down_charge(struct conn *c, struct req_state *req, u64 now)
{
	u64 arrived;

	/* What was read had arrived; an arrival not seen counts as this moment. */
	arrived = c->arrived_ns > c->sent_ns && c->arrived_ns < now ? c->arrived_ns : now;
	if (!c->read_ns) {
		u64 answer = c->answer_ns > c->sent_ns && c->answer_ns < arrived ? c->answer_ns :
										   arrived;

		c->read_answer_ns = answer;
		c->charged = 1;
		__sync_fetch_and_add(&req->down_calls, 1);
		__sync_fetch_and_add(&req->down_wait_ns, now - c->sent_ns);
		__sync_fetch_and_add(&req->down_service_ns, answer - c->sent_ns);
		__sync_fetch_and_add(&req->down_transfer_ns, arrived - answer);
	} else {
		if (now > c->read_ns)
			__sync_fetch_and_add(&req->down_wait_ns, now - c->read_ns);
		if (arrived > c->read_arrived_ns)
			__sync_fetch_and_add(&req->down_transfer_ns, arrived - c->read_arrived_ns);
		else
			arrived = c->read_arrived_ns;
	}
	c->read_ns = now;
	c->read_arrived_ns = arrived;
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

#endif
