/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * What a call's bytes mean for HTTP/2: stream events (the frame parser is
 * proto/http2.h) become requests.
 */
#ifndef BLAME_REQUEST_HTTP2_H
#define BLAME_REQUEST_HTTP2_H

struct h2_abort_ctx {
	u64 sk;
};

struct bpf_map;

static long h2_abort_stream(struct bpf_map *map, struct stream_key *key, u64 *id, void *data)
{
	struct h2_abort_ctx *ctx = data;
	u64 req = *id;

	/* Only if this took it: a reset on another CPU may be ending it. */
	if (key->sk == ctx->sk && !bpf_map_delete_elem(map, key))
		req_abort(req);
	return 0;
}

/*
 * Give up on every stream still open on a connection. Streams are not kept
 * per connection, so the whole table is walked: only done when the
 * connection has some.
 */
static __always_inline void h2_abort_streams(u64 sk, struct conn *c)
{
	struct h2_abort_ctx ctx = { .sk = sk };

	if (!c->h2_open)
		return;
	bpf_for_each_map_elem(&REQ_STREAMS, h2_abort_stream, &ctx, 0);
	c->h2_open = 0;
}

/*
 * Whether a stream id that names no open stream of a connection could
 * still be one of its streams: one that is over already (reset before its
 * handler got to it), or one opened before the connection was followed.
 * Otherwise the id was not read from where a stream id is.
 */
static __always_inline bool h2_stream_plausible(u64 sk, u32 sid)
{
	struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &sk);

	return c && (sid & 1) && sid <= c->h2_seen_sid;
}

/*
 * Whether the `total` bytes of a vectored call are frames from the first
 * byte to the last, as h2_chain() says of one buffer.
 */
__noinline bool h2_chain_iov(u64 iov, u64 iovcnt, u64 total, u64 kern)
{
	u32 zero = 0;
	struct h2_walk *w = bpf_map_lookup_elem(&REQ_SCRATCH_H2_WALK, &zero);

	if (!w)
		return false;
	__builtin_memset(w, 0, sizeof(*w));
	w->iov = iov;
	w->iovcnt = iovcnt;
	w->iov_kern = kern;
	w->left = total;
	bpf_loop(H2_CHAIN_STEPS, h2_walk_step, &w, 0);
	/* To the last byte, and that the end of a frame. */
	return !w->bad && !w->left && !w->have && !w->skip && w->frames;
}

/*
 * Where the client's preface begins behind a PROXY protocol version 2
 * header (a load balancer's) that the `len` bytes at `base` begin with,
 * the header and all of the preface in them; 0 if they are not that. The
 * header and the preface are often read at once: the balancer sends the
 * header, the client its first bytes, before the server reads.
 */
static __always_inline u64 h2_behind_proxy(u64 base, u64 len)
{
	u64 w[2] = {};
	u64 at;

	if (len < 16 + 24 || bpf_probe_read_user(w, sizeof(w), (void *)base))
		return 0;
	/* "\r\n\r\n\0\r\nQUIT\n", then version 2 (the high 4 bits of byte 12). */
	if (w[0] != 0x510a0d000a0d0a0dULL || (u32)w[1] != 0x0a544955 || ((w[1] >> 36) & 0xf) != 2)
		return 0;
	/* Bytes 14 and 15: the length of what follows the 16, big-endian. */
	at = 16 + (((w[1] >> 48) & 0xff) << 8 | (w[1] >> 56));
	if (at + 24 > len || !h2_preface(base + at, len - at, false))
		return 0;
	return at;
}

/*
 * The frame a direction got in step inside, over calls (h2_across): its
 * header came in a call before this one, the rest of it in this one. What
 * it says from its end on is kept, as for any frame: a server's END_STREAM
 * ends the stream then; a header block it begins goes on in CONTINUATION
 * frames of its stream; one that is not CONTINUATION, or that ends a
 * block, ends what a direction joined in the middle lets pass (joined). A
 * client's HEADERS does not open its stream: when it came is past, as is when a reset came. Its
 * block is not read (hb is 0): its start went by.
 */
static __always_inline void h2_held(struct h2_dir *dir, bool rx)
{
	u8 type = dir->hdr[3], flags = dir->hdr[4];
	u32 sid = ((u32)dir->hdr[5] << 24 | (u32)dir->hdr[6] << 16 | (u32)dir->hdr[7] << 8 |
		   dir->hdr[8]) &
		  0x7fffffff;

	if (!dir->skip)
		return;
	if (type != H2_CONTINUATION || (flags & H2_END_HEADERS))
		dir->joined = 0;
	if ((type == H2_HEADERS || type == H2_PUSH_PROMISE) && !(flags & H2_END_HEADERS)) {
		dir->cont_sid = sid;
		dir->cont_end = type == H2_HEADERS && (flags & H2_END_STREAM);
	} else if (!rx && (type == H2_HEADERS || type == H2_DATA) && (flags & H2_END_STREAM)) {
		dir->end_sid = sid;
	}
}

/*
 * Get one direction in step with the frames, if this call shows how: the
 * client's connection preface (behind a PROXY header too, if it is the
 * direction's first call), or bytes that are frames from first to last,
 * or that end the run of frames the calls before it began (h2_across).
 * A call whose bytes cannot all be followed so (not seen, or in more than
 * one buffer and not frames) ends that run.
 */
static __always_inline bool h2_sync(struct h2_dir *dir, bool rx, bool fresh, struct call_data *d)
{
	u64 base = d->base[0], len = d->len[0], proxy;
	u8 missed = dir->missed;
	/* Parts are counted on over every stretch in step (H2H_IN_STEP). */
	u32 hseq = dir->hseq;

	if (!d->total)
		return false;
	if (!d->nseg || !base) {
		h2_try_over(dir);
		return false;
	}
	if (rx && h2_preface(base, len, fresh)) {
		__builtin_memset(dir, 0, sizeof(*dir));
		/* The preface, then frames. */
		dir->skip = 24;
	} else if (rx && fresh && !missed && (proxy = h2_behind_proxy(base, len))) {
		__builtin_memset(dir, 0, sizeof(*dir));
		/* The PROXY header and the preface, then frames. */
		dir->skip = proxy + 24;
	} else if (rx && fresh && !missed) {
		/*
		 * Followed from its first byte, a client's side that is HTTP/2
		 * begins with the preface: bytes that do not are no frames.
		 */
		return false;
	} else if (len == d->total ?
			   h2_chain(base, len) :
			   d->iov && h2_chain_iov(d->iov, d->iovcnt, d->total, d->iov_kern)) {
		__builtin_memset(dir, 0, sizeof(*dir));
		dir->joined = 1;
	} else if (len != d->total) {
		h2_try_over(dir);
		return false;
	} else if (!h2_across(dir, base, len)) {
		return false;
	} else {
		dir->joined = 1;
		h2_held(dir, rx);
	}
	dir->synced = 1;
	dir->missed = missed;
	dir->hseq = hseq;
	dir->begun = 1;
	return true;
}

/*
 * What the frame parser starts a call with: where the direction is (`dir`),
 * the call's bytes, the highest stream opened. What the stream events act
 * on (the connection, the thread) is the caller's to add.
 */
static __always_inline void h2_run_begin(struct h2_run *x, const struct h2_dir *dir,
					 const struct call_data *d, u32 max_sid, bool rx,
					 bool fresh, bool picked)
{
	/*
	 * Given buffers: the first is in seg_base already, if it is seen; one
	 * not seen (sendfile, splice) is h2_step's to pass over, as any other.
	 */
	bool first = !d->iov && d->base[0];

	x->h = *dir;
	x->iov = d->iov;
	x->iovcnt = d->iovcnt;
	x->iov_kern = d->iov_kern;
	x->seg_base = first ? d->base[0] : 0;
	x->seg_len = first ? d->len[0] : 0;
	x->so = 0;
	x->left = d->total;
	x->si = first ? 1 : 0;
	x->nseg = d->iov ? 0 : d->nseg;
#pragma unroll
	for (int i = 0; i < HTTP_SEGS; i++) {
		x->sb[i] = d->base[i];
		x->sl[i] = d->len[i];
	}
	x->max_sid = max_sid;
	x->data_sid = 0;
	x->nev = 0;
	x->steps = 0;
	x->is_tx = !rx;
	x->lost = 0;
	x->fresh = fresh;
	x->picked = picked;
	x->opened = 0;
	x->exported = 0;
	x->quiet = 0;
}

/* What a call's rounds work on. */
struct h2_pass {
	struct conn *c;
	struct carrier *cr;
	struct h2_run *x;
	u64 sk;
	u64 now;
	u64 ready;
	u32 tid;
};

/*
 * The i-th event of the batch in `x` opened a stream on `c`: its request,
 * started. Global functions, this and h2_close(), checked once on their own:
 * inlined in the loop over a batch of events, each of the 128 turns walked
 * them again, and req_exit_read went past the 1,000,000 instructions the
 * verifier follows on 5.17, 6.1 and 7.0. All they work on is in `x`, not on
 * the stack: the chain of frames under a TLS library's probe is at its 512
 * bytes. They do not end a request themselves, which takes two more frames:
 * the caller does (req_handler_settle, req_end_of).
 */
__noinline int h2_open(struct conn *c, struct carrier *cr, struct h2_run *x, u32 i)
{
	struct stream_key key = {};
	struct req_state *req;
	u64 id;

	if (!c || !cr || !x || i >= H2_BATCH)
		return 0;
	key.sk = x->sk;
	key.sid = x->ev[i].sid;
	id = req_start(c, cr, x->now, x->ready, x->pid_tgid);
	req = id ? bpf_map_lookup_elem(&REQ_TABLE, &id) : NULL;
	if (!req)
		return 0;
	req->flags |= REQ_F_HTTP2;
	req->stream_id = key.sid;
	req->conn = c->ref.id;
	if (bpf_map_update_elem(&REQ_STREAMS, &key, &id, BPF_ANY)) {
		bump(REQ_STREAM_INSERT_FAILED);
		req_abort(id);
		return 0;
	}
	/*
	 * Counted whole: the thread that reads the connection opens streams
	 * while the one that writes it ends others, each on its CPU. A count
	 * that lost one of two changes made at once came to nothing with
	 * streams left, the connection's close then walked none of them
	 * (h2_abort_streams), and their requests stayed in flight for good.
	 */
	__sync_fetch_and_add(&c->h2_open, 1);
	return 0;
}

/*
 * The i-th event of the batch in `x` ended a stream on `c`: the request to
 * end, its end written (req_end_mark); 0 if none.
 */
__noinline u64 h2_close(struct conn *c, struct carrier *cr, struct h2_run *x, u32 i)
{
	struct stream_key key = {};
	u64 id, *found;
	u8 flags;

	if (!c || !cr || !x || i >= H2_BATCH)
		return 0;
	key.sk = x->sk;
	key.sid = x->ev[i].sid;
	found = bpf_map_lookup_elem(&REQ_STREAMS, &key);
	if (!found)
		return 0;
	id = *found;
	/*
	 * Both sides can reset a stream at once (a client's deadline, which the
	 * server is told too): the reading and the writing thread then both
	 * find it. Only the one whose delete takes ends the request; once, it
	 * was reported twice, the first time with no name.
	 */
	if (bpf_map_delete_elem(&REQ_STREAMS, &key))
		return 0;
	/*
	 * Its opener may not have counted it yet: below nothing for a moment
	 * then, which is not nothing, and at worst a walk that finds none.
	 */
	__sync_fetch_and_sub(&c->h2_open, 1);
	if (x->is_tx && x->ev[i].kind != H2_EV_RST)
		resp_wrote(id, x->now, x->ev[i].kind == H2_EV_END_DATA);
	/* Answered, or reset by the side whose bytes these are. */
	flags = x->ev[i].kind == H2_EV_RST ? x->is_tx ? REQ_F_RESET_SERVER : REQ_F_RESET_CLIENT : 0;
	return req_end_mark(id, x->now, 0, flags, &cr->unit, x->tid, !flags) ? id : 0;
}

/* The i-th event of the batch in `x`: the server wrote of a stream's response. */
static __noinline int h2_wrote(struct h2_run *x, u32 i)
{
	struct stream_key key = {};
	u64 *id;

	if (!x || i >= H2_BATCH)
		return 0;
	key.sk = x->sk;
	key.sid = x->ev[i].sid;
	id = bpf_map_lookup_elem(&REQ_STREAMS, &key);
	if (id)
		resp_wrote(*id, x->now, x->ev[i].kind == H2_EV_DATA ? RESP_BODY : RESP_HEAD);
	return 0;
}

/* Act on the stream events gathered so far, in order. */
static __always_inline void h2_apply(struct conn *c, struct carrier *cr, struct h2_run *x)
{
	for (int i = 0; i < H2_BATCH; i++) {
		u64 id;

		if (i >= x->nev)
			break;
		if (x->ev[i].kind == H2_EV_OPEN) {
			h2_open(c, cr, x, i);
			continue;
		}
		if (x->ev[i].kind == H2_EV_HEAD || x->ev[i].kind == H2_EV_DATA) {
			h2_wrote(x, i);
			continue;
		}
		id = h2_close(c, cr, x, i);
		if (id) {
			req_handler_settle(id);
			req_end_of(id);
		}
	}
	x->nev = 0;
}

/*
 * bpf_loop callback, one round of a call: parse until the call's data is
 * used up or a batch of events is gathered, then act on those. Returns 1
 * when there is nothing more to do.
 */
static long h2_round(u32 i, void *ctx)
{
	struct h2_pass *p = ctx;
	struct conn *c = p->c;
	struct carrier *cr = p->cr;
	struct h2_run *x = p->x;
	long done;

	if (!c || !cr || !x || x->steps >= H2_STEPS)
		return 1;
	done = bpf_loop(H2_STEPS - x->steps, h2_step, &p->x, 0);
	if (done > 0)
		x->steps += done;
	if (x->lost)
		return 1;
	h2_apply(c, cr, x);
	return !x->left;
}

/*
 * A read: since when its bytes were there (ready_take). A write is given
 * what the next read will be, which it has no use for: the verifier follows
 * one state through h2_call for both, and not one for each.
 */
static __noinline u64 h2_ready(struct conn *c, bool rx)
{
	u64 ready = c->tls == 1 ? c->ready_last : c->ready_ns;

	if (rx)
		ready_take(c);
	return ready;
}

/*
 * A call on a client-facing connection that speaks HTTP/2, or may. False if
 * it does not: the call is then HTTP/1's to look at.
 *
 * Streams are requests: one starts at the client's HEADERS frame and ends
 * at the server's END_STREAM. Many are in flight on one connection and the
 * unit that reads their frames serves none of them in particular, so
 * reading binds nobody: which unit works for a stream is for the runtime's
 * own adapter to say.
 *
 * A call can carry any number of stream events (a server refusing a burst
 * of streams resets them all in one write), so it is taken in rounds. What
 * the rounds before a loss did stands: the loss ends every stream of the
 * connection anyway.
 */
static __always_inline bool h2_call(struct conn *c, u64 sk, struct carrier *cr, bool rx,
				    struct call_data *d, u64 now)
{
	struct h2_dir *dir = rx ? &c->h2rx : &c->h2tx;
	u64 pid_tgid = cur_pid_tgid();
	struct h2_pass pass = {
		.c = c,
		.cr = cr,
		.sk = sk,
		.now = now,
		.tid = (u32)pid_tgid,
	};
	bool owner = false, picked = false;
	u32 slot;
	struct h2_run *x;

	if (!dir->synced) {
		/*
		 * A read begun inside a PROXY protocol header (request/http1.h
		 * reads it): its first bytes are the header's, never frames,
		 * whatever they look like, and no run of frames goes on over it.
		 */
		bool in_proxy = rx && c->rx.st >= HS_PROXY_LINE && c->rx.st <= HS_PROXY_SKIP;

		if (in_proxy)
			h2_try_over(dir);
		if (in_proxy || !h2_sync(dir, rx, c->fresh, d)) {
			if (d->total)
				dir->missed = 1;
			return c->proto == PROTO_HTTP2;
		}
		c->proto = PROTO_HTTP2;
		owner = rx;
		/*
		 * In step by what the bytes look like, where they are not the
		 * direction's first: they may be a body that is frames, and a
		 * header block read from them would name a stream wrongly and
		 * fill the table with what the real one never had. The agent
		 * passes over those of this call (src/proto/h2meta.rs).
		 */
		picked = dir->joined && !(c->fresh && !dir->missed);
	}
	slot = scratch_of(pass.cr);
	x = bpf_map_lookup_elem(&REQ_SCRATCH_H2, &slot);
	if (!x)
		return true;
	/* Its header blocks can be decoded: followed from its first byte. */
	h2_run_begin(x, dir, d, c->h2_max_sid, rx, c->fresh && !dir->missed, picked);
	x->conn = c->ref.id;
	x->cgroup_id = bpf_get_current_cgroup_id();
	x->tgid = c->tgid;
	x->tid = pass.tid;
	x->pid_tgid = pid_tgid;
	pass.x = x;
	pass.ready = h2_ready(c, rx);
	x->sk = sk;
	x->now = now;
	x->ready = pass.ready;
	bpf_loop(H2_ROUNDS, h2_round, &pass, 0);
	if (x->exported)
		c->h2_told = 1;
	/* Out of steps with data left, or frames that make no sense. */
	if (x->left || x->lost) {
		bump(REQ_H2_LOST);
		/* The parts it counted are counted: the next stretch goes on from them. */
		dir->hseq = x->h.hseq;
		h2_abort_streams(sk, c);
		c->h2rx.synced = 0;
		c->h2tx.synced = 0;
		/* Header blocks went by unseen: later ones cannot be decoded. */
		c->fresh = 0;
		/*
		 * Which streams were opened went by unseen too, and the highest
		 * one may not have been a stream's (bytes taken for frames that
		 * were not): any the frames open from where they are in step
		 * again are new, as on a connection joined late.
		 */
		c->h2_max_sid = 0;
		return true;
	}
	*dir = x->h;
	c->h2_max_sid = x->max_sid;
	if (x->max_sid > c->h2_seen_sid)
		c->h2_seen_sid = x->max_sid;
	/*
	 * Whoever reads new streams off a connection owns it: the runtime's
	 * adapter finds the connection of a handler through it.
	 */
	if ((owner || x->opened) && unit_moves(&cr->unit)) {
		struct conn_ref *known = bpf_map_lookup_elem(&UNIT_READS, &cr->unit);

		if (!known || known->id != c->ref.id)
			bpf_map_update_elem(&UNIT_READS, &cr->unit, &c->ref, BPF_ANY);
	}
	return true;
}

/*
 * Whether the downstream connection `c` speaks HTTP/2, by this call's bytes:
 * told as a client connection's is (proto/http2.h), with the sides the
 * other way round, the preface being what this process writes. Its calls
 * are streams then, not a write and the reads that answer it.
 */
static __always_inline int down_h2(struct conn *c, bool rx, struct call_data *d)
{
	/* h2rx: the direction the client's side speaks, which is written here. */
	struct h2_dir *dir = rx ? &c->h2tx : &c->h2rx;

	/*
	 * What the server sends, read from its first byte on a connection
	 * whose preface was written: frames from there, wherever the reads
	 * cut them.
	 */
	if (rx && c->proto == PROTO_HTTP2 && c->fresh && !dir->missed && d->total) {
		u32 hseq = dir->hseq;

		__builtin_memset(dir, 0, sizeof(*dir));
		dir->synced = 1;
		dir->hseq = hseq;
		dir->begun = 1;
		return 1;
	}
	if (h2_sync(dir, !rx, c->fresh, d)) {
		c->proto = PROTO_HTTP2;
		/* What a write before opened is no call. */
		c->sent_ns = 0;
		c->owner_req = 0;
		return 1;
	}
	if (d->total)
		dir->missed = 1;
	return 0;
}

/* The call `s` was, over at `end`, is its request's: counted and timed (as down_charge does an HTTP/1 call). */
static __always_inline void down_stream_charge(const struct down_stream *s, u64 end)
{
	struct req_state *req = bpf_map_lookup_elem(&REQ_TABLE, &s->owner);

	if (!req)
		return;
	__sync_fetch_and_add(&req->down_calls, 1);
	__sync_fetch_and_add(&req->down_wait_ns, end - s->open_ns);
	__sync_fetch_and_add(&req->down_service_ns, s->first_ns - s->open_ns);
	__sync_fetch_and_add(&req->down_transfer_ns, s->last_ns - s->first_ns);
}

/*
 * The stream `sid` of the downstream connection `conn` (conn.ref.id, at its
 * h2d_gen `gen`) is a call of the request `req_id`, as the library that made
 * it says. Said after its answer ended, the call is counted now.
 */
static __noinline int down_stream_claim(u64 conn, u32 gen, u32 sid, u64 req_id)
{
	struct down_stream_key key = { .conn = conn, .sid = sid, .gen = gen };
	struct down_stream *s = bpf_map_lookup_elem(&DOWN_STREAMS, &key);
	struct down_stream was;

	if (!s || !req_id || __sync_val_compare_and_swap(&s->owner, 0, req_id))
		return 0;
	if (!*(volatile u64 *)&s->end_ns || __sync_lock_test_and_set(&s->counted, 1))
		return 0;
	was = *s;
	bpf_map_delete_elem(&DOWN_STREAMS, &key);
	down_stream_charge(&was, was.end_ns);
	return 0;
}

/*
 * The i-th event of the batch in `x`, on a downstream connection: a stream
 * this process opened is a call, kept from the write of its HEADERS, and its
 * request's once its answer has ended (as an HTTP/1 call is, request/http1.h:
 * down_charge): the wait from that write to the read that took the end, the
 * first of its answer there at the arrival before the read that took its
 * first frame, the rest by the arrival before the read that took its last.
 * Whose call it is may be said later than its HEADERS were written, by the
 * library that made it (down_stream_claim), on another thread than the one
 * reading its end: one that ended first is kept until then, and whichever of
 * the two sees both the end and the request counts it, once. One reset with
 * none of its answer read is no call.
 */
static __noinline int h2d_event(struct h2_run *x, u32 i)
{
	struct down_stream *s;
	u32 kind;

	if (!x || i >= H2_BATCH)
		return 0;
	x->dkey.conn = x->conn;
	x->dkey.sid = x->ev[i].sid;
	x->dkey.gen = x->gen;
	kind = x->ev[i].kind;
	if (kind == H2_EV_OPEN) {
		x->dval.owner = x->owner;
		x->dval.open_ns = x->start;
		x->dval.first_ns = 0;
		x->dval.last_ns = 0;
		x->dval.end_ns = 0;
		x->dval.counted = 0;
		bpf_map_update_elem(&DOWN_STREAMS, &x->dkey, &x->dval, BPF_ANY);
		return 0;
	}
	s = bpf_map_lookup_elem(&DOWN_STREAMS, &x->dkey);
	if (!s || s->end_ns)
		return 0;
	/* Read: a frame of its answer. */
	if (x->is_tx) {
		u64 at = x->arrived > s->open_ns ? x->arrived : x->now;

		if (!s->first_ns)
			s->first_ns = at;
		if (at > s->last_ns)
			s->last_ns = at;
	}
	if (kind == H2_EV_HEAD || kind == H2_EV_DATA)
		return 0;
	if (!s->first_ns || x->now <= s->open_ns) {
		bpf_map_delete_elem(&DOWN_STREAMS, &x->dkey);
		return 0;
	}
	__sync_lock_test_and_set(&s->end_ns, x->now);
	if (!*(volatile u64 *)&s->owner || __sync_lock_test_and_set(&s->counted, 1))
		return 0;
	x->dval = *s;
	bpf_map_delete_elem(&DOWN_STREAMS, &x->dkey);
	down_stream_charge(&x->dval, x->now);
	return 0;
}

/* bpf_loop callback, one round of a downstream connection's call (as h2_round). */
static long h2d_round(u32 i, void *ctx)
{
	struct h2_run **xp = ctx;
	struct h2_run *x = *xp;
	long done;

	if (!x || x->steps >= H2_STEPS)
		return 1;
	done = bpf_loop(H2_STEPS - x->steps, h2_step, ctx, 0);
	if (done > 0)
		x->steps += done;
	if (x->lost)
		return 1;
	for (u32 k = 0; k < H2_BATCH; k++) {
		if (k >= x->nev)
			break;
		h2d_event(x, k);
	}
	x->nev = 0;
	return !x->left;
}

/*
 * A call on the downstream connection `c`, which speaks HTTP/2, in a
 * direction that is in step: its frames, with the sides the other way round
 * (what is written here is the client's). `sk_rx`: the socket, and in its
 * lowest bit whether this is a read. `start`: when a write began. The
 * streams it opens are calls of the request its unit is known to make
 * them for; where that is not known, of the one their library names later
 * (down_stream_claim), or of none.
 */
__noinline int h2d_call(struct conn *c, struct carrier *cr, struct call_data *d, u64 sk_rx,
			u64 start)
{
	struct h2_dir *dir;
	struct h2_run *x;
	bool rx;
	u32 slot;

	if (!c || !cr || !d)
		return 0;
	rx = sk_rx & 1;
	dir = rx ? &c->h2tx : &c->h2rx;
	if (!dir->synced)
		return 0;
	slot = scratch_of(cr);
	x = bpf_map_lookup_elem(&REQ_SCRATCH_H2, &slot);
	if (!x)
		return 0;
	h2_run_begin(x, dir, d, c->h2_max_sid, !rx, false, false);
	x->quiet = 1;
	x->conn = c->ref.id;
	x->gen = c->h2d_gen;
	x->sk = sk_rx & ~1ULL;
	x->now = bpf_ktime_get_boot_ns();
	x->start = start;
	x->arrived = c->rx_ns && c->rx_ns < x->now ? c->rx_ns : x->now;
	x->owner = 0;
	/*
	 * Copies, of what is a map's key or value below: memory a global
	 * function is given is neither to verifiers before 6.2, and with the
	 * carrier's and the connection's own nothing loaded on 5.17 and 6.1.
	 */
	_Static_assert(sizeof(cr->unit) == sizeof(x->okey), "a unit_key fits h2_run.okey");
	_Static_assert(sizeof(c->ref) == sizeof(x->oval), "a conn_ref fits h2_run.oval");
	__builtin_memcpy(x->okey, &cr->unit, sizeof(x->okey));
	__builtin_memcpy(x->oval, &c->ref, sizeof(x->oval));
	if (!rx && unit_moves(&cr->unit)) {
		struct unit_path *p = bpf_map_lookup_elem(&UNIT_PATH, x->okey);

		/* A unit that writes its own request's call and no other. */
		if (p && p->own_call)
			x->owner = cr->req_id;
	}
	bpf_loop(H2_ROUNDS, h2d_round, &x, 0);
	x = bpf_map_lookup_elem(&REQ_SCRATCH_H2, &slot);
	if (!x)
		return 0;
	/* Out of steps with data left, or frames that make no sense. */
	if (x->left || x->lost) {
		bump(REQ_H2_LOST);
		c->h2rx.synced = 0;
		c->h2tx.synced = 0;
		c->h2_max_sid = 0;
		c->h2d_gen++;
		/* Neither direction is followed from its first byte any more. */
		c->fresh = 0;
		return 0;
	}
	*dir = x->h;
	c->h2_max_sid = x->max_sid;
	/* A task that opened a stream here owns the connection (runtime/rust_h2.h). */
	if (x->opened && cr->unit.kind == UNIT_TOKIO_TASK) {
		struct conn_ref *known = bpf_map_lookup_elem(&DOWN_OPENER, x->okey);

		if (!known || known->id != c->ref.id)
			bpf_map_update_elem(&DOWN_OPENER, x->okey, x->oval, BPF_ANY);
	}
	return 0;
}

/* A call on a client connection: HTTP/2's if that is what it speaks (h2_call), HTTP/1's if not. */
static __always_inline void on_client_data(struct conn *c, u64 sk, struct carrier *cr, bool rx,
					   struct call_data *d, u64 now)
{
	u8 missed = c->h2rx.missed;

	if (c->proto != PROTO_HTTP1 && h2_call(c, sk, cr, rx, d, now)) {
		/* HTTP/2. */
	} else {
		/* Segments with no address to read them at; those of an iovec array are fetched (http_parse). */
		if (d->truncated && !d->iov)
			bump(REQ_IOV_TRUNCATED);
		if (rx) {
			on_client_read(c, sk, cr, d, now);
			/*
			 * Bytes HTTP/1 read whole and began no request with: a
			 * PROXY header (or some of it), blank lines. HTTP/2's
			 * stream begins after them: none of it went by.
			 */
			if (!missed && c->proto == PROTO_UNKNOWN &&
			    (c->rx.st == HS_START ||
			     (c->rx.st >= HS_PROXY_LINE && c->rx.st <= HS_PROXY_SKIP)))
				c->h2rx.missed = 0;
		} else
			on_client_write(c, cr, d, now);
	}
}

#endif
