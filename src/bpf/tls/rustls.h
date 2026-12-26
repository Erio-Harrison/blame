/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * TLS through rustls (0.23): where it takes in the plaintext of a record it
 * received and the plaintext it is given to send, for tls.h. The user side
 * is src/tls/rustls.rs.
 *
 * - `CommonState::take_received_plaintext(&mut self, bytes: Payload)`: a
 *   record's plaintext, by reference in the second argument: a word, then
 *   the pointer and the length (Payload::Borrowed and Owned alike).
 * - `CommonState::send_appdata_encrypt(&mut self, payload: OutboundChunks,
 *   limit)`: plaintext to send, by reference in the second argument. A zero
 *   first word is OutboundChunks::Single: pointer and length follow;
 *   otherwise Multiple: the first word points to a list of (pointer, length),
 *   then its length, and the range of the concatenation that is sent.
 *   It returns how many bytes of it were taken: read where it returns
 *   (up_rs_tls_tx_ret), as only that many are sent.
 * - The library holds no socket: rustls
 *   reads and writes through its caller. A record's plaintext is taken in
 *   right after the read that brought it, by the same unit on the same
 *   thread (cr->rs_rd_*); what it is given to send goes out in the next
 *   socket call of that unit on that thread, a write (cr->rs_tx, taken in
 *   call_exit by rs_tx_take() in place of the write's ciphertext). The
 *   list of buffers of a Multiple is rustls's own, gone by the write: it
 *   is copied here, cut to the range sent. The buffers are the caller's,
 *   there until its write returns.
 * - rustls takes in at most what its buffer limit allows at a time (some
 *   64 KiB) and is offered the rest again: a longer response ends at the
 *   write that sends its last part, not at the last byte of that part. Anything else: not looked at (TLS_NO_SOCKET). The
 *   connection object moves after its handshake, so it identifies nothing.
 * - A request starts where rustls takes its record in, not where the
 *   program reads it from rustls, which is not seen: one sent right after
 *   the client's end of the handshake is taken in with it, and what the
 *   program does before its first read is in the request's time.
 */
#ifndef BLAME_TLS_RUSTLS_H
#define BLAME_TLS_RUSTLS_H

/* A record's plaintext is at most 2^14 bytes; what is handed to send, far less than this. */
#define RS_RECORD_MAX (1 << 15)
#define RS_SEND_MAX (1 << 26)

/*
 * The current thread's carrier. Which unit it runs was told at the socket
 * call before (the read that brought the record), or by the runtime's
 * probes around the poll the call is in.
 */
static __always_inline struct carrier *rs_carrier(bool create)
{
	struct carrier *cr = carrier_of_current(false);

	if (!cr) {
		if (!create || !traced(cur_pid_tgid() >> 32))
			return NULL;
		cr = carrier_of_current(true);
		if (!cr)
			return NULL;
	}
	return cr;
}

SEC("uprobe")
int up_rs_tls_rx(struct pt_regs *ctx)
{
	struct carrier *cr = rs_carrier(false);
	u64 w[3] = {};

	if (!cr || bpf_probe_read_user(w, sizeof(w), (void *)c_arg(ctx, 1)))
		return 0;
	if (!w[1] || !w[2] || w[2] > RS_RECORD_MAX)
		return 0;
	if (!cr->rs_rd_sk || !unit_eq(&cr->rs_rd_unit, &cr->unit)) {
		bump(TLS_NO_SOCKET);
		return 0;
	}
	tls_mark((struct sock *)cr->rs_rd_sk);
	tls_feed(cr->rs_rd_sk, w[1], w[2], true);
	return 0;
}

/*
 * What a unit handed over and could not send: its socket was full. The
 * task goes on when the socket has room, on any thread, and may send it
 * with no more handed over first (a flush).
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct unit_key);
	__type(value, struct rs_parked);
} RS_PARKED SEC(".maps");

/* Entries put there and not taken back: nothing is looked up while there are none. */
s64 rs_parked_n;

/*
 * The first `total` bytes of the `n` buffers kept, as the data of the
 * write that sends them: the first ones as a vectored call's are given
 * (call_iovecs), and when there is more, the copy of the list for the
 * parser to fetch the rest from as it gets to them.
 */
static __noinline int rs_tx_shape(struct carrier *cr, u32 n, u64 total)
{
	struct call_data *d;
	u64 seen = 0;

	if (!cr)
		return 0;
	d = &cr->rs_tx_d;
	__builtin_memset(d, 0, sizeof(*d));
	d->total = total;
	for (int i = 0; i < HTTP_SEGS - 1; i++) {
		u64 len;

		if (i >= n || seen >= total)
			break;
		len = cr->rs_tx_p.vec[2 * i + 1];
		d->base[i] = cr->rs_tx_p.vec[2 * i];
		d->len[i] = len < total - seen ? len : total - seen;
		seen += d->len[i];
		d->nseg = i + 1;
	}
	if (seen >= total)
		return 0;
	d->iov = (u64)cr->rs_tx_p.vec;
	d->iovcnt = n > RS_CHUNKS ? RS_CHUNKS : n;
	d->iov_kern = 1;
	d->truncated = 1;
	d->base[d->nseg & (HTTP_SEGS - 1)] = 0;
	d->len[d->nseg & (HTTP_SEGS - 1)] = total - seen;
	d->nseg++;
	return 0;
}

/*
 * What the thread holds to send is not going out from here: kept for its
 * unit if that is a task (which may be run by another thread next), not
 * seen otherwise.
 */
static __noinline int rs_tx_park(struct carrier *cr)
{
	if (!cr || !cr->rs_tx)
		return 0;
	cr->rs_tx_p.n = cr->rs_tx;
	cr->rs_tx_p.total = cr->rs_tx_d.total;
	cr->rs_tx = 0;
	cr->rs_tx_wait = 0;
	if (unit_moves(&cr->rs_tx_unit) &&
	    !bpf_map_update_elem(&RS_PARKED, &cr->rs_tx_unit, &cr->rs_tx_p, BPF_ANY))
		__sync_fetch_and_add(&rs_parked_n, 1);
	else
		bump(TLS_NO_SOCKET);
	return 0;
}

/*
 * What the thread's unit had to leave unsent, on whichever thread: its
 * again, at a write of `sk` or when it hands over more (`sk` 0).
 */
static __noinline int rs_tx_unpark(struct carrier *cr, u64 sk)
{
	struct rs_parked *p;

	if (!cr || cr->rs_tx || !unit_moves(&cr->unit))
		return 0;
	p = bpf_map_lookup_elem(&RS_PARKED, &cr->unit);
	/* A write to another socket than the one that was full is not its write. */
	if (!p || (sk && p->sk && p->sk != sk))
		return 0;
	/* Too much to copy but with a helper. */
	if (bpf_probe_read_kernel(&cr->rs_tx_p, sizeof(cr->rs_tx_p), p))
		return 0;
	bpf_map_delete_elem(&RS_PARKED, &cr->unit);
	__sync_fetch_and_add(&rs_parked_n, -1);
	if (!cr->rs_tx_p.n || cr->rs_tx_p.n > RS_CHUNKS)
		return 0;
	rs_tx_shape(cr, cr->rs_tx_p.n, cr->rs_tx_p.total);
	cr->rs_tx = cr->rs_tx_p.n;
	cr->rs_tx_unit = cr->unit;
	return 0;
}

/*
 * A write `sk` did not take. One that was full will be written to again:
 * what was handed over waits for that, with the thread, or by its unit if
 * that is a task. Any other failure: it is not seen.
 */
static __noinline int rs_tx_unsent(struct carrier *cr, long ret, u64 sk)
{
	/* Not a socket's: a write of something else, which says nothing of it. */
	if (!cr || !cr->rs_tx || !sk)
		return 0;
	if (ret == -EAGAIN) {
		cr->rs_tx_p.sk = sk;
		if (unit_moves(&cr->rs_tx_unit))
			rs_tx_park(cr);
		else
			cr->rs_tx_wait = 1;
		return 0;
	}
	cr->rs_tx = 0;
	cr->rs_tx_wait = 0;
	bump(TLS_NO_SOCKET);
	return 0;
}

/* The list of an OutboundChunks::Multiple, a buffer at a time. */
struct rs_walk {
	struct carrier *cr;
	/* [start, end) of the concatenation of the `count` buffers listed at `list`. */
	u64 list;
	u64 count;
	u64 start;
	u64 end;
	/* Where in the concatenation the next buffer begins. */
	u64 pos;
	/* Buffers held already, and those kept of this list behind them. */
	u32 base;
	u32 n;
	u32 bad;
};

static long rs_list_step(u32 i, void *ctx)
{
	struct rs_walk *w = ctx;
	struct carrier *cr = w->cr;
	u64 piece[2], lo, hi, from, to;
	u32 at;

	if (!cr || i >= w->count || w->pos >= w->end)
		return 1;
	if (bpf_probe_read_user(piece, sizeof(piece), (void *)(w->list + 16 * i))) {
		w->bad = 1;
		return 1;
	}
	lo = w->pos;
	hi = lo + piece[1];
	w->pos = hi;
	if (hi <= w->start || !piece[1])
		return 0;
	at = w->base + w->n;
	/* No room: counted, not seen. */
	if (at >= RS_CHUNKS)
		return 0;
	from = w->start > lo ? w->start - lo : 0;
	to = (w->end < hi ? w->end : hi) - lo;
	cr->rs_tx_p.vec[(2 * at) & (2 * RS_CHUNKS - 1)] = piece[0] + from;
	cr->rs_tx_p.vec[(2 * at + 1) & (2 * RS_CHUNKS - 1)] = to - from;
	w->n++;
	return 0;
}

SEC("uprobe")
int up_rs_tls_tx(struct pt_regs *ctx)
{
	struct carrier *cr = rs_carrier(true);
	struct rs_walk walk = {};
	u64 w[4] = {}, total = 0;
	u32 base;
	u8 n = 0;

	if (!cr || bpf_probe_read_user(w, sizeof(w), (void *)c_arg(ctx, 1)))
		return 0;
	/*
	 * Which unit hands it over, as tls_begin() asks: without the runtime's
	 * probes the thread may have gone on to another task since its last
	 * socket call, and the write's own call will ask again.
	 */
	if (cr->rt.runtime > RT_NONE || cr->rt_gen != rt_gen)
		unit_sync(cr, bpf_get_current_task_btf(), bpf_ktime_get_boot_ns(), true);
	/*
	 * What was handed over before and has not gone out: this comes behind
	 * it if it is the same unit's and the same connection's (rustls took
	 * only a part and is offered the next, or the socket was full), with
	 * what the unit left unsent on another thread first. A thread that is
	 * no task's runs one connection after another: what it holds of the
	 * last one is not seen then.
	 */
	if (cr->rs_tx &&
	    (!unit_eq(&cr->rs_tx_unit, &cr->unit) || cr->rs_tx_p.conn != c_arg(ctx, 0)))
		rs_tx_park(cr);
	if (!cr->rs_tx && rs_parked_n > 0)
		rs_tx_unpark(cr, 0);
	/* Unless the unit has gone on to another connection: nothing to come behind. */
	if (cr->rs_tx && cr->rs_tx_p.conn != c_arg(ctx, 0)) {
		cr->rs_tx = 0;
		cr->rs_tx_wait = 0;
		bump(TLS_NO_SOCKET);
	}
	if (!cr->rs_tx) {
		cr->rs_tx_p.sk = 0;
		cr->rs_tx_p.conn = c_arg(ctx, 0);
	}
	base = cr->rs_tx;
	cr->rs_tx_n = 0;
	cr->rs_tx_want = 0;
	if (!w[0]) {
		/* Single: one buffer. */
		if (!w[1] || !w[2] || w[2] > RS_SEND_MAX)
			return 0;
		if (base < RS_CHUNKS) {
			cr->rs_tx_p.vec[(2 * base) & (2 * RS_CHUNKS - 1)] = w[1];
			cr->rs_tx_p.vec[(2 * base + 1) & (2 * RS_CHUNKS - 1)] = w[2];
			n = 1;
		}
		total = w[2];
	} else {
		/* Multiple: [start, end) of the concatenation of the w[1] buffers listed at w[0]. */
		u64 list = w[0], count = w[1], start = w[2], end = w[3];

		if (!count || end <= start || end - start > RS_SEND_MAX)
			return 0;
		total = end - start;
		walk.cr = cr;
		walk.list = list;
		walk.count = count;
		walk.start = start;
		walk.end = end;
		walk.base = base;
		bpf_loop(RS_CHUNKS, rs_list_step, &walk, 0);
		n = walk.n;
		/*
		 * The list says less than the range: not what it was taken for.
		 * More buffers than are kept: the rest is counted, not seen.
		 */
		if (walk.bad || (walk.pos < end && count <= RS_CHUNKS))
			return 0;
	}
	cr->rs_tx_n = n;
	cr->rs_tx_want = total;
	return 0;
}

/* The buffers on offer, cut to the bytes rustls took of them. */
struct rs_clip {
	struct carrier *cr;
	u64 left;
	u32 base;
	u32 n;
	u32 kept;
};

static long rs_clip_step(u32 i, void *ctx)
{
	struct rs_clip *k = ctx;
	struct carrier *cr = k->cr;
	u32 at = k->base + i;
	u64 len;

	if (!cr || i >= k->n || at >= RS_CHUNKS || !k->left)
		return 1;
	len = cr->rs_tx_p.vec[(2 * at + 1) & (2 * RS_CHUNKS - 1)];
	if (len > k->left)
		len = k->left;
	cr->rs_tx_p.vec[(2 * at + 1) & (2 * RS_CHUNKS - 1)] = len;
	k->left -= len;
	k->kept = i + 1;
	return 0;
}

/*
 * How much of what it was offered rustls took: all of it, or what its
 * buffer of records to send had room for (the rest is offered again once
 * some of that has gone out), or nothing. That much goes out in the unit's
 * next write, behind what it took before and has not sent.
 */
SEC("uprobe")
int up_rs_tls_tx_ret(struct pt_regs *ctx)
{
	struct carrier *cr = rs_carrier(false);
	struct rs_clip clip = {};
	u64 took = c_ret(ctx), want, held;

	if (!cr)
		return 0;
	want = cr->rs_tx_want;
	cr->rs_tx_want = 0;
	if (!want || !took)
		return 0;
	if (took > want)
		took = want;
	clip.cr = cr;
	clip.left = took;
	clip.base = cr->rs_tx;
	clip.n = cr->rs_tx_n;
	bpf_loop(RS_CHUNKS, rs_clip_step, &clip, 0);
	held = cr->rs_tx ? cr->rs_tx_d.total : 0;
	cr->rs_tx = (clip.base + clip.kept) & (2 * RS_CHUNKS - 1);
	cr->rs_tx_n = 0;
	/* Not one buffer of it could be read: nothing to send for it is known. */
	if (!cr->rs_tx)
		return 0;
	rs_tx_shape(cr, cr->rs_tx, held + took);
	cr->rs_tx_unit = cr->unit;
	return 0;
}

#endif
