/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * When each HTTP/2 stream's data arrived on a client connection (Go's
 * grpc-go and net/http clients). A connection's reader reads frames of many
 * streams at once; request/path.h cuts what it hands on at the read's latest arrival, which
 * is short for the streams whose data came earlier. Here the connection
 * keeps its latest arrivals with how far into the byte stream each reached
 * (tcp_sock.rcv_nxt), and its reads are walked frame by frame: where each
 * stream's latest DATA or HEADERS frame ends in the byte stream. When the
 * library handles that stream's frame (a probe), the arrival that brought
 * its last byte is when it was there.
 */
#ifndef BLAME_REQUEST_H2C_H
#define BLAME_REQUEST_H2C_H

/* Data arrived on `sk`, reaching `seq` in its byte stream. */
static __always_inline void h2c_arrived(u64 sk, u64 now)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	u32 i;

	if (!h)
		return;
	if (!h->first_ns)
		h->first_ns = now;
	i = h->arr_i++ % H2C_ARR;
	if (i < H2C_ARR) {
		h->arr_t[i] = now;
		h->arr_seq[i] = BPF_CORE_READ(tp, rcv_nxt);
	}
}

/* The arrival that brought the byte before `end` in the byte stream (0: not kept any more). */
static __always_inline u64 h2c_arrival(const struct h2c *h, u32 end)
{
	u64 best = 0;

#pragma unroll
	for (int i = 0; i < H2C_ARR; i++) {
		if (h->arr_t[i] && (s32)(h->arr_seq[i] - end) >= 0 && (!best || h->arr_t[i] < best))
			best = h->arr_t[i];
	}
	return best;
}

struct h2c_walk {
	u64 sk;
	u64 base;
	u32 len;
	u32 off;
	u32 start;
	u8 record;
	u8 ok;
};

/* One frame header at walk->off: the frame, recorded if asked; 1 = stop. */
static long h2c_step(u32 i, void *ctx)
{
	struct h2c_walk *w = ctx;
	u8 hdr[9];
	u32 flen, end;

	if (w->off == w->len) {
		w->ok = 1;
		return 1;
	}
	if (w->off + 9 > w->len || bpf_probe_read_user(hdr, 9, (void *)(w->base + w->off)))
		return 1;
	flen = (u32)hdr[0] << 16 | (u32)hdr[1] << 8 | hdr[2];
	if (hdr[3] > 9 || flen > (1 << 20))
		return 1;
	end = w->off + 9 + flen;
	if (w->record && (hdr[3] == 0 || hdr[3] == 1)) {
		struct h2c_key key = {};
		u32 seq = w->start + end;

		key.sk = w->sk;
		key.sid = ((u32)hdr[5] << 24 | (u32)hdr[6] << 16 | (u32)hdr[7] << 8 | hdr[8]) & 0x7fffffff;
		bpf_map_update_elem(&H2C_STREAMS, &key, &seq, BPF_ANY);
	}
	if (end >= w->len) {
		/* The frame goes on into the next read (or ends this one exactly). */
		w->off = end;
		w->ok = 1;
		return 1;
	}
	w->off = end;
	return 0;
}

/*
 * The reader read `len` bytes at `base` from `sk`. Out of step (attached late,
 * or a frame header split between reads), a read is taken as starting with a
 * frame only if its frames chain to its end.
 */
static __always_inline void h2c_read(u64 sk, u64 base, u32 len)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct h2c_walk w = {};

	if (!h || !len)
		return;
	h->first_ns = 0;
	w.sk = sk;
	w.base = base;
	w.len = len;
	w.start = BPF_CORE_READ(tp, copied_seq) - len;
	if (h->synced && h->skip) {
		if (h->skip >= len) {
			h->skip -= len;
			return;
		}
		w.off = h->skip;
	}
	if (!h->synced) {
		bpf_loop(H2C_FRAMES, h2c_step, &w, 0);
		if (!w.ok)
			return;
		w.off = 0;
		w.ok = 0;
	}
	w.record = 1;
	bpf_loop(H2C_FRAMES, h2c_step, &w, 0);
	h->synced = w.ok;
	h->skip = w.ok && w.off > len ? w.off - len : 0;
}

/*
 * A Go HTTP/2 client handles a frame of stream `sid` on the connection its
 * goroutine `goid` last read (`sk`): what that goroutine wakes until its next
 * frame waited for that stream's data.
 */
static __always_inline void h2c_handle(struct carrier *cr, u64 sk, u32 sid, u64 goid)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);
	struct h2c_key key = { .sk = sk, .sid = sid };
	struct h2c fresh = {};
	u32 *end;

	cr->h2c_clip = 0;
	cr->h2c_goid = goid;
	if (!h) {
		/* First seen: followed from its next reads on. */
		bpf_map_update_elem(&H2C_CONNS, &sk, &fresh, BPF_NOEXIST);
		return;
	}
	end = bpf_map_lookup_elem(&H2C_STREAMS, &key);
	if (end)
		cr->h2c_clip = h2c_arrival(h, *end);
}

#endif
