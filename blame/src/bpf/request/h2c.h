/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * When each HTTP/2 stream's data arrived on a client connection (Go's
 * grpc-go and net/http clients). A connection's reader reads frames of many
 * streams at once; request/path.h cuts what it hands on at the read's latest arrival, which
 * is short for the streams whose data came earlier. Here the connection
 * keeps its latest arrivals with how far into the byte stream each reached
 * (tcp_sock.rcv_nxt), and its reads are walked frame by frame: where each
 * stream's latest DATA, HEADERS or CONTINUATION frame ends in the byte
 * stream. When the library handles that stream's frame (a probe), the
 * arrival that brought its last byte is when it was there: the reading
 * goroutine's data_clip (request/path.h), for what it wakes until it reads
 * again, which raises it to that read's latest arrival.
 *
 * What it wakes meanwhile may be for a frame no probe sees (WINDOW_UPDATE,
 * RST_STREAM...) that came after the probed one: a place reaches on over
 * such frames to the next DATA, HEADERS or CONTINUATION, so it is never
 * before theirs. A read that is not walked to its end leaves its frames'
 * places unknown; they are cut at the socket's latest arrival, never at an
 * older frame's.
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
	u32 gen;
	/* Where in the read the last frame that ends in it ends. */
	u32 done;
	/* The last DATA/HEADERS/CONTINUATION frame's stream, if `last`; frames of other kinds after it (`gap`). */
	u32 last_sid;
	u8 last;
	u8 gap;
	u8 record;
	u8 ok;
};

static __always_inline void h2c_place(struct h2c_walk *w, u32 sid, u32 end)
{
	struct h2c_key key = {};
	struct h2c_place place = { .end = end, .gen = w->gen };

	key.sk = w->sk;
	key.sid = sid;
	bpf_map_update_elem(&H2C_STREAMS, &key, &place, BPF_ANY);
}

/* One frame header at walk->off: the frame, placed if asked; 1 = stop. */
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
	if (w->record) {
		/* DATA, HEADERS or CONTINUATION: a header block ends with its last CONTINUATION. */
		if (hdr[3] == 0 || hdr[3] == 1 || hdr[3] == 9) {
			if (w->last && w->gap)
				h2c_place(w, w->last_sid, w->start + w->off);
			w->last_sid = ((u32)hdr[5] << 24 | (u32)hdr[6] << 16 | (u32)hdr[7] << 8 | hdr[8]) &
				      0x7fffffff;
			w->last = 1;
			w->gap = 0;
			h2c_place(w, w->last_sid, w->start + end);
		} else if (w->last) {
			w->gap = 1;
		}
	}
	if (end >= w->len) {
		/* The frame goes on into the next read (or ends this one exactly). */
		if (end == w->len)
			w->done = end;
		w->off = end;
		w->ok = 1;
		return 1;
	}
	w->done = end;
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
			goto unplaced;
		w.off = 0;
		w.ok = 0;
		w.done = 0;
		h->last = 0;
	}
	w.record = 1;
	w.gen = h->gen;
	w.last = h->last;
	w.last_sid = h->last_sid;
	bpf_loop(H2C_FRAMES, h2c_step, &w, 0);
	if (!w.ok)
		goto unplaced;
	if (w.last && w.gap)
		h2c_place(&w, w.last_sid, w.start + w.done);
	h->synced = 1;
	h->skip = w.off > len ? w.off - len : 0;
	h->last = w.last;
	h->last_sid = w.last_sid;
	return;
unplaced:
	/*
	 * Frames of this read were not placed: places from before it no
	 * longer stand for their streams' latest frames.
	 */
	h->synced = 0;
	h->last = 0;
	h->gen++;
	bump(H2C_UNSYNCED);
}

/* A read of `sk` whose bytes are not walked (not one piece that is seen): as one out of step. */
static __always_inline void h2c_unread(u64 sk)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);

	if (!h)
		return;
	h->first_ns = 0;
	h->synced = 0;
	h->last = 0;
	h->gen++;
	bump(H2C_UNSYNCED);
}

/*
 * Follow `sk` from here (`synced`: its next read begins with a frame). Its
 * gen begins at random: places of an earlier connection on the same socket
 * address are not this one's.
 */
static __always_inline void h2c_new(u64 sk, bool synced, u64 how)
{
	u32 zero = 0;
	struct h2c *h = bpf_map_lookup_elem(&H2C_NEW, &zero);

	if (!h)
		return;
	__builtin_memset(h, 0, sizeof(*h));
	h->synced = synced;
	h->gen = bpf_get_prandom_u32();
	if (!bpf_map_update_elem(&H2C_CONNS, &sk, h, how))
		bump(H2C_FOLLOWED);
}

/*
 * A client wrote `len` bytes at `base` on `sk`: one that begins its
 * connection with HTTP/2's preface is followed from here, every frame it
 * reads in step from the first. (One already open is followed from the
 * first frame it is seen to handle: h2c_handle.)
 */
static __always_inline void h2c_wrote(u64 sk, u64 base, u32 len)
{
	u32 word = 0;

	if (len < 24 || bpf_probe_read_user(&word, sizeof(word), (void *)base) ||
	    word != FOURCC('P', 'R', 'I', ' '))
		return;
	h2c_new(sk, true, BPF_ANY);
}

/*
 * A Go HTTP/2 client's goroutine `reader` handles a frame of stream `sid` on
 * the connection it last read (`sk`): what it wakes until it reads again
 * waited for that stream's data.
 */
static __always_inline void h2c_handle(const struct unit_key *reader, u64 sk, u32 sid)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);
	struct unit_path *p = path_of(reader, false);
	struct h2c_key key = { .sk = sk, .sid = sid };
	struct h2c_place *place;
	u64 at = 0;

	place = h ? bpf_map_lookup_elem(&H2C_STREAMS, &key) : NULL;
	if (h && place && place->gen == h->gen)
		at = h2c_arrival(h, place->end);
	if (!at) {
		/* Not known: the socket's latest arrival, which is no earlier than the frame's. */
		at = sk_arrived(sk);
		bump(H2C_UNPLACED);
	}
	if (p)
		p->data_clip = at;
	/* First seen: followed from its next reads on. */
	if (!h)
		h2c_new(sk, false, BPF_NOEXIST);
}

#endif
