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
 * older frame's. A frame whose arrival is no longer kept (H2C_ARR) is cut
 * at the earliest one that is, which came after it; both are counted
 * (H2C_UNPLACED).
 */
#ifndef BLAME_REQUEST_H2C_H
#define BLAME_REQUEST_H2C_H

/* Where a new struct h2c is made: too big for the stack of the calls that make one. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct h2c);
} H2C_NEW SEC(".maps");

/*
 * A stream of such a connection: where in the byte stream its latest DATA,
 * HEADERS or CONTINUATION frame ends, placed while the connection's gen was
 * `gen`.
 */
struct h2c_key {
	u64 sk;
	u32 sid;
	u32 _pad;
};

struct h2c_place {
	u32 end;
	u32 gen;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct h2c_key);
	__type(value, struct h2c_place);
} H2C_STREAMS SEC(".maps");

/*
 * What is kept of the connection at `sk`. Not what was kept of an earlier
 * one at the same address, which is dropped here.
 */
static __always_inline struct h2c *h2c_of(u64 sk)
{
	struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &sk);

	if (h && h->conn != conn_id_at(sk)) {
		bpf_map_delete_elem(&H2C_CONNS, &sk);
		return NULL;
	}
	return h;
}

/* Data arrived on `sk`, reaching `seq` in its byte stream. */
static __always_inline void h2c_arrived(u64 sk, u64 now)
{
	struct h2c *h = h2c_of(sk);
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	u32 i;

	if (!h)
		return;
	if (!h->first_ns)
		h->first_ns = now;
	i = h->arr_i++ % H2C_ARR;
	if (i < H2C_ARR) {
		/* The one written over reached this far: the bytes up to it lose their arrival. */
		if (h->arr_i > H2C_ARR)
			h->known_from = h->arr_seq[i];
		h->arr_t[i] = now;
		h->arr_seq[i] = BPF_CORE_READ(tp, rcv_nxt);
	}
}

/* The arrival `back` before the latest one kept (`back` < kept ones). */
static __always_inline u32 h2c_back(const struct h2c *h, u32 back)
{
	return (h->arr_i - 1 - back) % H2C_ARR;
}

/*
 * When the byte before `end` in the byte stream arrived: the first arrival
 * that reached past it. 0 if none kept did. `*known`: whether that is so,
 * or only the first kept arrival, which is no earlier (the byte came before
 * the connection was followed, or more than H2C_ARR arrivals ago).
 */
static __always_inline u64 h2c_arrival(const struct h2c *h, u32 end, bool *known)
{
	u32 kept = h->arr_i < H2C_ARR ? h->arr_i : H2C_ARR, lo = 0, hi = kept, i;

	*known = false;
	/* Arrivals from the latest back reach less and less far: the last one back that reaches `end`. */
	i = h2c_back(h, 0);
	if (!kept || i >= H2C_ARR || (s32)(h->arr_seq[i] - end) < 0)
		return 0;
	/* Reaching: back < lo + 1; not reaching or not kept: back >= hi. */
	lo = 1;
#pragma unroll
	for (int step = 0; step < H2C_ARR_STEPS; step++) {
		u32 mid = (lo + hi) / 2;
		bool reaches;

		i = h2c_back(h, mid);
		reaches = i < H2C_ARR && (s32)(h->arr_seq[i] - end) >= 0;
		if (lo < hi && reaches)
			lo = mid + 1;
		else if (lo < hi)
			hi = mid;
	}
	i = h2c_back(h, lo - 1);
	if (i >= H2C_ARR)
		return 0;
	*known = (s32)(end - h->known_from) > 0;
	return h->arr_t[i];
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
	/* Bytes of a frame header the read ends in (record only). */
	u8 tail;
	/* Every byte of the read is placed at `start` (plaintext of one TLS record, which ends there). */
	u8 fixed;
};

/* Where in the byte stream the byte `off` into the read is placed. */
static __always_inline u32 h2c_pos(const struct h2c_walk *w, u32 off)
{
	return w->fixed ? w->start : w->start + off;
}

static __always_inline void h2c_place(struct h2c_walk *w, u32 sid, u32 end)
{
	struct h2c_key key = {};
	struct h2c_place place = { .end = end, .gen = w->gen };

	key.sk = w->sk;
	key.sid = sid;
	bpf_map_update_elem(&H2C_STREAMS, &key, &place, BPF_ANY);
}

/*
 * The length of the frame whose header is `hdr`; -1 if it is not one: an
 * unknown type, the reserved bit set, longer than any peer may send.
 */
static __always_inline s32 h2c_flen(const u8 *hdr)
{
	u32 flen = (u32)hdr[0] << 16 | (u32)hdr[1] << 8 | hdr[2];

	if (hdr[3] > 9 || hdr[5] & 0x80 || flen > (1 << 20))
		return -1;
	return flen;
}

/*
 * The frame with header `hdr` from `fstart` to `fend` in the byte stream,
 * placed if its stream's: DATA, HEADERS or CONTINUATION (a header block
 * ends with its last CONTINUATION).
 */
static __always_inline void h2c_frame(struct h2c_walk *w, const u8 *hdr, u32 fstart, u32 fend)
{
	if (!w->record)
		return;
	if (hdr[3] == 0 || hdr[3] == 1 || hdr[3] == 9) {
		if (w->last && w->gap)
			h2c_place(w, w->last_sid, fstart);
		w->last_sid = ((u32)hdr[5] << 24 | (u32)hdr[6] << 16 | (u32)hdr[7] << 8 | hdr[8]) &
			      0x7fffffff;
		w->last = 1;
		w->gap = 0;
		h2c_place(w, w->last_sid, fend);
	} else if (w->last) {
		w->gap = 1;
	}
}

/* One frame header at walk->off: the frame, placed if asked; 1 = stop. */
static long h2c_step(u32 i, void *ctx)
{
	struct h2c_walk *w = ctx;
	u8 hdr[9];
	s32 flen;
	u32 end;

	if (w->off == w->len) {
		w->ok = 1;
		return 1;
	}
	if (w->off + 9 > w->len) {
		/* In step, the read ends in a header: the next one has the rest. */
		if (w->record) {
			w->tail = w->len - w->off;
			w->ok = 1;
		}
		return 1;
	}
	if (bpf_probe_read_user(hdr, 9, (void *)(w->base + w->off)))
		return 1;
	flen = h2c_flen(hdr);
	if (flen < 0)
		return 1;
	end = w->off + 9 + flen;
	h2c_frame(w, hdr, h2c_pos(w, w->off), h2c_pos(w, end));
	if (end >= w->len) {
		/*
		 * The frame goes on into the next read (or ends this one
		 * exactly). Out of step, only a read that ends with a frame is
		 * taken to begin with one: a length read from the middle of a
		 * frame reaches past the read's end all too easily.
		 */
		if (end == w->len)
			w->done = end;
		else if (!w->record)
			return 1;
		w->off = end;
		w->ok = 1;
		return 1;
	}
	w->done = end;
	w->off = end;
	return 0;
}

/*
 * The read begins with the rest of a frame header the read before ended
 * in: that frame, and where in this read it ends (w->off). 0 = not read.
 */
static __always_inline bool h2c_header_rest(struct h2c_walk *w, const struct h2c *h)
{
	u64 rest, part, low;
	u32 n = h->part_n, need = 9 - n;
	/*
	 * Read into a cleared buffer twice the most it takes, by a length
	 * bounded by its mask: verifiers before 6.2 neither take a read into
	 * the stack that may be short of a length for a write, nor carry a
	 * bound checked in a register to its copy on the stack, where the
	 * compiler may keep need. The header is put together in the same
	 * buffer afterwards: the stack of this chain of calls is near its 512
	 * bytes.
	 */
	u8 hdr[16] = {};
	s32 flen;

	if (n < 1 || n > 8 || need > w->len || bpf_probe_read_user(hdr, need & 15, (void *)w->base))
		return false;
	__builtin_memcpy(&rest, hdr, 8);
	/* Bytes in order, little-endian: the first n from part, the rest from rest. */
	__builtin_memcpy(&part, h->part, 8);
	if (n == 8) {
		low = part;
		hdr[8] = rest;
	} else {
		low = (part & ((1ULL << (8 * n)) - 1)) | rest << (8 * n);
		hdr[8] = rest >> (8 * (8 - n));
	}
	__builtin_memcpy(hdr, &low, 8);
	flen = h2c_flen(hdr);
	if (flen < 0)
		return false;
	h2c_frame(w, hdr, w->fixed ? w->start : w->start - n, h2c_pos(w, need + flen));
	w->off = need + flen;
	if (w->off <= w->len)
		w->done = w->off;
	return true;
}

/*
 * The reader of `sk` was given `len` bytes of the connection at `base`, which
 * begin at `start` in the byte stream; `fixed`: or which are all placed at
 * `start`. Out of step (attached late, a read not seen), a read is taken as
 * starting with a frame only if its frames chain to its very end.
 */
static __always_inline void h2c_walk_read(struct h2c *h, u64 sk, u64 base, u32 len, u32 start,
					  bool fixed)
{
	struct h2c_walk w = {};

	w.sk = sk;
	w.base = base;
	w.len = len;
	w.start = start;
	w.fixed = fixed;
	w.gen = h->gen;
	/* A frame that goes on into this read ends no earlier than it does. */
	if (fixed && h->synced && h->skip && h->last)
		h2c_place(&w, h->last_sid, start);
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
	if (h->synced && h->part_n && !h2c_header_rest(&w, h))
		goto unplaced;
	if (w.off < len)
		bpf_loop(H2C_FRAMES, h2c_step, &w, 0);
	else
		w.ok = 1;
	if (!w.ok)
		goto unplaced;
	if (w.last && w.gap)
		h2c_place(&w, w.last_sid, h2c_pos(&w, w.done));
	h->part_n = 0;
	if (w.tail) {
		u64 end8, part;

		/* The read's last 8 bytes, of which the last `tail` (a read this short is as one out of step). */
		if (w.tail > 8 || len < 8 ||
		    bpf_probe_read_user(&end8, 8, (void *)(base + len - 8)))
			goto unplaced;
		part = end8 >> (8 * (8 - w.tail));
		__builtin_memcpy(h->part, &part, 8);
		h->part_n = w.tail;
	}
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
	h->part_n = 0;
	h->gen++;
	bump(H2C_UNSYNCED);
}

/*
 * A read of the socket `sk`. On a TLS connection it took in ciphertext:
 * its frames are in what the TLS library gives out (h2c_read_plain).
 */
static __always_inline struct h2c *h2c_socket_read(u64 sk)
{
	struct h2c *h = h2c_of(sk);
	struct conn *c;

	if (!h)
		return NULL;
	h->first_ns = 0;
	c = bpf_map_lookup_elem(&REQ_CONNS, &sk);
	return c && c->tls ? NULL : h;
}

/* The reader read `len` bytes at `base` from `sk`. */
static __always_inline void h2c_read(u64 sk, u64 base, u32 len)
{
	struct h2c *h = h2c_socket_read(sk);

	if (h && len)
		h2c_walk_read(h, sk, base, len,
			      BPF_CORE_READ((struct tcp_sock *)sk, copied_seq) - len, false);
}

/*
 * The reader of `sk` was given `len` bytes of plaintext at `base`, out of
 * the TLS record the connection's library took apart last: its frames are
 * there when the record's last byte is. Where that record ends is not
 * known when the socket read that brought it was not seen: its frames are
 * placed at the last byte read so far, which is no earlier, and counted.
 */
static __always_inline void h2c_read_plain(u64 sk, u64 base, u32 len)
{
	struct h2c *h = h2c_of(sk);
	struct conn *c;
	u32 seq;

	if (!h || !len)
		return;
	c = bpf_map_lookup_elem(&REQ_CONNS, &sk);
	if (c && c->rec_known) {
		seq = c->rec_seq;
	} else {
		seq = BPF_CORE_READ((struct tcp_sock *)sk, copied_seq);
		bump(H2C_UNPLACED);
	}
	h2c_walk_read(h, sk, base, len, seq, true);
}

/* A read of `sk` whose bytes are not walked (not one piece that is seen): as one out of step. */
static __always_inline void h2c_unread(u64 sk)
{
	struct h2c *h = h2c_socket_read(sk);

	if (!h)
		return;
	h->synced = 0;
	h->last = 0;
	h->part_n = 0;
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
	/* The slot its thread parses in (scratch.h): a TLS library's probe is not alone on its CPU. */
	u32 slot = scratch_of(carrier_of_current(false));
	struct h2c *h = bpf_map_lookup_elem(&H2C_NEW, &slot);

	if (!h)
		return;
	/* Too big to clear as a whole; arrivals past arr_i are not looked at. */
	h->arr_i = 0;
	h->skip = 0;
	h->last = 0;
	h->part_n = 0;
	h->last_sid = 0;
	h->first_ns = 0;
	/* What came before is not followed. */
	h->known_from = BPF_CORE_READ((struct tcp_sock *)sk, rcv_nxt);
	h->synced = synced;
	h->gen = bpf_get_prandom_u32();
	h->conn = conn_id_at(sk);
	if (!bpf_map_update_elem(&H2C_CONNS, &sk, h, how)) {
		/* Known to speak HTTP/2, where its bytes do not show it (TLS): request/http1.h, down_h2. */
		struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &sk);

		if (c && c->cls == CONN_DOWN) {
			c->proto = PROTO_HTTP2;
			c->sent_ns = 0;
			c->owner_req = 0;
		}
		bump(H2C_FOLLOWED);
	}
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
	struct h2c *h = h2c_of(sk);
	struct unit_path *p = path_of(reader, false);
	struct h2c_key key = { .sk = sk, .sid = sid };
	struct h2c_place *place;
	bool known = false;
	u64 at = 0;

	place = h ? bpf_map_lookup_elem(&H2C_STREAMS, &key) : NULL;
	if (h && place && place->gen == h->gen)
		at = h2c_arrival(h, place->end, &known);
	if (!known)
		bump(H2C_UNPLACED);
	/* Not known: the socket's latest arrival, which is no earlier than the frame's. */
	if (!at)
		at = sk_arrived(sk);
	if (p) {
		p->data_clip = at;
		p->clip_answer = 1;
	}
	/* First seen: followed from its next reads on. */
	if (!h)
		h2c_new(sk, false, BPF_NOEXIST);
}

#endif
