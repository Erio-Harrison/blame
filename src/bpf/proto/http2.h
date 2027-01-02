/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Where HTTP/2 streams start and end, from frame headers alone.
 *
 * One state per direction of a connection, fed the bytes of each read or
 * write call as it returns. Only the 9-byte frame headers are looked at;
 * payloads are passed over by length, so a call costs one step per frame
 * however large the frames are. That is enough to say when a stream opens (a
 * client HEADERS frame on a new odd stream), when the server ends it
 * (the last byte of its HEADERS or DATA frame with END_STREAM) and when
 * either side resets it.
 * What the request is (method, path, status) is in the compressed header
 * blocks. Those are not read here either, only passed on: decoding them
 * needs the compression state of the whole connection, which user space
 * keeps (h2_headers_event).
 *
 * The rules, checked offline against captures of gRPC and plain HTTP/2
 * traffic before this was written:
 * - END_STREAM on a HEADERS frame without END_HEADERS takes effect at the
 *   last CONTINUATION frame, and nothing may come between those;
 * - PRIORITY, SETTINGS, PING, GOAWAY, WINDOW_UPDATE, PUSH_PROMISE and unknown
 *   frame types are passed over.
 *
 * A direction is in step from the start of the connection: the client's
 * preface, or the server's first frame. On a connection that was already
 * open it gets in step at a call whose bytes are a chain of plausible frame
 * headers ending exactly where the call ends, or, where frames are read in
 * pieces, at calls that go on so from one to the next (h2_across).
 */
#ifndef BLAME_HTTP2_H
#define BLAME_HTTP2_H

#include "iov.h"

/* Frames and vector segments looked at per call; more than that loses the connection. */
#define H2_STEPS 4096
/*
 * Stream events gathered before they are acted on. A call with more is taken
 * in rounds: parse until this many are gathered, act on them, go on from
 * where the parsing stopped.
 */
#define H2_BATCH 128
/* Rounds per call: enough for an event at every step. */
#define H2_ROUNDS (H2_STEPS / H2_BATCH)
/* Frames a call may chain through, at most, to get an unknown connection in step. */
#define H2_CHAIN 256
/* The largest frame a peer may send without negotiating a larger one. */
#define H2_FRAME_MAX 16384

enum {
	H2_DATA = 0,
	H2_HEADERS = 1,
	H2_RST_STREAM = 3,
	H2_PUSH_PROMISE = 5,
	H2_SETTINGS = 4,
	H2_PING = 6,
	H2_GOAWAY = 7,
	H2_WINDOW_UPDATE = 8,
	H2_CONTINUATION = 9
};
#define H2_END_STREAM 1
#define H2_END_HEADERS 4
/* The agent is woken once for every this many unread bytes in the ring buffer. */
#define H2_WAKE_BYTES (64 * 1024)

/* What happened to a stream in one call. */
enum {
	H2_EV_OPEN = 1,
	H2_EV_END,
	H2_EV_RST,
	/* The server wrote a frame of the stream's response that does not end it: its headers; data. */
	H2_EV_HEAD,
	H2_EV_DATA,
	/* As H2_EV_END, by a frame of data. */
	H2_EV_END_DATA,
};

struct h2_event {
	u32 sid;
	u32 kind;
};

/* A stream this process opened on a downstream connection, and what is kept of it (request/maps.h: DOWN_STREAMS). */
struct down_stream_key {
	/* conn.ref.id */
	u64 conn;
	u32 sid;
	/* conn.h2d_gen */
	u32 gen;
};

struct down_stream {
	/* The request that made the call (0: not known yet). */
	u64 owner;
	/* The write of its HEADERS began at. */
	u64 open_ns;
	/* The first and the latest frame of its answer read so far had arrived by (0: none read). */
	u64 first_ns;
	u64 last_ns;
	/* The read that took the end of its answer returned at (0: not ended): kept until its request is known. */
	u64 end_ns;
	/* Ended and its request known, both seen by one side: that side counts it. */
	u64 counted;
};

/* One direction of a connection, kept between calls. */
struct h2_dir {
	/* In step with the frames. */
	u8 synced;
	/* Bytes of the current frame header gathered so far. */
	u8 hlen;
	/* The HEADERS frame being continued carried END_STREAM. */
	u8 cont_end;
	u8 hdr[9];
	/* Bytes still to pass before the next frame header. */
	u32 skip;
	/* The stream whose header block is being continued; 0 = none. */
	u32 cont_sid;
	/* The payload being passed is a header block's: it goes to user space. */
	u8 hb;
	/* The frame that ends end_sid is one of data. */
	u8 end_data;
	/*
	 * Bytes of this direction went by while it was not in step: it is not
	 * followed from its first byte, even on a connection that is (kept
	 * across getting in step: h2_sync).
	 */
	u8 missed;
	u8 _pad;
	/* Parts of header blocks seen in this direction so far. */
	u32 hseq;
	/* The frame being passed ends this stream, once all of it has gone by; 0 = none. */
	u32 end_sid;
	/*
	 * Not in step, and being tried (h2_across): the bytes that are left of
	 * the frame the last call ended in, if its bytes were frames from where
	 * a frame was taken to begin; and how many of those frames ended where
	 * a call did.
	 */
	u32 try_left;
	u8 try_n;
	/* The last call ended where such a frame did: the next begins with one. */
	u8 try_edge;
	/*
	 * In step from inside the connection, and no frame but CONTINUATION
	 * has come since: one is of a header block whose HEADERS went by
	 * before (h2_frame).
	 */
	u8 joined;
	/* In step anew, and no part counted since: the next is sent with H2H_IN_STEP. */
	u8 begun;
};

/* One call's worth of parsing; lives in a per-CPU scratch slot. */
struct h2_run {
	struct h2_dir h;
	/*
	 * The call's data: `iov` 0 means buffers given here, the first already
	 * in seg_base/seg_len, the others in sb/sl up to nseg (a TLS library's
	 * plaintext in pieces: tls/rustls.h); a base of 0 is bytes not seen.
	 */
	u64 iov;
	u64 iovcnt;
	/* The array is a copy in kernel memory, not the caller's (proto/iov.h). */
	u64 iov_kern;
	u64 seg_base;
	u64 seg_len;
	u64 sb[HTTP_SEGS];
	u64 sl[HTTP_SEGS];
	u32 nseg;
	u64 so;
	/* Bytes of the call not passed yet. */
	u64 left;
	u32 si;
	/* The highest stream the client has opened (in and out). */
	u32 max_sid;
	/* The stream of the last frame of data written in this call that did not end it. */
	u32 data_sid;
	u32 nev;
	/* Steps of the call's allowance used so far. */
	u32 steps;
	u8 is_tx;
	u8 lost;
	/* The direction was followed from its first byte (H2H_FROM_START). */
	u8 fresh;
	/* The call opened a stream. */
	u8 opened;
	/* Part of a header block was sent to the agent. */
	u8 exported;
	/* The call got the direction in step by what its bytes look like (H2H_PICKED_UP). */
	u8 picked;
	/* Header blocks are passed over, not sent to the agent. */
	u8 quiet;
	u8 _pad;
	/* The connection (conn.ref.id), for the header events. */
	u64 conn;
	u64 cgroup_id;
	u32 tgid;
	u32 tid;
	/*
	 * The thread, as cur_pid_tgid() has it: taken here, as the call begins,
	 * so that h2_open() does not call pidns_nested() under the deepest
	 * frames of a TLS read (bpf_stack.rs).
	 */
	u64 pid_tgid;
	/* The socket, when the call ended, and since when its bytes were there (h2_ready). */
	u64 sk;
	u64 now;
	u64 ready;
	/*
	 * A downstream connection's call (request/http2.h: h2d_call): the
	 * request a stream it opens is a call of (0: not known), when the
	 * write began, by when what a read took had arrived, and the
	 * connection's h2d_gen.
	 */
	u64 owner;
	u64 start;
	u64 arrived;
	u32 gen;
	/* The stream an event is of and what is kept of it, while it is acted on: not on the stack. */
	struct down_stream_key dkey;
	struct down_stream dval;
	/*
	 * The unit that makes a call on a downstream connection, and the
	 * connection (a unit_key and a conn_ref, each 16 bytes): a map's key and
	 * value there (request/http2.h: h2d_call), which memory a global
	 * function is given is not to verifiers before 6.2, and not on the stack.
	 */
	u64 okey[2];
	u64 oval[2];
	/* Where the bytes of a frame header are read to: not on the stack. */
	u8 part[16];
	struct h2_event ev[H2_BATCH];
	/* A header event being put together. */
	struct h2_headers_event hev;
};

/*
 * Send the next `n` bytes of the header block being passed to user space.
 * The part is counted whether or not it gets there.
 */
static __always_inline void h2_export(struct h2_run *x, u64 n)
{
	struct h2_dir *h = &x->h;
	struct h2_headers_event *e = &x->hev;
	u32 frame_len = (u32)h->hdr[0] << 16 | (u32)h->hdr[1] << 8 | h->hdr[2];
	u32 len = n;
	u64 unread;

	e->seq = h->hseq++;
	e->bits = h->begun ? H2H_IN_STEP : 0;
	h->begun = 0;
	x->exported = 1;
	if (len > H2_HDR_CHUNK)
		len = H2_HDR_CHUNK;
	if (!x->seg_base || bpf_probe_read_user(e->data, len, (void *)(x->seg_base + x->so))) {
		bump(FIELD_READ_FAILED);
		return;
	}
	e->hdr.version = EVENT_VERSION;
	e->hdr.kind = EVENT_H2_HEADERS;
	e->hdr.cpu = 0;
	e->hdr._pad = 0;
	e->hdr.ts_boot_ns = 0;
	e->hdr.cgroup_id = x->cgroup_id;
	e->hdr.netns_id = 0;
	e->hdr.ifindex = 0;
	e->hdr.pid = x->tgid;
	e->hdr.tid = x->tid;
	e->conn = x->conn;
	e->sid = ((u32)h->hdr[5] << 24 | (u32)h->hdr[6] << 16 | (u32)h->hdr[7] << 8 | h->hdr[8]) &
		 0x7fffffff;
	e->tx = x->is_tx;
	e->frame_type = h->hdr[3];
	e->frame_flags = h->hdr[4];
	e->bits |= (h->skip == frame_len ? H2H_FRAME_START : 0) | (x->fresh ? H2H_FROM_START : 0) |
		   (x->picked ? H2H_PICKED_UP : 0);
	e->len = len;
	e->left = h->skip - len > 0xffff ? 0xffff : h->skip - len;
	/* Woken like for requests: only when the buffer is filling up. */
	unread = bpf_ringbuf_query(&EVENTS, BPF_RB_AVAIL_DATA);
	if (bpf_ringbuf_output(&EVENTS, e, __builtin_offsetof(struct h2_headers_event, data) + len,
			       unread / H2_WAKE_BYTES != (unread + sizeof(*e)) / H2_WAKE_BYTES ?
				       BPF_RB_FORCE_WAKEUP :
				       BPF_RB_NO_WAKEUP))
		bump(RINGBUF_FULL);
}

static __always_inline void h2_emit(struct h2_run *x, u32 kind, u32 sid)
{
	if (x->nev < H2_BATCH) {
		x->ev[x->nev & (H2_BATCH - 1)].sid = sid;
		x->ev[x->nev & (H2_BATCH - 1)].kind = kind;
	}
	x->nev++;
}

/*
 * The server's END_STREAM ends the request; the client's only ends its half.
 * The request is over when the last byte of the frame that says so has been
 * written, not when its header has: a frame can be cut across two writes,
 * and what it carries (the trailers, with the status) belongs to the
 * request.
 */
static __always_inline void h2_stream_end(struct h2_run *x, u32 sid, bool data)
{
	if (x->is_tx) {
		x->h.end_sid = sid;
		/*
		 * Set with the stream, each time: an end of stream 0 is told
		 * to nobody, and what it was by was left for the next to end.
		 */
		x->h.end_data = data;
	}
}

/* The frame that was being passed has gone by. */
static __always_inline void h2_frame_done(struct h2_run *x)
{
	if (x->h.end_sid) {
		h2_emit(x, x->h.end_data ? H2_EV_END_DATA : H2_EV_END, x->h.end_sid);
		x->h.end_sid = 0;
		x->h.end_data = 0;
	}
}

static __always_inline void h2_frame(struct h2_run *x, u8 type, u8 flags, u32 sid)
{
	struct h2_dir *h = &x->h;

	if (type != H2_CONTINUATION)
		h->joined = 0;
	if (h->cont_sid) {
		if (type != H2_CONTINUATION || sid != h->cont_sid) {
			x->lost = 1;
			return;
		}
		if (flags & H2_END_HEADERS) {
			if (h->cont_end)
				h2_stream_end(x, sid, false);
			h->cont_sid = 0;
		}
		return;
	}
	switch (type) {
	case H2_HEADERS:
		/* Client streams are odd and only ever go up. */
		if (!x->is_tx && (sid & 1) && sid > x->max_sid) {
			x->max_sid = sid;
			x->opened = 1;
			h2_emit(x, H2_EV_OPEN, sid);
		}
		if (!(flags & H2_END_HEADERS)) {
			h->cont_sid = sid;
			h->cont_end = flags & H2_END_STREAM;
		} else if (flags & H2_END_STREAM) {
			h2_stream_end(x, sid, false);
		}
		if (x->is_tx && !(flags & H2_END_STREAM))
			h2_emit(x, H2_EV_HEAD, sid);
		break;
	case H2_DATA:
		/*
		 * A frame with nothing in it is no byte of a body: a response
		 * with none ends in one where its handler sent the headers
		 * off first (HEADERS, then an empty DATA with END_STREAM), and
		 * was told to have a body that began when it ended.
		 */
		if (flags & H2_END_STREAM) {
			h2_stream_end(x, sid, h->skip);
		} else if (x->is_tx && h->skip && sid != x->data_sid) {
			/* Once for the frames of a stream that follow one another in a call. */
			x->data_sid = sid;
			h2_emit(x, H2_EV_DATA, sid);
		}
		break;
	case H2_RST_STREAM:
		h2_emit(x, H2_EV_RST, sid);
		break;
	/*
	 * A request the server makes up, on the stream it answers: its block
	 * is read for what it adds to the server's table (src/proto/h2meta.rs),
	 * and goes on in CONTINUATION frames; it opens nothing here.
	 */
	case H2_PUSH_PROMISE:
		if (!(flags & H2_END_HEADERS)) {
			h->cont_sid = sid;
			h->cont_end = 0;
		}
		break;
	case H2_CONTINUATION:
		/*
		 * With no header block open: the rest of one that began before
		 * the direction got in step, passed over to its end (whether its
		 * HEADERS ended the stream is not known: the stream is not one
		 * that was opened here, or it goes unended); or frames that make
		 * no sense.
		 */
		if (!h->joined)
			x->lost = 1;
		else if (flags & H2_END_HEADERS)
			h->joined = 0;
		break;
	}
}

/*
 * bpf_loop callback: returns 1 when the call's data is used up or lost, or
 * when the events gathered have to be acted on first (a frame gives at most
 * one).
 */
static long h2_step(u32 i, void *ctx)
{
	struct h2_run *x = *(struct h2_run **)ctx;
	struct h2_dir *h;
	u8 *part;
	u64 avail;
	u32 k;

	if (!x || !x->left || x->lost || x->nev >= H2_BATCH)
		return 1;
	h = &x->h;
	part = x->part;
	if (x->so >= x->seg_len) {
		struct iovec v;

		/* The next buffer given, if there is one to read. */
		if (!x->iov) {
			u32 i = x->si;

			v.iov_base = 0;
			v.iov_len = 0;
			if (i < x->nseg && i < HTTP_SEGS) {
				v.iov_base = (void *)x->sb[i & (HTTP_SEGS - 1)];
				v.iov_len = x->sl[i & (HTTP_SEGS - 1)];
			}
		}
		/* The next segment of a vectored call. */
		if (!x->iov ? !v.iov_base :
			      x->si >= x->iovcnt || iov_entry(&v, x->iov, x->si, x->iov_kern)) {
			/* Bytes that cannot be seen: fine inside a payload. */
			if (h->skip >= x->left && !h->hlen) {
				/* A header block that cannot be seen is a part lost. */
				if (h->hb) {
					h->hseq++;
					h->begun = 0;
				}
				h->skip -= x->left;
				x->left = 0;
				if (!h->skip)
					h2_frame_done(x);
			} else {
				x->lost = 1;
			}
			return 1;
		}
		x->si++;
		x->seg_base = (u64)v.iov_base;
		x->seg_len = v.iov_len;
		x->so = 0;
		return 0;
	}
	avail = x->seg_len - x->so;
	if (avail > x->left)
		avail = x->left;
	if (h->skip) {
		u64 pass = h->skip < avail ? h->skip : avail;

		if (h->hb && !x->quiet) {
			if (pass > H2_HDR_CHUNK)
				pass = H2_HDR_CHUNK;
			h2_export(x, pass);
		}
		h->skip -= pass;
		x->so += pass;
		x->left -= pass;
		if (!h->skip)
			h2_frame_done(x);
		return 0;
	}
	if (h->hlen >= 9) {
		x->lost = 1;
		return 1;
	}
	k = 9 - h->hlen;
	if (k > avail)
		k = avail;
	if (!x->seg_base || bpf_probe_read_user(part, k & 15, (void *)(x->seg_base + x->so))) {
		x->lost = 1;
		return 1;
	}
	for (int j = 0; j < 9; j++) {
		if (j < k && h->hlen + j < 9)
			h->hdr[(h->hlen + j) & 15] = part[j];
	}
	h->hlen += k;
	x->so += k;
	x->left -= k;
	if (h->hlen < 9)
		return 0;
	h->hlen = 0;
	h->skip = (u32)h->hdr[0] << 16 | (u32)h->hdr[1] << 8 | h->hdr[2];
	h->hb = h->hdr[3] == H2_HEADERS || h->hdr[3] == H2_CONTINUATION ||
		h->hdr[3] == H2_PUSH_PROMISE;
	h2_frame(x, h->hdr[3], h->hdr[4],
		 ((u32)h->hdr[5] << 24 | (u32)h->hdr[6] << 16 | (u32)h->hdr[7] << 8 | h->hdr[8]) &
			 0x7fffffff);
	/*
	 * A frame with no payload is over with its header. One of a header
	 * block is a part of it all the same, an empty one: user space sees
	 * where each block starts and ends (src/proto/h2meta.rs).
	 */
	if (!h->skip) {
		if (h->hb && !x->lost && !x->quiet)
			h2_export(x, 0);
		h2_frame_done(x);
	}
	return 0;
}

/* Whether a frame header could be one, going by what never varies. */
static __always_inline bool h2_plausible(const u8 *hdr, u32 *len)
{
	u32 sid = (u32)hdr[5] << 24 | (u32)hdr[6] << 16 | (u32)hdr[7] << 8 | hdr[8];
	u8 type = hdr[3];

	*len = (u32)hdr[0] << 16 | (u32)hdr[1] << 8 | hdr[2];
	if (type > H2_CONTINUATION || *len > H2_FRAME_MAX || (sid & 0x80000000))
		return false;
	/* Connection-level frames are on stream 0, stream frames are not. */
	if (type == H2_SETTINGS || type == H2_PING || type == H2_GOAWAY)
		return sid == 0;
	if (type == H2_WINDOW_UPDATE)
		return true;
	return sid != 0;
}

/*
 * Whether `len` bytes at `base` are frames from the first byte to the last:
 * how a direction of a connection that was already open gets in step.
 *
 * This and h2_across() are global functions, checked once on their own:
 * static, each call of them was checked again with its caller's state, at
 * every exit of a socket call that may be HTTP/2's.
 */
__noinline bool h2_chain(u64 base, u64 len)
{
	u64 off = 0;

	for (int i = 0; i < H2_CHAIN; i++) {
		u8 hdr[9];
		u32 payload;

		if (off + 9 > len || bpf_probe_read_user(hdr, sizeof(hdr), (void *)(base + off)))
			return false;
		if (!h2_plausible(hdr, &payload))
			return false;
		off += 9 + payload;
		if (off == len)
			return true;
	}
	return false;
}

/* Frames that have to end where h2_across() expects them before a direction is in step. */
#define H2_ACROSS 2

/*
 * The same over more than one call, for a reader that never takes whole
 * frames in one: Go's Framer reads a frame's nine bytes of header, then its
 * payload, so no read of it is a chain of frames, and a connection that was
 * open before would never get in step. A call that begins with a plausible
 * frame header is taken to begin with a frame; the calls after it have to
 * bear that out: frames in a row, each begun by a plausible header where
 * the one before ended, H2_ACROSS of them ending exactly where a call ends,
 * the last of them where this one does. Only those count: where a frame
 * ends inside a call the bytes say so of themselves, and a payload's bytes
 * can (a gRPC message's first five, taken as a header, are a frame of
 * length 0); where a call ends the reader says so too. Anything else and
 * the trial is over (a later call begins one anew). Returns whether the
 * direction is in step now, with dir->skip the bytes of this call that
 * belong to the frame the trial was in.
 */
__noinline bool h2_across(struct h2_dir *dir, u64 base, u64 len)
{
	u64 off = 0, first = 0;
	/*
	 * The frames before this call that ended where a call did. Of this
	 * call's, only its last can (at its end): counted when it does, and n
	 * the same all through the walk (one count per frame on the way was
	 * more than the verifiers of 6.1 and before could follow).
	 */
	u32 n = 0;

	if (!dir || !len)
		return false;
	if (dir->try_left) {
		if (len < dir->try_left) {
			dir->try_left -= len;
			return false;
		}
		off = first = dir->try_left;
		n = dir->try_n;
	} else if (dir->try_edge) {
		n = dir->try_n;
	}
	dir->try_left = 0;
	dir->try_n = 0;
	dir->try_edge = 0;
	for (int i = 0; i < H2_CHAIN; i++) {
		u8 hdr[9];
		u32 payload;

		if (off == len) {
			if (n + 1 >= H2_ACROSS) {
				u8 held[9];

				__builtin_memcpy(held, dir->hdr, sizeof(held));
				__builtin_memset(dir, 0, sizeof(*dir));
				dir->skip = first;
				/* The header of the frame the trial was in, for h2_held(). */
				if (first)
					__builtin_memcpy(dir->hdr, held, sizeof(held));
				return true;
			}
			dir->try_n = n + 1 > 200 ? 200 : n + 1;
			dir->try_edge = 1;
			return false;
		}
		if (off + 9 > len || bpf_probe_read_user(hdr, sizeof(hdr), (void *)(base + off)))
			return false;
		if (!h2_plausible(hdr, &payload))
			return false;
		off += 9 + payload;
		if (off > len) {
			/* The trial goes on in this frame: its header is kept. */
			__builtin_memcpy(dir->hdr, hdr, sizeof(hdr));
			dir->try_left = off - len;
			dir->try_n = n > 200 ? 200 : n;
			return false;
		}
	}
	return false;
}

/* Bytes went by that a trial (h2_across) could not follow: it is over. */
static __always_inline void h2_try_over(struct h2_dir *dir)
{
	dir->try_left = 0;
	dir->try_n = 0;
	dir->try_edge = 0;
}

/*
 * Whether the `len` bytes at `base` begin with the client's connection
 * preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n": all 24 bytes of it, or, on a
 * connection followed from its first byte (`fresh`), where nothing else
 * can come first, its first four (a reader may take it in pieces).
 * Anywhere else they would be bytes a payload can carry.
 */
static __always_inline bool h2_preface(u64 base, u64 len, bool fresh)
{
	u64 w[3] = {};

	if (len >= 24) {
		if (bpf_probe_read_user(w, sizeof(w), (void *)base))
			return false;
		return w[0] == 0x5448202a20495250ULL && w[1] == 0x0a0d302e322f5054ULL &&
		       w[2] == 0x0a0d0a0d4d530a0dULL;
	}
	if (!fresh || len < 4 || bpf_probe_read_user(w, 4, (void *)base))
		return false;
	return (u32)w[0] == 0x20495250;
}

/* Buffers of a vectored call h2_chain_iov() goes through, and steps it takes. */
#define H2_CHAIN_IOVS 64
#define H2_CHAIN_STEPS (2 * (H2_CHAIN_IOVS + H2_CHAIN))

/*
 * The same of a vectored call (a writev, a sendmsg), whose frames lie
 * across its buffers: `total` bytes in the buffers of `iov`. A server that
 * queues frames and writes them in one call (nginx, Netty) never writes
 * any other way, and its direction would never get in step.
 */
struct h2_walk {
	u64 iov;
	u64 iovcnt;
	u64 iov_kern;
	/* The buffer being walked, the next to fetch, the bytes of the call left. */
	u64 base;
	u64 avail;
	u64 next;
	u64 left;
	/* A frame header in pieces: its first eight bytes, and how many are there. */
	u64 first8;
	u32 have;
	/* Bytes of a frame's payload still to pass over. */
	u32 skip;
	u32 frames;
	u32 bad;
};

/* bpf_loop callback: a buffer fetched, or a piece of a header or payload taken. */
static long h2_walk_step(u32 i, void *ctx)
{
	struct h2_walk *w = *(struct h2_walk **)ctx;
	u64 k;

	if (!w)
		return 1;
	if (!w->left)
		return 1;
	if (!w->avail) {
		struct iovec v;

		if (w->next >= w->iovcnt || w->next >= H2_CHAIN_IOVS ||
		    iov_entry(&v, w->iov, w->next, w->iov_kern)) {
			w->bad = 1;
			return 1;
		}
		w->next++;
		w->base = (u64)v.iov_base;
		w->avail = v.iov_len < w->left ? v.iov_len : w->left;
		return 0;
	}
	if (w->skip) {
		k = w->skip < w->avail ? w->skip : w->avail;
		w->skip -= k;
	} else {
		u8 piece[16] = {};
		u8 hdr[9];

		k = 9 - w->have < w->avail ? 9 - w->have : w->avail;
		if (k < 1 || k > 9 || bpf_probe_read_user(piece, k & 15, (void *)w->base)) {
			w->bad = 1;
			return 1;
		}
#pragma unroll
		for (int j = 0; j < 9; j++) {
			u32 len = 0;

			if (j >= k)
				break;
			if (w->have < 8) {
				w->first8 = w->first8 << 8 | piece[j];
				w->have++;
				continue;
			}
			w->have = 0;
			hdr[0] = w->first8 >> 56;
			hdr[1] = w->first8 >> 48;
			hdr[2] = w->first8 >> 40;
			hdr[3] = w->first8 >> 32;
			hdr[4] = w->first8 >> 24;
			hdr[5] = w->first8 >> 16;
			hdr[6] = w->first8 >> 8;
			hdr[7] = w->first8;
			hdr[8] = piece[j];
			if (w->frames++ >= H2_CHAIN || !h2_plausible(hdr, &len)) {
				w->bad = 1;
				return 1;
			}
			w->skip = len;
		}
	}
	w->base += k;
	w->avail -= k;
	w->left -= k;
	return 0;
}

#endif
