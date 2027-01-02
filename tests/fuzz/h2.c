/*
 * Fuzz blame's HTTP/2 frame parser (src/bpf/proto/http2.h) against a plain
 * frame walker, one direction's calls as the kernel side takes them: each
 * goes to on_client_data() of src/bpf/request/http2.h, which hands it to
 * h2_call(), as it is (shim.h). The stream events of each round are taken
 * as the frame parser leaves them, before h2_apply() acts on them
 * (shim_loop_seen); what they do to requests h2names checks (h2k.c). On a
 * connection followed from its first byte the direction is in step before
 * the stream: the client's preface, or the server's first frame (an empty
 * SETTINGS), is a call of its own first.
 *
 * Input:
 *   byte 0: bit 0 direction (0 = client's bytes, 1 = server's), bits 1-3
 *           call cuts, bits 4-5 segment cuts per call, bit 6 vectored (iov)
 *           or given buffers, bit 7 the last given buffer of each call is
 *           not seen (no address: the rest of a long vector, or of a TLS
 *           library's pieces), or, vectored, has room past what the call
 *           returned (a short read);
 *   byte 1: low 4 bits, where the connection is joined: 0 = followed from
 *           its first byte; k = the direction is not in step, and calls
 *           before the k-th are not seen at all; bit 7, followed from its
 *           first byte, the client's: a PROXY protocol version 2 header
 *           (bits 4-6: 12 address bytes and 7 bytes of TLVs a step, 300
 *           at 6) comes
 *           with the preface, in its first read; bits 4-7 all set, a
 *           version 1 line in a read of its own comes before it;
 *   then the cut bytes, then the stream.
 *
 * A stretch is the calls from where blame gets in step to where it gives
 * up, or to the end. Checked for each:
 *   - it starts at a frame boundary of the stream (with H2_FALSE_SYNC set;
 *     otherwise such an input is passed over: bytes of a payload that are
 *     frames from first to last cannot be told from frames; with
 *     H2_FALSE_SYNC=across, only where it got in step otherwise: over
 *     calls, or at a preface);
 *   - its stream events are the walker's from there, all of them, or, where
 *     blame gave up, those of the calls before and a prefix of that call's;
 *   - blame gives up in the call where the walker finds the frames wrong or
 *     bytes not seen outside a payload, and in no other;
 *   - the header block bytes sent to user space are the payloads of HEADERS,
 *     PUSH_PROMISE and CONTINUATION frames, less what was not seen, and the
 *     parts not seen are counted; their numbers never go back on the
 *     connection, and the first of a stretch's is marked H2H_IN_STEP;
 *   - where it gives up, no request is left open, and the streams of the
 *     next stretch are opened as the walker opens them from none known.
 * And: a call that is frames from first to last, 16 at most, gets a
 * direction that is out of step in step.
 */
#include "shim.h"

#define MAXHB (1 << 16)
#define MAXEV 4096
#define MAXCALL 9

/* What one side says of a stretch. */
struct out {
	u8 hb[MAXHB];
	size_t hb_len;
	/* Header block parts counted and not sent (blame), or not seen (walker). */
	u32 hb_gaps;
	/* blame: parts sent. */
	u32 parts;
	u32 next_seq;
	int seq_back;
	u32 ev_kind[MAXEV], ev_sid[MAXEV];
	/* Walker: the stream offset at which the event is known. */
	size_t ev_off[MAXEV];
	int nev;
	/* The call in which the stretch was given up; -1 = it was not. */
	int lost_call;
	u32 max_sid;
};
static struct out *cur_out;

/* The direction got in step at the call: what the frame parser started from (h2_run_begin). */
static struct h2_dir sync_dir;
static bool sync_seen;
/* The part the stretch's parts are counted from, the first of them H2H_IN_STEP's. */
static u32 stretch_seq;
/* The call began with the direction in step. */
static bool call_in_step;
/* One past the last part of the connection's: the numbers go on over stretches, never back. */
static u32 seq_high;
/* A loss went by on the connection. */
static bool after_loss;
static void fail(const char *what, int call);

/* The stream events of each round, before h2_apply() acts on them; none of a round given up in. */
static void seen(void *fn, void *ctx, int when)
{
	struct h2_run *x;

	if (fn != (void *)h2_step)
		return;
	x = *(struct h2_run **)ctx;
	if (when == SHIM_STEP_BEFORE && !sync_seen) {
		sync_dir = x->h;
		sync_seen = true;
		if (!call_in_step)
			stretch_seq = x->h.hseq;
	}
	if (when != SHIM_LOOP_DONE || x->lost)
		return;
	for (u32 i = 0; i < x->nev && i < H2_BATCH; i++)
		if (cur_out->nev < MAXEV) {
			cur_out->ev_kind[cur_out->nev] = x->ev[i].kind;
			cur_out->ev_sid[cur_out->nev] = x->ev[i].sid;
			cur_out->nev++;
		}
}

static long h2_shim_output(struct h2_headers_event *e, u64 size)
{
	if (size != __builtin_offsetof(struct h2_headers_event, data) + e->len)
		abort();
	if (e->seq < cur_out->next_seq || e->seq < stretch_seq)
		cur_out->seq_back = 1;
	if (e->seq < seq_high)
		fail("part-numbered-before-an-earlier-one", -1);
	seq_high = e->seq + 1;
	if (!!(e->bits & H2H_IN_STEP) != (e->seq == stretch_seq))
		fail("in-step-not-the-first-part", -1);
	cur_out->next_seq = e->seq + 1;
	cur_out->parts++;
	if (cur_out->hb_len + e->len <= MAXHB) {
		memcpy(cur_out->hb + cur_out->hb_len, e->data, e->len);
		cur_out->hb_len += e->len;
	}
	return 0;
}

/* What the events make of requests is h2names' to check. */
static void h2_shim_opened(u32 sid)
{
	(void)sid;
}

/* Requests open: started, neither ended nor aborted. */
static int nopen;

static void shim_started(u64 id)
{
	(void)id;
	nopen++;
}

static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags)
{
	(void)id;
	(void)req;
	(void)status;
	(void)flags;
	nopen--;
}

static void shim_aborted(u64 id)
{
	(void)id;
	nopen--;
}

/* The calls of an input. */
struct calls {
	int n;
	size_t start[MAXCALL], end[MAXCALL];
	/* Where the bytes not seen begin; == end: all seen. */
	size_t hole[MAXCALL];
	u64 base[MAXCALL][HTTP_SEGS], len[MAXCALL][HTTP_SEGS];
	int nseg[MAXCALL];
};

static int call_of(const struct calls *cs, size_t off)
{
	for (int c = 0; c < cs->n; c++)
		if (off < cs->end[c])
			return c;
	return cs->n - 1;
}

/* ---------- the walker: frames by RFC 9113 ---------- */

static bool plausible(const u8 *h, u32 *len)
{
	u32 sid = (u32)h[5] << 24 | (u32)h[6] << 16 | (u32)h[7] << 8 | h[8];
	u8 type = h[3];

	*len = (u32)h[0] << 16 | (u32)h[1] << 8 | h[2];
	if (type > 9 || *len > 16384 || (sid >> 31))
		return false;
	if (type == 4 || type == 6 || type == 7)
		return sid == 0;
	if (type == 8)
		return true;
	return sid != 0;
}

/*
 * The stretch being checked began inside the stream (at a call that is
 * frames, or over calls), not at its start: CONTINUATION frames before any
 * other are the rest of a header block begun before it, and pass.
 */
static int stretch_joined;
/*
 * Where the frame begins that the stretch got in step inside, over calls
 * (h2_held): its header came before; -1 if none.
 */
static long stretch_held = -1;

/*
 * Walk frames from `from` to the end of the stream or the first thing
 * wrong (`joined`: from inside it, as stretch_joined says).
 */
static void walk(const u8 *d, size_t len, size_t from, int tx, u32 max_sid, const struct calls *cs,
		 struct out *o, int joined)
{
	size_t at = from, held_at = (size_t)-1;
	u32 cont_sid = 0, data_sid = 0;
	int cont_end = 0, data_call = -1;

	/* What the frame got in step inside says, from its end on: no stream opened, no block read. */
	if (joined && stretch_held >= 0)
		at = held_at = stretch_held;

	memset(o, 0, offsetof(struct out, ev_kind));
	o->nev = 0;
	o->lost_call = -1;
	while (at < len) {
		u32 flen, sid;
		u8 type, flags;
		int ends = 0, end_data = 0, c;
		size_t pay, stop;
		bool held = at == held_at;

		/* A header some of which is not seen. */
		for (c = call_of(cs, at); c < cs->n && cs->start[c] < at + 9 && cs->start[c] < len;
		     c++) {
			if (cs->hole[c] < cs->end[c] && cs->hole[c] < at + 9 && cs->hole[c] < len &&
			    cs->end[c] > at) {
				o->lost_call = c;
				o->max_sid = max_sid;
				return;
			}
		}
		if (at + 9 > len)
			break;
		flen = (u32)d[at] << 16 | (u32)d[at + 1] << 8 | d[at + 2];
		type = d[at + 3];
		flags = d[at + 4];
		sid = ((u32)d[at + 5] << 24 | (u32)d[at + 6] << 16 | (u32)d[at + 7] << 8 |
		       d[at + 8]) &
		      0x7fffffff;
		pay = at + 9;
		if (type != 9)
			joined = 0;
		if (cont_sid) {
			if (type != 9 || sid != cont_sid) {
				o->lost_call = call_of(cs, at + 8);
				break;
			}
			if (flags & 4) {
				ends = cont_end;
				cont_sid = 0;
			}
		} else if (type == 1) {
			if (!held && !tx && (sid & 1) && sid > max_sid) {
				max_sid = sid;
				if (o->nev < MAXEV) {
					o->ev_kind[o->nev] = H2_EV_OPEN;
					o->ev_sid[o->nev] = sid;
					o->ev_off[o->nev++] = pay;
				}
			}
			if (!(flags & 4)) {
				cont_sid = sid;
				cont_end = flags & 1;
			} else {
				ends = flags & 1;
			}
			/* The server's headers, with more of the stream to come. */
			if (!held && tx && !(flags & 1) && o->nev < MAXEV) {
				o->ev_kind[o->nev] = H2_EV_HEAD;
				o->ev_sid[o->nev] = sid;
				o->ev_off[o->nev++] = pay;
			}
		} else if (type == 5) {
			if (!(flags & 4)) {
				cont_sid = sid;
				cont_end = 0;
			}
		} else if (type == 0) {
			/*
			 * The server's data, told once for the frames of a stream
			 * that follow one another in a call (the one their headers
			 * end in); a frame with nothing in it is none, and one
			 * whose header came before is not known to be of data.
			 */
			if (call_of(cs, at + 8) != data_call) {
				data_call = call_of(cs, at + 8);
				data_sid = 0;
			}
			ends = flags & 1;
			if (ends) {
				end_data = !held && tx && flen;
			} else if (!held && tx && flen && sid != data_sid) {
				data_sid = sid;
				if (o->nev < MAXEV) {
					o->ev_kind[o->nev] = H2_EV_DATA;
					o->ev_sid[o->nev] = sid;
					o->ev_off[o->nev++] = pay;
				}
			}
		} else if (type == 3) {
			/* A reset told with its header, which came before. */
			if (!held && o->nev < MAXEV) {
				o->ev_kind[o->nev] = H2_EV_RST;
				o->ev_sid[o->nev] = sid;
				o->ev_off[o->nev++] = pay;
			}
		} else if (type == 9) {
			if (!joined) {
				o->lost_call = call_of(cs, at + 8);
				break;
			}
			if (flags & 4)
				joined = 0;
		}
		stop = pay + flen < len ? pay + flen : len;
		/*
		 * Bytes of the payload not seen: fine if the rest of their call
		 * is payload too.
		 */
		for (c = call_of(cs, pay); c < cs->n && cs->start[c] < stop; c++) {
			size_t h = cs->hole[c];

			if (h >= cs->end[c] || h < pay || h >= stop)
				continue;
			if (cs->end[c] > pay + flen) {
				o->lost_call = c;
				/* What of the block was seen before it went out. */
				stop = h;
				break;
			}
			if (!held && (type == 1 || type == 5 || type == 9))
				o->hb_gaps++;
		}
		if (!held && (type == 1 || type == 5 || type == 9)) {
			for (size_t i = pay; i < stop; i++) {
				int cc = call_of(cs, i);

				if (i >= cs->hole[cc])
					continue;
				if (o->hb_len < MAXHB)
					o->hb[o->hb_len++] = d[i];
			}
		}
		if (o->lost_call >= 0)
			break;
		if (pay + flen > len)
			break; /* the stream ends inside this frame */
		if (ends && tx && sid && o->nev < MAXEV) {
			o->ev_kind[o->nev] = end_data ? H2_EV_END_DATA : H2_EV_END;
			o->ev_sid[o->nev] = sid;
			/* Known with the frame's last byte; one with no payload, with its header. */
			o->ev_off[o->nev++] = pay + flen;
		}
		at = pay + flen;
	}
	o->max_sid = max_sid;
}

/* Whether a call is frames from first to last, 16 at most: what gets a direction in step. */
static bool is_chain(const u8 *d, size_t from, size_t to)
{
	size_t at = from;

	for (int i = 0; i < 16; i++) {
		u32 flen;

		if (at + 9 > to || !plausible(d + at, &flen))
			return false;
		at += 9 + flen;
		if (at == to)
			return true;
	}
	return false;
}

/* ---------- the check ---------- */

static struct out A, R;
static u8 bound[1 << 16];

/* H2_STAT=1 prints, at exit, how many stretches of each kind were compared. */
static unsigned long st_first, st_preface, st_chain, st_again, st_unseen, st_gaveup;

static void stat_print(void)
{
	fprintf(stderr,
		"compared: from-first-byte=%lu joined-at-preface=%lu joined-at-frames=%lu "
		"in-step-again=%lu with-unseen-buffer=%lu gave-up=%lu\n",
		st_first, st_preface, st_chain, st_again, st_unseen, st_gaveup);
}

static void fail(const char *what, int call)
{
	fprintf(stderr, "MISMATCH %s (call %d)\n", what, call);
	fprintf(stderr, "  blame: nev=%d lost_call=%d hb=%zu gaps=%u\n", A.nev, A.lost_call,
		A.hb_len, A.hb_gaps);
	fprintf(stderr, "  ref:   nev=%d lost_call=%d hb=%zu gaps=%u\n", R.nev, R.lost_call,
		R.hb_len, R.hb_gaps);
	for (int i = 0; i < A.nev || i < R.nev; i++)
		fprintf(stderr, "  event %d: blame %d of %u, ref %d of %u (at %zu)\n", i,
			i < A.nev ? A.ev_kind[i] : 0, i < A.nev ? A.ev_sid[i] : 0,
			i < R.nev ? R.ev_kind[i] : 0, i < R.nev ? R.ev_sid[i] : 0,
			i < R.nev ? R.ev_off[i] : 0);
	abort();
}

/*
 * blame's stretch from `from` is over, given up or not: compare. `hseq` is
 * the header block parts blame has counted in it.
 */
static void check(const u8 *d, size_t len, size_t from, int tx, u32 max_sid, const struct calls *cs,
		  u32 hseq)
{
	int before = 0;

	A.hb_gaps = hseq - stretch_seq - A.parts;
	st_gaveup += A.lost_call >= 0;

	walk(d, len, from, tx, max_sid, cs, &R, stretch_joined);
	if (A.seq_back)
		fail("seq", 0);
	if (A.lost_call != R.lost_call)
		fail("gave-up", A.lost_call);
	if (A.lost_call < 0) {
		if (A.nev != R.nev)
			fail("events", 0);
	} else {
		/* All of the calls before, and no more than the walker has. */
		for (int i = 0; i < R.nev; i++)
			before += R.ev_off[i] <= cs->start[A.lost_call];
		if (A.nev < before || A.nev > R.nev)
			fail("events-before-loss", A.lost_call);
	}
	for (int i = 0; i < A.nev; i++)
		if (A.ev_kind[i] != R.ev_kind[i] || A.ev_sid[i] != R.ev_sid[i])
			fail("event", i);
	if (A.lost_call < 0) {
		if (A.hb_len != R.hb_len || memcmp(A.hb, R.hb, A.hb_len) || A.hb_gaps != R.hb_gaps)
			fail("header-bytes", 0);
	} else if (A.hb_len > R.hb_len || memcmp(A.hb, R.hb, A.hb_len)) {
		fail("header-bytes-before-loss", A.lost_call);
	}
}

/*
 * h2_chain_iov() (request/http2.h) of `n` bytes at `p` given as buffers of
 * `piece` bytes: what a vectored call's bytes are walked with.
 */
static bool chain_iov(const u8 *p, size_t n, size_t piece)
{
	static struct iovec v[H2_CHAIN_IOVS + 1];
	size_t k = 0;

	for (size_t off = 0; off < n && k < H2_CHAIN_IOVS + 1; off += piece, k++) {
		v[k].iov_base = (void *)(p + off);
		v[k].iov_len = n - off < piece ? n - off : piece;
	}
	return h2_chain_iov((u64)(uintptr_t)v, k, n, 0);
}

int LLVMFuzzerTestOneInput(const u8 *in, size_t n)
{
	static struct calls cs;
	static struct out C;
	static struct conn conn;
	static struct carrier carrier;
	struct h2_dir *dir;
	u64 now = 0;
	size_t cuts[8];
	int segcuts[3];
	int tx, ncuts, nsegc, vec, unseen, short_read, join, hdr;
	const u8 *data;
	size_t len, pos = 0, from = 0, true_from = 0;
	u32 start_max = 0;
	bool truth_ok;

	static int stat = -1;
	int kind = 0, stretches = 0;

	if (stat < 0) {
		stat = getenv("H2_STAT") != NULL;
		if (stat)
			atexit(stat_print);
	}
	if (n < 2)
		return 0;
	tx = in[0] & 1;
	ncuts = (in[0] >> 1) & 7;
	nsegc = (in[0] >> 4) & 3;
	vec = (in[0] >> 6) & 1;
	unseen = (in[0] >> 7) & 1 && !vec;
	short_read = (in[0] >> 7) & 1 && vec;
	join = in[1] & 15;
	hdr = 2 + ncuts + nsegc;
	if (n < (size_t)hdr)
		return 0;
	data = in + hdr;
	len = n - hdr;
	if (len >= sizeof(bound))
		return 0;
	for (int i = 0; i < ncuts; i++)
		cuts[i] = (size_t)in[2 + i] * len / 256;
	for (int i = 1; i < ncuts; i++)
		for (int j = i; j > 0 && cuts[j] < cuts[j - 1]; j--) {
			size_t t = cuts[j];
			cuts[j] = cuts[j - 1];
			cuts[j - 1] = t;
		}
	for (int i = 0; i < nsegc; i++)
		segcuts[i] = in[2 + ncuts + i];
	for (int i = 1; i < nsegc; i++)
		for (int j = i; j > 0 && segcuts[j] < segcuts[j - 1]; j--) {
			int t = segcuts[j];
			segcuts[j] = segcuts[j - 1];
			segcuts[j - 1] = t;
		}

	/* The calls, and the buffers of each. */
	memset(&cs, 0, sizeof(cs));
	for (int c = 0; c <= ncuts; c++) {
		size_t end = c < ncuts ? cuts[c] : len, p = pos;
		int k = cs.n, ns = 0;

		if (end <= pos)
			continue; /* a call that moves no bytes is not seen */
		cs.start[k] = pos;
		cs.end[k] = end;
		for (int s = 0; s < nsegc && ns < HTTP_SEGS - 1; s++) {
			size_t q = pos + (size_t)segcuts[s] * (end - pos) / 256;

			if (q <= p)
				continue;
			cs.base[k][ns] = (u64)(uintptr_t)(data + p);
			cs.len[k][ns] = q - p;
			ns++;
			p = q;
		}
		cs.hole[k] = end;
		if (end > p) {
			cs.base[k][ns] = (u64)(uintptr_t)(data + p);
			cs.len[k][ns] = end - p;
			/*
			 * The last of several, not seen; or, of some calls, the
			 * only one (h2_sync: the run of frames ends there).
			 */
			if (unseen && (ns || ((k ^ in[1]) & 1))) {
				cs.base[k][ns] = 0;
				cs.hole[k] = p;
			}
			ns++;
		}
		cs.nseg[k] = ns;
		cs.n++;
		pos = end;
	}
	if (!cs.n)
		return 0;
	if (getenv("H2_DEBUG"))
		for (int c = 0; c < cs.n; c++) {
			fprintf(stderr, "call %d %zu..%zu hole %zu:", c, cs.start[c], cs.end[c],
				cs.hole[c]);
			for (int s = 0; s < cs.nseg[c]; s++)
				fprintf(stderr, " [%s%llu]", cs.base[c][s] ? "" : "unseen ",
					(unsigned long long)cs.len[c][s]);
			fprintf(stderr, "\n");
		}

	/*
	 * The frame boundaries of the stream, as far as it is frames: where a
	 * direction may get in step. A client's stream begins with the preface
	 * when the connection is joined from outside, if it is all there.
	 */
	memset(bound, 0, len + 1);
	if (join && !tx && len >= 24 && !memcmp(data, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24))
		true_from = 24;
	{
		static struct calls none;

		none.n = 1;
		none.end[0] = len;
		none.hole[0] = len;
		walk(data, len, true_from, tx, 0, &none, &R, 0);
		truth_ok = R.lost_call < 0;
		/* The boundaries go by the lengths alone, past what a walk gives up at. */
		for (size_t at = true_from; at <= len;) {
			bound[at] = 1;
			if (at + 9 > len)
				break;
			at += 9 +
			      ((size_t)data[at] << 16 | (size_t)data[at + 1] << 8 | data[at + 2]);
		}
	}

	/* The connection: followed from its first byte, or the calls before join - 1 not seen. */
	memset(&conn, 0, sizeof(conn));
	stretch_seq = 0;
	seq_high = 0;
	nopen = 0;
	after_loss = false;
	conn_begin(&conn, CONN_CLIENT, !join);
	conn.ref.sk = 0x1000;
	conn.ref.id = 1;
	memset(&carrier, 0, sizeof(carrier));
	shim_reset();
	shim_loop_seen = seen;
	dir = tx ? &conn.h2tx : &conn.h2rx;
	if (!join) {
		static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
		static const u8 settings[9] = { 0, 0, 0, 4 };
		struct call_data d = {};

		static u8 proxied[16 + 12 + 300 + 24] = "\r\n\r\n\0\r\nQUIT\n\x21\x11";
		/* 7 bytes of TLVs a step; 6, past 255 bytes in all. */
		size_t plen = 12 + (((in[1] >> 4) & 7) == 6 ? 300 : 7 * ((in[1] >> 4) & 7));

		d.nseg = 1;
		d.base[0] = tx ? (u64)(uintptr_t)settings : (u64)(uintptr_t)preface;
		d.len[0] = d.total = tx ? sizeof(settings) : 24;
		if (!tx && (in[1] & 0xf0) == 0xf0) {
			/* A PROXY version 1 line, read on its own, then the preface. */
			static const char v1[] = "PROXY TCP4 10.0.0.1 10.0.0.2 4000 80\r\n";

			d.base[0] = (u64)(uintptr_t)v1;
			d.len[0] = d.total = sizeof(v1) - 1;
			shim_scratch_dirty();
			on_client_data(&conn, conn.ref.sk, &carrier, true, &d, ++now);
			d.base[0] = (u64)(uintptr_t)preface;
			d.len[0] = d.total = 24;
		} else if (!tx && in[1] & 0x80) {
			proxied[14] = (u8)(plen >> 8);
			proxied[15] = (u8)plen;
			memcpy(proxied + 16 + plen, preface, 24);
			d.base[0] = (u64)(uintptr_t)proxied;
			d.len[0] = d.total = 16 + plen + 24;
		}
		cur_out = &C;
		call_in_step = false;
		sync_seen = false;
		shim_scratch_dirty();
		on_client_data(&conn, conn.ref.sk, &carrier, !tx, &d, ++now);
		if (!dir->synced)
			abort();
		/* Nothing of HTTP/2's went by before it: its header blocks can be read from the start. */
		if (dir->missed)
			fail("not-followed-from-the-start-behind-a-proxy-header", 0);
	}
	stretch_joined = 0;
	stretch_held = -1;
	stretches = !join;
	st_first += !join;
	if (unseen)
		for (int c = 0; c < cs.n; c++)
			if (cs.hole[c] < cs.end[c]) {
				st_unseen++;
				break;
			}
	memset(&A, 0, sizeof(A));
	A.lost_call = -1;
	for (int c = join ? join - 1 : 0; c < cs.n; c++) {
		static struct iovec iov[HTTP_SEGS];
		struct call_data d;
		size_t clen = cs.end[c] - cs.start[c];
		bool was_synced = dir->synced, chain = false, preface = false, chained = false;
		u32 lost = shim_bumps[REQ_H2_LOST], max_before = conn.h2_max_sid;

		/* A call's bytes in up to 17 buffers are frames end to end, or not, as in one. */
		if (clen >= 9 && clen == cs.len[c][0] && cs.base[c][0]) {
			size_t piece = clen / (1 + (in[1] >> 4)) + 1;

			if (chain_iov(data + cs.start[c], clen, piece) !=
			    h2_chain(cs.base[c][0], clen))
				fail("vectored-chain-differs", c);
		}
		memset(&d, 0, sizeof(d));
		for (int i = 0; i < cs.nseg[c]; i++) {
			iov[i].iov_base = (void *)(uintptr_t)cs.base[c][i];
			iov[i].iov_len = cs.len[c][i];
			d.base[i] = cs.base[c][i];
			d.len[i] = cs.len[c][i];
		}
		d.nseg = cs.nseg[c];
		d.total = clen;
		if (vec) {
			/*
			 * A read into more room than it filled: the last buffer goes
			 * on past what the call returned, with bytes that are not
			 * the stream's (frames, as like as not).
			 */
			static u8 tail[1 << 16];

			if (short_read && cs.nseg[c] &&
			    iov[cs.nseg[c] - 1].iov_len <= sizeof(tail) - 64) {
				struct iovec *l = &iov[cs.nseg[c] - 1];

				memcpy(tail, l->iov_base, l->iov_len);
				for (int i = 0; i < 64; i++)
					tail[l->iov_len + i] = "\0\0\x09\x01\x04\0\0\0\x01"[i % 9];
				l->iov_base = tail;
				l->iov_len += 64;
			}
			memset(&d, 0, sizeof(d));
			call_iovecs(&d, (u64)(uintptr_t)iov, cs.nseg[c], clen);
			d.total = clen;
		}
		if (!was_synced) {
			u64 base = d.base[0], blen = d.len[0];

			/* The bytes are frames end to end, 16 at most: it gets in step. */
			chain = base && (blen == clen || vec) &&
				is_chain(data, cs.start[c], cs.end[c]);
			/* How h2_sync() gets it in step, if it does: the preface, frames end to end, over calls. */
			preface = !tx && base && h2_preface(base, blen, conn.fresh);
			chained = !preface && base &&
				  (blen == clen ? h2_chain(base, blen) :
						  vec && h2_chain_iov(d.iov, d.iovcnt, clen, 0));
			/* What it says is kept only once it is in step. */
			memset(&C, 0, offsetof(struct out, ev_kind));
			C.nev = 0;
			C.lost_call = -1;
			cur_out = &C;
		} else {
			cur_out = &A;
		}
		sync_seen = false;
		call_in_step = was_synced;
		shim_scratch_dirty();
		on_client_data(&conn, conn.ref.sk, &carrier, !tx, &d, ++now);
		if (getenv("H2_DEBUG"))
			fprintf(stderr, "after call %d: synced %u hseq %u parts %u\n", c,
				dir->synced, dir->hseq, cur_out->parts);
		lost = shim_bumps[REQ_H2_LOST] != lost;
		if (conn.proto == PROTO_HTTP1)
			abort(); /* one direction's bytes alone: HTTP/1 never gets both in step */
		if (!was_synced) {
			/* Not in step: a call lost in got in step first. */
			if (!dir->synced && !lost) {
				if (chain)
					fail("did-not-get-in-step", c);
				continue;
			}
			if (!sync_seen)
				abort();
			if (chained && !chain)
				fail("in-step-on-what-is-not-frames", c);
			kind = preface ? 1 : chained ? 2 : 3;
			/* From the frame the trial was in, over calls; after the preface. */
			from = cs.start[c] + sync_dir.skip;
			/* In step where the stream has no frame boundary. */
			if (from > len || !bound[from < len ? from : len]) {
				const char *fs = getenv("H2_FALSE_SYNC");

				if (truth_ok && from <= len && fs &&
				    (strcmp(fs, "across") || kind != 2))
					fail("false-sync", c);
				/* A preface the stream begins with is no payload's: frames follow it. */
				if (truth_ok && kind == 1 && !cs.start[c])
					fail("preface-sync-off-a-frame", c);
				shim_loop_seen = NULL;
				return 0;
			}
			memcpy(&A, &C, sizeof(A));
			/*
			 * After a loss, which streams were opened is not known: the
			 * frames open any from where they are in step again.
			 */
			start_max = after_loss ? 0 : max_before;
			stretch_joined = kind != 1;
			/* Over calls, inside a frame: where that frame begins. */
			stretch_held = -1;
			if (kind == 3 && sync_dir.skip)
				for (long b = (long)from - 1; b >= 0; b--)
					if (bound[b]) {
						stretch_held = b;
						break;
					}
			if (stretches++)
				st_again++;
			else if (kind == 1)
				st_preface++;
			else
				st_chain++;
		}
		if (lost) {
			/* Not one stream from before stays open: whether it ends went by unseen. */
			if (nopen)
				fail("open-over-a-loss", c);
			after_loss = true;
			/* The stretch ends here; the next call may start another. */
			A.lost_call = c;
			check(data, len, from, tx, start_max, &cs, shim_h2_run.h.hseq);
			continue;
		}
	}
	shim_loop_seen = NULL;
	if (dir->synced)
		check(data, len, from, tx, start_max, &cs, dir->hseq);
	return 0;
}
