/*
 * Fuzz blame's HTTP/2 frame parser (src/bpf/proto/http2.h, unchanged) with
 * the per-call driver of src/bpf/request/http2.h (h2_call / h2_round)
 * copied here, against a plain frame walker.
 *
 * Input: byte 0: bit 0 direction (0 = client's bytes, after the preface;
 * 1 = server's), bits 1-3 call cuts, bits 4-5 segment cuts per call,
 * bit 6 vectored (iov) or given buffers; then cut bytes; then the stream.
 *
 * Checked:
 *   - stream events (open / end / reset, with stream ids) equal the walker's,
 *     or, where blame gave up, are a prefix of them; blame gives up only
 *     where the walker finds the frames wrong;
 *   - the header block bytes sent to user space are exactly the payloads of
 *     HEADERS and CONTINUATION frames, in order, with seq counting parts;
 *   - all of it is the same whatever the cuts.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define HTTP_SEGS 4
#define H2_HDR_CHUNK 256
#define EVENT_VERSION 8
#define EVENT_H2_HEADERS 4
#define H2H_FRAME_START 1
#define H2H_FROM_START 2
#define BPF_RB_AVAIL_DATA 0
#define BPF_RB_NO_WAKEUP 1
#define BPF_RB_FORCE_WAKEUP 2
enum { FIELD_READ_FAILED, RINGBUF_FULL };
static int EVENTS;
static void bump(int k) { (void)k; }
struct event_header {
	u16 version, kind;
	u32 cpu;
	u32 _pad;
	u64 ts_boot_ns, cgroup_id, netns_id;
	u32 ifindex, pid, tid;
};
struct h2_headers_event {
	struct event_header hdr;
	u64 conn;
	u32 seq;
	u32 sid;
	u8 tx, frame_type, frame_flags, bits;
	u16 len, left;
	u8 data[H2_HDR_CHUNK];
};
static long bpf_probe_read_user(void *dst, u32 n, const void *src)
{
	memcpy(dst, src, n);
	return 0;
}
static u64 bpf_ringbuf_query(void *m, u64 f) { (void)m; (void)f; return 0; }

/* What user space was sent. */
#define MAXHB (1 << 16)
struct out {
	u8 hb[MAXHB];
	size_t hb_len;
	u32 parts;	   /* parts sent */
	u32 last_seq_plus1; /* seq of the last part + 1 */
	int seq_bad;
	u32 ev_kind[4096], ev_sid[4096];
	int nev;
	int gave_up;
};
static struct out *cur_out;

static long bpf_ringbuf_output(void *m, void *data, u64 size, u64 flags)
{
	struct h2_headers_event *e = data;
	(void)m;
	(void)flags;
	if (size != __builtin_offsetof(struct h2_headers_event, data) + e->len)
		abort();
	if (e->seq != cur_out->last_seq_plus1)
		cur_out->seq_bad = 1;
	cur_out->last_seq_plus1 = e->seq + 1;
	cur_out->parts++;
	if (cur_out->hb_len + e->len <= MAXHB) {
		memcpy(cur_out->hb + cur_out->hb_len, e->data, e->len);
		cur_out->hb_len += e->len;
	}
	return 0;
}

#include "../../src/bpf/proto/http2.h"

static void blame_run(const u8 *data, size_t len, int tx, const size_t *cuts, int ncuts,
		      const int *segcuts, int nsegc, int vectored, struct out *o)
{
	static struct h2_run X;
	struct h2_run *x = &X;
	struct h2_dir dir;
	u32 max_sid = 0;
	size_t pos = 0;

	memset(o, 0, sizeof(*o));
	cur_out = o;
	memset(&dir, 0, sizeof(dir));
	dir.synced = 1;
	for (int c = 0; c <= ncuts; c++) {
		size_t end = c < ncuts ? cuts[c] : len;
		size_t clen;
		u64 base[HTTP_SEGS] = { 0 }, slen[HTTP_SEGS] = { 0 };
		struct iovec iov[HTTP_SEGS];
		int ns = 0;

		if (end < pos)
			continue;
		clen = end - pos;
		if (clen == 0)
			continue; /* a call that moves no bytes is not seen */
		{
			size_t p = pos;
			for (int s = 0; s < nsegc && ns < HTTP_SEGS - 1; s++) {
				size_t q = pos + (size_t)segcuts[s] * clen / 256;
				if (q < p)
					q = p;
				base[ns] = (u64)(uintptr_t)(data + p);
				slen[ns] = q - p;
				ns++;
				p = q;
			}
			base[ns] = (u64)(uintptr_t)(data + p);
			slen[ns] = end - p;
			ns++;
		}
		memset(x, 0x5a, sizeof(*x));
		x->h = dir;
		if (vectored) {
			for (int i = 0; i < ns; i++) {
				iov[i].iov_base = (void *)(uintptr_t)base[i];
				iov[i].iov_len = slen[i];
			}
			x->iov = (u64)(uintptr_t)iov;
			x->iovcnt = ns;
			x->seg_base = 0;
			x->seg_len = 0;
			x->si = 0;
			x->nseg = 0;
		} else {
			x->iov = 0;
			x->iovcnt = 0;
			x->seg_base = base[0];
			x->seg_len = slen[0];
			x->si = 1;
			x->nseg = ns;
		}
		for (int i = 0; i < HTTP_SEGS; i++) {
			x->sb[i] = base[i];
			x->sl[i] = slen[i];
		}
		x->so = 0;
		x->left = clen;
		x->max_sid = max_sid;
		x->nev = 0;
		x->steps = 0;
		x->is_tx = tx;
		x->lost = 0;
		x->fresh = 1;
		x->opened = 0;
		x->exported = 0;
		x->conn = 1;
		x->cgroup_id = 0;
		x->tgid = 1;
		x->tid = 1;
		for (int round = 0; round < H2_ROUNDS; round++) {
			void *ctx = x;
			long done = 0;
			if (x->steps >= H2_STEPS)
				break;
			for (u32 i = 0; i < H2_STEPS - x->steps; i++) {
				done++;
				if (h2_step(i, &ctx))
					break;
			}
			x->steps += done;
			if (x->lost)
				break;
			for (u32 i = 0; i < x->nev && i < H2_BATCH; i++)
				if (o->nev < 4096) {
					o->ev_kind[o->nev] = x->ev[i].kind;
					o->ev_sid[o->nev] = x->ev[i].sid;
					o->nev++;
				}
			x->nev = 0;
			if (!x->left)
				break;
		}
		if (x->left || x->lost) {
			o->gave_up = 1;
			return;
		}
		dir = x->h;
		max_sid = x->max_sid;
		pos = end;
	}
}

/* The walker: frames from the first byte, by RFC 9113. */
static void ref_run(const u8 *d, size_t len, int tx, struct out *o)
{
	size_t at = 0;
	u32 max_sid = 0, cont_sid = 0;
	int cont_end = 0;

	memset(o, 0, sizeof(*o));
	while (at + 9 <= len) {
		u32 flen = (u32)d[at] << 16 | (u32)d[at + 1] << 8 | d[at + 2];
		u8 type = d[at + 3], flags = d[at + 4];
		u32 sid = ((u32)d[at + 5] << 24 | (u32)d[at + 6] << 16 | (u32)d[at + 7] << 8 | d[at + 8]) &
			  0x7fffffff;
		int ends = 0;

		if (cont_sid) {
			if (type != 9 || sid != cont_sid) {
				o->gave_up = 1;
				return;
			}
			if (flags & 4) {
				ends = cont_end;
				cont_sid = 0;
			}
		} else if (type == 1) {
			if (!tx && (sid & 1) && sid > max_sid) {
				max_sid = sid;
				o->ev_kind[o->nev] = 1;
				o->ev_sid[o->nev++] = sid;
			}
			if (!(flags & 4)) {
				cont_sid = sid;
				cont_end = flags & 1;
			} else {
				ends = flags & 1;
			}
		} else if (type == 0) {
			ends = flags & 1;
		} else if (type == 3) {
			o->ev_kind[o->nev] = 3;
			o->ev_sid[o->nev++] = sid;
		} else if (type == 9) {
			o->gave_up = 1;
			return;
		}
		if (type == 1 || type == 9) {
			size_t n = at + 9 + flen <= len ? flen : len - at - 9;
			if (o->hb_len + n <= MAXHB) {
				memcpy(o->hb + o->hb_len, d + at + 9, n);
				o->hb_len += n;
			}
		}
		if (at + 9 + flen > len)
			return; /* the stream ends inside this frame */
		if (ends && tx && sid) {
			o->ev_kind[o->nev] = 2;
			o->ev_sid[o->nev++] = sid;
		}
		at += 9 + flen;
		if (o->nev > 4000)
			return;
	}
}

static struct out A, A1, R;

static void fail(const char *what, int i)
{
	fprintf(stderr, "MISMATCH %s at %d\n", what, i);
	fprintf(stderr, "  blame: nev=%d gave_up=%d hb=%zu parts=%u seq_bad=%d\n", A.nev, A.gave_up,
		A.hb_len, A.parts, A.seq_bad);
	fprintf(stderr, "  ref:   nev=%d gave_up=%d hb=%zu\n", R.nev, R.gave_up, R.hb_len);
	if (i < A.nev)
		fprintf(stderr, "  blame ev %u/%u\n", A.ev_kind[i], A.ev_sid[i]);
	if (i < R.nev)
		fprintf(stderr, "  ref   ev %u/%u\n", R.ev_kind[i], R.ev_sid[i]);
	abort();
}

static int same_prefix(const struct out *a, const struct out *b, int n)
{
	for (int i = 0; i < n; i++)
		if (a->ev_kind[i] != b->ev_kind[i] || a->ev_sid[i] != b->ev_sid[i])
			return i;
	return -1;
}

int LLVMFuzzerTestOneInput(const u8 *in, size_t n)
{
	size_t cuts[8];
	int segcuts[3];
	int tx, ncuts, nsegc, vec, hdr, k;
	const u8 *data;
	size_t len;

	if (n < 1)
		return 0;
	tx = in[0] & 1;
	ncuts = (in[0] >> 1) & 7;
	nsegc = (in[0] >> 4) & 3;
	vec = (in[0] >> 6) & 1;
	hdr = 1 + ncuts + nsegc;
	if (n < (size_t)hdr)
		return 0;
	data = in + hdr;
	len = n - hdr;
	for (int i = 0; i < ncuts; i++)
		cuts[i] = (size_t)in[1 + i] * len / 256;
	for (int i = 1; i < ncuts; i++)
		for (int j = i; j > 0 && cuts[j] < cuts[j - 1]; j--) {
			size_t t = cuts[j];
			cuts[j] = cuts[j - 1];
			cuts[j - 1] = t;
		}
	for (int i = 0; i < nsegc; i++)
		segcuts[i] = in[1 + ncuts + i];
	for (int i = 1; i < nsegc; i++)
		for (int j = i; j > 0 && segcuts[j] < segcuts[j - 1]; j--) {
			int t = segcuts[j];
			segcuts[j] = segcuts[j - 1];
			segcuts[j - 1] = t;
		}

	blame_run(data, len, tx, cuts, ncuts, segcuts, nsegc, vec, &A);
	ref_run(data, len, tx, &R);

	if (A.seq_bad)
		fail("seq", 0);
	if (A.gave_up) {
		if (!R.gave_up && len < 4096)
			fail("blame-gave-up", 0);
		/* What was acted on before is the start of the truth. */
		if (A.nev > R.nev || (k = same_prefix(&A, &R, A.nev)) >= 0)
			fail("prefix", A.nev > R.nev ? R.nev : k);
		return 0;
	}
	if (R.gave_up)
		fail("blame-missed-loss", 0);
	if (A.nev != R.nev || (k = same_prefix(&A, &R, A.nev)) >= 0)
		fail("events", A.nev != R.nev ? (A.nev < R.nev ? A.nev : R.nev) : k);
	if (A.hb_len != R.hb_len || memcmp(A.hb, R.hb, A.hb_len))
		fail("header-bytes", 0);
	return 0;
}
