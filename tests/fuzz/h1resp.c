/*
 * Fuzz blame's HTTP/1 response parser (src/bpf/proto/http1.h, unchanged)
 * against llhttp. The per-call driver is http_parse's (response side, no
 * HEAD requests). Input: byte 0 = call cuts (low 3 bits) and from which
 * fraction of each call its end is not seen (top 5 bits, 0 = all seen), then
 * cut bytes, then the server's byte stream.
 *
 * Checked when blame did not give up: responses finished and their status
 * codes equal llhttp's completed messages (those that end without EOF);
 * and the same whatever the cuts. With the end of each call not seen: the
 * same when all of those bytes are body, given up when one is not.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>
#include "llhttp.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#undef __noinline
#define __noinline __attribute__((noinline))
#define REQ_LINE_LEN 64
static long bpf_probe_read_user(void *dst, u32 n, const void *src)
{
	memcpy(dst, src, n);
	return 0;
}
#define bpf_probe_read_kernel bpf_probe_read_user
#include "../../src/bpf/proto/http1.h"

#define MAXR 4096
struct result {
	int gave_up;
	int opaque;
	int n;
	u16 status[MAXR];
};

/*
 * Bytes not seen. A run with `rec` set marks in `in_body` the stream bytes
 * the parser passed as body without reading them. A run with `hole` set gives
 * the end of each call as a buffer that is not seen, from that fraction (of
 * 256) of the call's last buffer on; `hole_bad` says some byte of those was
 * not marked.
 */
#define MAXLEN 65536
static u8 in_body[MAXLEN];
static int rec, hole, hole_bad;

static bool body_state(u8 st)
{
	return st == HS_BODY || st == HS_CHUNK_DATA || st == HS_BODY_EOF;
}

/* The end of a call's last buffer, from `hole` on, as one more buffer not seen. */
static void put_hole(struct http_run *x, size_t end)
{
	u32 last = x->nseg - 1;
	u64 keep = x->seg_len[last] * hole / 256;
	size_t from = end - (x->seg_len[last] - keep);

	if (!hole || from == end || (!keep && !last))
		return; /* nothing left out, or the first buffer, which is always seen */
	if (keep && last + 1 < HTTP_SEGS) {
		x->seg_base[last + 1] = 0;
		x->seg_len[last + 1] = x->seg_len[last] - keep;
		x->seg_len[last] = keep;
		x->nseg++;
	} else {
		from = end - x->seg_len[last];
		x->seg_base[last] = 0;
	}
	for (size_t i = from; i < end && i < MAXLEN; i++)
		hole_bad |= !in_body[i];
}

/*
 * A run with `vec` set gives each call as an iovec of buffers of that many
 * bytes: the first as segments, the others fetched as the parser gets to
 * them, the way a writev of more buffers than segments is read.
 */
#define MAXVEC 8192
static struct iovec VEC[MAXVEC];
static int vec;

static void put_vec(struct http_run *x, const u8 *p, size_t n)
{
	size_t k = 0, taken = 0;

	for (size_t off = 0; off < n; off += vec) {
		VEC[k].iov_base = (void *)(p + off);
		VEC[k].iov_len = n - off < (size_t)vec ? n - off : (size_t)vec;
		k++;
	}
	x->nseg = 0;
	for (size_t i = 0; i < k && i < HTTP_SEGS - 1; i++) {
		x->seg_base[i] = (u64)(uintptr_t)VEC[i].iov_base;
		x->seg_len[i] = VEC[i].iov_len;
		taken += VEC[i].iov_len;
		x->nseg = i + 1;
	}
	if (k > HTTP_SEGS - 1) {
		x->iov = (u64)(uintptr_t)VEC;
		x->iovcnt = k;
		x->iov_seg = x->nseg;
		x->iov_next = x->nseg;
		x->iov_left = n - taken;
		x->seg_base[x->nseg] = 0;
		x->seg_len[x->nseg] = 0;
		x->nseg++;
	}
}

static void blame_run(const u8 *data, size_t len, const size_t *cuts, int ncuts, struct result *r)
{
	static struct http_run X;
	struct http_run *x = &X;
	struct http_dir tx;
	size_t pos = 0;

	memset(r, 0, sizeof(*r));
	memset(&tx, 0, sizeof(tx));
	for (int c = 0; c <= ncuts; c++) {
		size_t end = c < ncuts ? cuts[c] : len;

		if (end < pos)
			continue;
		memset(x, 0x5a, sizeof(*x));
		x->h = tx;
		x->is_resp = 1;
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
		x->head_mask = 0;
		x->iov_seg = HTTP_SEGS;
		x->iov_left = 0;
		x->nseg = 1;
		x->seg_base[0] = (u64)(uintptr_t)(data + pos);
		x->seg_len[0] = end - pos;
		if (vec && end > pos)
			put_vec(x, data + pos, end - pos);
		put_hole(x, end);
		if (x->h.st == HS_UNSYNC && x->seg_len[0] >= 4) {
			u32 word;
			memcpy(&word, data + pos, 4);
			if (word == FOURCC('H', 'T', 'T', 'P'))
				http_reset(&x->h);
		}
		{
			void *ctx = x;
			for (u32 i = 0; i < HTTP_STEPS; i++) {
				u8 st = x->h.st;
				u32 si = x->si;
				u64 so = x->so;
				long stop = http_step(i, &ctx);

				if (rec && body_state(st) && x->si == si)
					for (u64 k = so; k < x->so && pos + k < MAXLEN; k++)
						in_body[pos + k] = 1;
				if (stop)
					break;
			}
		}
		for (int i = 0; i < HTTP_SEGS; i++) {
			if (x->si >= x->nseg || x->si >= HTTP_SEGS ||
			    x->so < x->seg_len[x->si & 3] || (x->si == x->iov_seg && x->iov_left))
				break;
			x->si++;
			x->so = 0;
		}
		if (x->si < x->nseg && x->h.st != HS_UNSYNC)
			http_lost(x);
		tx = x->h;
		if (x->desync) {
			r->gave_up = 1;
			break;
		}
		for (u32 i = 0; i < x->ndone && i < REQ_QUEUE; i++)
			if (r->n + (int)i < MAXR)
				r->status[r->n + i] = x->status[i];
		r->n += x->ndone;
		if (x->upgraded) {
			r->opaque = 1;
			break;
		}
		pos = end;
	}
}

struct ref {
	struct result *r;
};
static int on_complete(llhttp_t *p)
{
	struct ref *f = p->data;
	int st = llhttp_get_status_code(p);
	if (st >= 100 && st < 200)
		return 0; /* interim: not an answer */
	if (f->r->n < MAXR)
		f->r->status[f->r->n] = llhttp_get_status_code(p);
	f->r->n++;
	return 0;
}
static const char *ref_reason = "";
static int ref_odd_interim;

/*
 * llhttp ends 1xx responses at their head only for the codes it knows; a
 * 199 with a Transfer-Encoding gets a body to the close. RFC 9110 15.2 says
 * every 1xx ends with its head, as blame reads it: such streams are not
 * compared.
 */
static int on_headers(llhttp_t *p)
{
	int st = llhttp_get_status_code(p);
	if (st > 103 && st < 200)
		ref_odd_interim = 1;
	return 0;
}

/* Returns llhttp's error offset, -1 if none, -2 if upgraded. */
static long ref_run(const u8 *data, size_t len, struct result *r)
{
	llhttp_t p;
	llhttp_settings_t s;
	struct ref f = { r };
	llhttp_errno_t e;

	memset(r, 0, sizeof(*r));
	llhttp_settings_init(&s);
	s.on_message_complete = on_complete;
	s.on_headers_complete = on_headers;
	ref_odd_interim = 0;
	llhttp_init(&p, HTTP_RESPONSE, &s);
	/* As blame: a chunked message that also has a length is read as chunked. */
	llhttp_set_lenient_chunked_length(&p, 1);
	p.data = &f;
	e = llhttp_execute(&p, (const char *)data, len);
	ref_reason = p.reason ? p.reason : "";
	if (e == HPE_PAUSED_UPGRADE)
		return -2;
	if (e != HPE_OK)
		return llhttp_get_error_pos(&p) - (const char *)data;
	return -1;
}

static struct result B, B1, R, U, V;

static void report(const char *what, int i, const u8 *data, size_t len)
{
	fprintf(stderr, "MISMATCH %s at response %d\n", what, i);
	fprintf(stderr, "  blame: n=%d status=%d gave_up=%d\n", B.n, i < B.n ? B.status[i] : -1,
		B.gave_up);
	fprintf(stderr, "  ref:   n=%d status=%d (%s)\n", R.n, i < R.n ? R.status[i] : -1,
		ref_reason);
	if (getenv("H1_LOG")) {
		static char seen[256][160];
		static int nseen;
		char sig[160];
		snprintf(sig, sizeof(sig), "%s|%s", what, ref_reason);
		for (int k = 0; k < nseen; k++)
			if (!strcmp(seen[k], sig))
				return;
		if (nseen < 256)
			strcpy(seen[nseen++], sig);
		FILE *f = fopen(getenv("H1_LOG"), "a");
		fprintf(f, "SIG %s\nHEX ", sig);
		for (size_t k = 0; k < len; k++)
			fprintf(f, "%02x", data[k]);
		fprintf(f, "\n");
		fclose(f);
		return;
	}
	abort();
}

int LLVMFuzzerTestOneInput(const u8 *in, size_t n)
{
	size_t cuts[8];
	int ncuts;
	const u8 *data;
	size_t len;
	long err;

	if (n < 1)
		return 0;
	ncuts = in[0] & 7;
	if (n < (size_t)(1 + ncuts))
		return 0;
	data = in + 1 + ncuts;
	len = n - 1 - ncuts;
	for (int i = 0; i < ncuts; i++)
		cuts[i] = (size_t)in[1 + i] * len / 256;
	for (int i = 1; i < ncuts; i++)
		for (int j = i; j > 0 && cuts[j] < cuts[j - 1]; j--) {
			size_t t = cuts[j];
			cuts[j] = cuts[j - 1];
			cuts[j - 1] = t;
		}
	memset(in_body, 0, len < MAXLEN ? len : MAXLEN);
	rec = 1;
	blame_run(data, len, cuts, ncuts, &B);
	rec = 0;
	blame_run(data, len, cuts, 0, &B1);
	/* The same calls with their ends not seen. */
	hole = (in[0] >> 3) * 8;
	if (hole && !B.gave_up && !B.opaque && len + 16 <= HTTP_STEPS) {
		hole_bad = 0;
		blame_run(data, len, cuts, ncuts, &U);
		hole = 0;
		if (hole_bad != U.gave_up)
			report(hole_bad ? "unseen-not-given-up" : "unseen-given-up", 0, data, len);
		if (!hole_bad) {
			if (U.n != B.n)
				report("unseen-count", 0, data, len);
			for (int i = 0; i < B.n && i < REQ_QUEUE; i++)
				if (B.status[i] != U.status[i])
					report("unseen-status", i, data, len);
		}
	}
	hole = 0;
	/* The same calls as iovecs of a few bytes each: nothing changes. */
	vec = len ? 1 + data[len - 1] % 41 : 1;
	if (len && !B.gave_up && len / vec < MAXVEC && 2 * len + 16 <= HTTP_STEPS) {
		blame_run(data, len, cuts, ncuts, &V);
		if (V.gave_up || V.opaque != B.opaque)
			report("vectored-given-up", 0, data, len);
		if (V.n != B.n)
			report("vectored-count", 0, data, len);
		for (int i = 0; i < B.n && i < REQ_QUEUE; i++)
			if (B.status[i] != V.status[i])
				report("vectored-status", i, data, len);
	}
	vec = 0;
	/* A seed of seeds/<target>-giveup: blame must give it up. */
	if (getenv("H1_EXPECT_GIVEUP") && !B.gave_up) {
		fprintf(stderr, "MISMATCH blame did not give up\n");
		abort();
	}
	/* A seed of seeds/<target>: blame must read it to its end. */
	if (getenv("H1_EXPECT_READ") && B.gave_up) {
		fprintf(stderr, "MISMATCH blame gave up\n");
		abort();
	}
	err = ref_run(data, len, &R);

	if (!B.gave_up && !B1.gave_up && len <= HTTP_STEPS) {
		if (B.n != B1.n)
			report("cut-count", 0, data, len);
		for (int i = 0; i < B.n && i < REQ_QUEUE; i++)
			if (B.status[i] != B1.status[i])
				report("cut-status", i, data, len);
	}
	/* Exploring: blame gave up on a stream llhttp took whole. */
	if (getenv("H1_GAVEUP") && B.gave_up && err == -1)
		report("gave-up-on-valid", 0, data, len);
	if (!getenv("H1_DIFF") || B.gave_up || err == -2 || B.opaque || ref_odd_interim)
		return 0;
	if (err >= 0) {
		if (getenv("H1_STRICT") && B.n > R.n)
			report("extra-after-ref-error", R.n, data, len);
		return 0;
	}
	if (B.n != R.n)
		report("count", B.n < R.n ? B.n : R.n, data, len);
	for (int i = 0; i < B.n && i < R.n && i < REQ_QUEUE; i++)
		if (B.status[i] != R.status[i])
			report("status", i, data, len);
	return 0;
}
