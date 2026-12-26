/*
 * Fuzz blame's HTTP/1 request parser (src/bpf/proto/http1.h, unchanged)
 * against llhttp, with the per-call driver of src/bpf/request/http1.h
 * (http_parse + the line-to-request mapping of on_client_read) copied here.
 *
 * Input: byte 0 = number of call cuts (low 3 bits) and segment cuts (next 2 bits),
 * then that many cut bytes, then the client's byte stream.
 *
 * Checked when blame did not give up (no desync / conn_lose):
 *   - requests started == llhttp messages begun (before any llhttp error)
 *   - each request's line == method + " " + path up to '?' (64 bytes)
 *   - each request's trace id == the reference rule's
 * Also: blame's result does not depend on how the bytes were cut (mode 2);
 * and with the end of each call not seen (byte 0's top 3 bits: from which
 * fraction of the call's last buffer), it is the same when all of those bytes
 * are body, and given up when one is not.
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

#define MAXREQ 4096

struct result {
	int gave_up;
	int gave_up_at; /* stream offset of the call where blame gave up */
	int nreq;
	u64 start_off[MAXREQ];
	char line[MAXREQ][REQ_LINE_LEN + 1];
	int has_line[MAXREQ];
	u8 trace[MAXREQ][16];
	int has_trace[MAXREQ];
};

/* ---------- blame side ---------- */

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
	return st == HS_BODY || st == HS_CHUNK_DATA || st == HS_BODY_EOF || st == HS_PROXY_SKIP;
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

static void blame_run(const u8 *data, size_t len, const size_t *cuts, int ncuts, const int *segcuts,
		      int nseg_cuts, struct result *r)
{
	static struct http_run X;
	struct http_run *x = &X;
	struct http_dir rx;
	char rx_line[REQ_LINE_LEN];
	u32 pushed = 0;
	size_t pos = 0;

	memset(r, 0, sizeof(*r));
	memset(&rx, 0, sizeof(rx));
	rx.first = 1; /* a connection followed from its accept (conn_new) */
	memset(rx_line, 0, sizeof(rx_line));
	for (int c = 0; c <= ncuts && !r->gave_up; c++) {
		size_t end = c < ncuts ? cuts[c] : len;
		size_t clen = end - pos;
		u32 carried, pushed_before = pushed;

		if (end < pos)
			continue;
		memset(x, 0x5a, sizeof(*x)); /* scratch is not cleared between calls */
		/* on_client_read */
		carried = rx.st == HS_LINE && rx.lpos >= 4;
		/* http_parse */
		x->h = rx;
		x->is_resp = 0;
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
		/* split the call into up to 4 segments (an iovec) */
		{
			size_t p = pos;
			int ns = 0;

			for (int s = 0; s < nseg_cuts && ns < HTTP_SEGS - 1; s++) {
				size_t q = pos + (clen ? (size_t)segcuts[s] * clen / 256 : 0);
				if (q < p)
					q = p;
				x->seg_base[ns] = (u64)(uintptr_t)(data + p);
				x->seg_len[ns] = q - p;
				ns++;
				p = q;
			}
			x->seg_base[ns] = (u64)(uintptr_t)(data + p);
			x->seg_len[ns] = end - p;
			ns++;
			x->nseg = ns;
		}
		if (vec && end > pos)
			put_vec(x, data + pos, end - pos);
		put_hole(x, end);
		if (x->h.st == HS_LINE)
			memcpy(x->cur_line, rx_line, REQ_LINE_LEN);
		if (x->h.st == HS_UNSYNC && x->nseg && x->seg_len[0] >= 4 && x->seg_base[0]) {
			u32 word;
			memcpy(&word, (void *)(uintptr_t)x->seg_base[0], 4);
			if (http_method(word))
				http_reset(&x->h);
		}
		{
			void *ctx = x;
			u32 prev_nstart = 0;

			for (u32 i = 0; i < HTTP_STEPS; i++) {
				/* stream offset of the byte about to be stepped */
				size_t off = pos;
				for (u32 s = 0; s < x->si && s < x->nseg; s++)
					off += x->seg_len[s];
				off += x->so;
				{
					u8 st = x->h.st;
					u32 si = x->si;
					u64 so = x->so;
					long stop = http_step(i, &ctx);

					if (rec && body_state(st) && x->si == si)
						for (u64 k = so;
						     k < x->so && off + (k - so) < MAXLEN; k++)
							in_body[off + (k - so)] = 1;
					if (stop)
						break;
				}
				if (x->nstart != prev_nstart) {
					if (pushed_before + x->nstart - 1 < MAXREQ)
						r->start_off[pushed_before + x->nstart - 1] = off;
					prev_nstart = x->nstart;
				}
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
		rx = x->h;
		if (x->h.st == HS_LINE)
			memcpy(rx_line, x->cur_line, REQ_LINE_LEN);

		/* on_client_read, after the parse */
		if (x->desync || x->nstart > HTTP_BATCH) {
			r->gave_up = 1;
			r->gave_up_at = (int)pos;
			break;
		}
		pushed += x->nstart;
		for (u32 i = 0; i < REQ_QUEUE && i < x->nlines; i++) {
			u32 seq = i < carried ? pushed_before - 1 : pushed_before + (i - carried);
			if (seq >= pushed || seq >= MAXREQ)
				continue;
			memcpy(r->line[seq], x->lines[i], REQ_LINE_LEN);
			r->line[seq]
			       [x->line_len[i] < REQ_LINE_LEN ? x->line_len[i] : REQ_LINE_LEN] = 0;
			r->has_line[seq] = 1;
			if ((x->trace_mask >> i) & 1) {
				memcpy(r->trace[seq], x->traces[i], 16);
				r->has_trace[seq] = 1;
			}
		}
		if (x->trace_prev_ok && pushed_before > 0 && pushed_before - 1 < MAXREQ) {
			memcpy(r->trace[pushed_before - 1], x->trace_prev, 16);
			r->has_trace[pushed_before - 1] = 1;
		}
		pos = end;
	}
	r->nreq = pushed < MAXREQ ? pushed : MAXREQ;
}

static const char *ref_reason;
static int ref_errno;
static int ref_ncomplete;
/* ---------- reference side (llhttp) ---------- */

struct ref {
	struct result *r;
	int *ncomplete;
	const u8 *base;
	int cur;
	char url[REQ_LINE_LEN * 4];
	size_t url_len;
	char field[32];
	size_t field_len;
	int field_over;
	char value[128];
	size_t value_len;
	int in_trace;
};

static int on_complete(llhttp_t *p)
{
	struct ref *f = p->data;
	(*f->ncomplete)++;
	return 0;
}
static int on_begin(llhttp_t *p)
{
	struct ref *f = p->data;
	if (f->r->nreq < MAXREQ)
		f->cur = f->r->nreq++;
	f->url_len = 0;
	return 0;
}
static int on_url(llhttp_t *p, const char *at, size_t n)
{
	struct ref *f = p->data;
	if (f->url_len == 0 && f->r->nreq > 0)
		f->r->start_off[f->cur] = 0;
	for (size_t i = 0; i < n && f->url_len < sizeof(f->url) - 1; i++)
		f->url[f->url_len++] = at[i];
	return 0;
}
static int on_url_done(llhttp_t *p)
{
	struct ref *f = p->data;
	const char *m = llhttp_method_name(llhttp_get_method(p));
	char buf[REQ_LINE_LEN * 8];
	size_t n = 0;

	n = snprintf(buf, sizeof(buf), "%s ", m);
	for (size_t i = 0; i < f->url_len && f->url[i] != '?' && n < sizeof(buf) - 1; i++)
		buf[n++] = f->url[i];
	buf[n] = 0;
	memcpy(f->r->line[f->cur], buf, REQ_LINE_LEN);
	f->r->line[f->cur][REQ_LINE_LEN] = 0;
	f->r->has_line[f->cur] = 1;
	return 0;
}
static int on_field(llhttp_t *p, const char *at, size_t n)
{
	struct ref *f = p->data;
	for (size_t i = 0; i < n; i++) {
		if (f->field_len < sizeof(f->field) - 1)
			f->field[f->field_len++] = at[i];
		else
			f->field_over = 1;
	}
	return 0;
}
static int on_field_done(llhttp_t *p)
{
	struct ref *f = p->data;
	f->field[f->field_len] = 0;
	f->in_trace = !f->field_over && !strcasecmp(f->field, "traceparent");
	f->field_len = 0;
	f->field_over = 0;
	f->value_len = 0;
	return 0;
}
static int on_value(llhttp_t *p, const char *at, size_t n)
{
	struct ref *f = p->data;
	for (size_t i = 0; i < n && f->value_len < sizeof(f->value) - 1; i++)
		f->value[f->value_len++] = at[i];
	return 0;
}
static int hexv(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c |= 32;
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}
static int on_value_done(llhttp_t *p)
{
	struct ref *f = p->data;
	const char *v = f->value;
	u8 t[16];
	int nz = 0;

	if (!f->in_trace)
		return 0;
	/* W3C: 2 hex, '-', 32 hex, '-', ... ; trace id not all zero */
	if (f->value_len < 36 || hexv(v[0]) < 0 || hexv(v[1]) < 0 || v[2] != '-' || v[35] != '-')
		return 0;
	for (int i = 0; i < 16; i++) {
		int a = hexv(v[3 + 2 * i]), b = hexv(v[4 + 2 * i]);
		if (a < 0 || b < 0)
			return 0;
		t[i] = a << 4 | b;
		nz |= t[i];
	}
	if (!nz)
		return 0;
	memcpy(f->r->trace[f->cur], t, 16);
	f->r->has_trace[f->cur] = 1;
	return 0;
}

/*
 * The reference rule for a PROXY protocol header before the first request:
 * how many bytes of the stream it takes (all of them when the stream ends
 * inside it), 0 if there is none. Blank lines before a message are passed
 * over as everywhere, so version 2's two CRLF count as such.
 *   v1: "PROXY " and the rest of a line of at most 107 bytes with its LF
 *   v2: NUL CR LF "QUIT" LF, a byte whose high half is 2, a byte, a 16-bit
 *       big-endian length, and that many bytes
 */
static size_t ref_proxy(const u8 *d, size_t len, int *bad)
{
	static const u8 sig[] = { 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n' };
	size_t p = 0;

	*bad = 0;
	while (p < len && (d[p] == '\r' || d[p] == '\n'))
		p++;
	if (p == len)
		return 0;
	if (d[p] == 0) {
		size_t need;

		for (size_t i = 0; i < sizeof(sig); i++) {
			if (p + i >= len)
				return len;
			if (d[p + i] != sig[i])
				return *bad = 1, 0;
		}
		if (p + 8 >= len)
			return len;
		if (d[p + 8] >> 4 != 2)
			return *bad = 1, 0;
		if (p + 11 >= len)
			return len;
		need = p + 12 + ((size_t)d[p + 10] << 8 | d[p + 11]);
		return need < len ? need : len;
	}
	if (len - p < 4 || memcmp(d + p, "PROX", 4))
		return 0;
	for (size_t i = 4;; i++) {
		if (p + i >= len)
			return len;
		if ((i == 4 && d[p + i] != 'Y') || (i == 5 && d[p + i] != ' ') || i >= 107)
			return *bad = 1, 0;
		if (d[p + i] == '\n')
			return p + i + 1;
	}
}

/* Returns the offset of llhttp's error, or -1. */
static long ref_run(const u8 *data, size_t len, struct result *r)
{
	llhttp_t p;
	llhttp_settings_t s;
	struct ref f;
	llhttp_errno_t e;

	memset(r, 0, sizeof(*r));
	memset(&f, 0, sizeof(f));
	f.r = r;
	ref_ncomplete = 0;
	f.ncomplete = &ref_ncomplete;
	f.base = data;
	llhttp_settings_init(&s);
	s.on_message_begin = on_begin;
	s.on_message_complete = on_complete;
	s.on_url = on_url;
	s.on_url_complete = on_url_done;
	s.on_header_field = on_field;
	s.on_header_field_complete = on_field_done;
	s.on_header_value = on_value;
	s.on_header_value_complete = on_value_done;
	llhttp_init(&p, HTTP_REQUEST, &s);
	/* As blame: a chunked message that also has a length is read as chunked. */
	llhttp_set_lenient_chunked_length(&p, 1);
	p.data = &f;
	{
		int bad;
		size_t skip = ref_proxy(data, len, &bad);

		/* A header that is none is no HTTP either: llhttp says so at its first byte. */
		e = llhttp_execute(&p, (const char *)data + skip, len - skip);
	}
	if (e == HPE_PAUSED_UPGRADE)
		return -2; /* the rest is not HTTP */
	ref_errno = e;
	ref_reason = llhttp_get_error_reason(&p) ? llhttp_get_error_reason(&p) : "";
	if (e != HPE_OK)
		return llhttp_get_error_pos(&p) - (const char *)data;
	return -1;
}

/* ---------- the check ---------- */

static struct result B, B1, R, U, V;

static void report(const char *what, int i, const u8 *data, size_t len)
{
	fprintf(stderr, "MISMATCH %s at request %d\n", what, i);
	fprintf(stderr, "  blame: nreq=%d line=[%s] trace=%d\n", B.nreq,
		i < B.nreq ? B.line[i] : "", i < B.nreq ? B.has_trace[i] : -1);
	fprintf(stderr, "  ref:   nreq=%d line=[%s] trace=%d\n", R.nreq,
		i < R.nreq ? R.line[i] : "", i < R.nreq ? R.has_trace[i] : -1);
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
	int segcuts[3];
	int ncuts, nseg_cuts, hdr;
	const u8 *data;
	size_t len;
	long err;

	if (n < 1)
		return 0;
	ncuts = in[0] & 7;
	nseg_cuts = (in[0] >> 3) & 3;
	hdr = 1 + ncuts + nseg_cuts;
	if (n < (size_t)hdr)
		return 0;
	data = in + hdr;
	len = n - hdr;
	for (int i = 0; i < ncuts; i++)
		cuts[i] = (size_t)in[1 + i] * len / 256;
	/* cuts in order */
	for (int i = 1; i < ncuts; i++)
		for (int j = i; j > 0 && cuts[j] < cuts[j - 1]; j--) {
			size_t t = cuts[j];
			cuts[j] = cuts[j - 1];
			cuts[j - 1] = t;
		}
	for (int i = 0; i < nseg_cuts; i++)
		segcuts[i] = in[1 + ncuts + i];
	for (int i = 1; i < nseg_cuts; i++)
		for (int j = i; j > 0 && segcuts[j] < segcuts[j - 1]; j--) {
			int t = segcuts[j];
			segcuts[j] = segcuts[j - 1];
			segcuts[j - 1] = t;
		}

	memset(in_body, 0, len < MAXLEN ? len : MAXLEN);
	rec = 1;
	blame_run(data, len, cuts, ncuts, segcuts, nseg_cuts, &B);
	rec = 0;
	blame_run(data, len, cuts, 0, segcuts, 0, &B1);
	/* The same calls with their ends not seen. */
	hole = (in[0] >> 5) * 32;
	if (hole && !B.gave_up && len + 16 <= HTTP_STEPS) {
		hole_bad = 0;
		blame_run(data, len, cuts, ncuts, segcuts, nseg_cuts, &U);
		hole = 0;
		if (hole_bad != U.gave_up)
			report(hole_bad ? "unseen-not-given-up" : "unseen-given-up", 0, data, len);
		if (!hole_bad) {
			if (U.nreq != B.nreq)
				report("unseen-count", 0, data, len);
			for (int i = 0; i < B.nreq && i < REQ_QUEUE; i++) {
				if (B.has_line[i] != U.has_line[i] ||
				    (B.has_line[i] && strcmp(B.line[i], U.line[i])))
					report("unseen-line", i, data, len);
				if (B.has_trace[i] != U.has_trace[i] ||
				    (B.has_trace[i] && memcmp(B.trace[i], U.trace[i], 16)))
					report("unseen-trace", i, data, len);
			}
		}
	}
	hole = 0;
	/* The same calls as iovecs of a few bytes each: nothing changes. */
	vec = len ? 1 + data[len - 1] % 41 : 1;
	if (len && !B.gave_up && len / vec < MAXVEC && 2 * len + 16 <= HTTP_STEPS) {
		blame_run(data, len, cuts, ncuts, segcuts, 0, &V);
		if (V.gave_up)
			report("vectored-given-up", 0, data, len);
		if (V.nreq != B.nreq)
			report("vectored-count", 0, data, len);
		for (int i = 0; i < B.nreq && i < REQ_QUEUE; i++) {
			if (B.has_line[i] != V.has_line[i] ||
			    (B.has_line[i] && strcmp(B.line[i], V.line[i])))
				report("vectored-line", i, data, len);
			if (B.has_trace[i] != V.has_trace[i] ||
			    (B.has_trace[i] && memcmp(B.trace[i], V.trace[i], 16)))
				report("vectored-trace", i, data, len);
		}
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

	/* Cut-invariance: when neither run gave up, cutting changes nothing. */
	if (!B.gave_up && !B1.gave_up && len <= HTTP_STEPS) {
		if (B.nreq != B1.nreq)
			report("cut-count", 0, data, len);
		for (int i = 0; i < B.nreq && i < REQ_QUEUE; i++) {
			if (B.has_line[i] != B1.has_line[i] ||
			    (B.has_line[i] && strcmp(B.line[i], B1.line[i])))
				report("cut-line", i, data, len);
			if (B.has_trace[i] != B1.has_trace[i] ||
			    (B.has_trace[i] && memcmp(B.trace[i], B1.trace[i], 16)))
				report("cut-trace", i, data, len);
		}
	}

	if (getenv("H1_DIFF") == NULL)
		return 0;
	/* Exploring: blame gave up on a stream llhttp took whole. */
	if (getenv("H1_GAVEUP") && B.gave_up && err == -1)
		report("gave-up-on-valid", 0, data, len);
	if (B.gave_up || err == -2)
		return 0;
	if (err >= 0) {
		/* llhttp refused at err: compare only requests begun before it. */
		int rn = 0, bn = 0;
		for (int i = 0; i < R.nreq; i++)
			if (R.has_line[i])
				rn = i + 1;
		for (int i = 0; i < B.nreq; i++)
			if (B.start_off[i] < (u64)err)
				bn = i + 1;
		if (getenv("H1_STRICT") && B.nreq > rn)
			report("extra-after-ref-error", rn, data, len);
		if (bn < rn)
			report("fewer-before-ref-error", bn, data, len);
		return 0;
	}
	/* A message the stream ends inside of is not compared. */
	if (B.nreq < ref_ncomplete || B.nreq > R.nreq)
		report("count", B.nreq < R.nreq ? B.nreq : R.nreq, data, len);
	for (int i = 0; i < B.nreq && i < ref_ncomplete && i < REQ_QUEUE; i++) {
		if (B.has_line[i] && R.has_line[i] && strcmp(B.line[i], R.line[i]))
			report("line", i, data, len);
		if (B.has_trace[i] != R.has_trace[i] ||
		    (B.has_trace[i] && memcmp(B.trace[i], R.trace[i], 16)))
			report("trace", i, data, len);
	}
	return 0;
}
