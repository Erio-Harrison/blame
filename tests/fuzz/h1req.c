/*
 * Fuzz blame's HTTP/1 request side against llhttp: every call goes to the
 * kernel side's on_client_data() (src/bpf/request/http2.h, which hands it to
 * on_client_read() of src/bpf/request/http1.h and the parser of
 * src/bpf/proto/http1.h), as it is (shim.h). After each read, the requests
 * begun before the last one are answered (a response of no length, in a
 * write), so that blame keeps them all, and ends them with their lines and
 * trace ids; the last is answered once it is followed by another or the
 * stream ends, as its headers may still come.
 *
 * Input: byte 0 = number of call cuts (low 3 bits) and segment cuts (next 2 bits),
 * then that many cut bytes, then the client's byte stream.
 *
 * Checked when blame did not give up (lost the connection):
 *   - every request begun is ended, or aborted behind a CONNECT answered
 *     with a 2xx (what follows it is the tunnel's: request/http1.h)
 *   - requests begun == llhttp messages begun (before any llhttp error)
 *   - each request's line == method + " " + path up to '?' (64 bytes)
 *   - each request's trace id == the reference rule's
 * Also: blame's result does not depend on how the bytes were cut (mode 2);
 * and with the end of each call not seen (byte 0's top 3 bits: from which
 * fraction of the call's last buffer), it is the same when all of those bytes
 * are body, and given up when one is not.
 */
#include "shim.h"
#include <stdbool.h>
#include "llhttp.h"

#define MAXREQ 4096

struct result {
	int gave_up;
	int gave_up_at; /* stream offset of the call where blame gave up */
	int h2_taken;	/* given up as HTTP/2 took the connection */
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

/*
 * A run with `vec` set gives each call as an iovec of buffers of that many
 * bytes (call_iovecs: the first as segments, the others fetched as the
 * parser gets to them, the way a writev of more buffers than segments is
 * read).
 */
#define MAXVEC 8192
static struct iovec VEC[MAXVEC];
static int vec;

/* The run: its stream, what it found, and the requests begun so far (kept or left out). */
static const u8 *stream;
static struct result *cur;
/* Aborted: only those behind a CONNECT answered 2xx, whose bytes are the tunnel's. */
static u32 nstarted, nended, naborted;
static u64 seq_of[MAXREQ + 1];

static u32 begun(void)
{
	return nstarted + shim_bumps[REQ_QUEUE_FULL];
}

/* The parser's steps on the request side: which bytes it passed as body, where requests begin. */
static void seen(void *fn, void *ctx, int when)
{
	static u8 st;
	static u32 si, nstart;
	static u64 so, base;
	struct http_run *x;

	if (fn != (void *)http_step || when == SHIM_LOOP_DONE)
		return;
	x = *(struct http_run **)ctx;
	if (x->is_resp)
		return;
	if (when == SHIM_STEP_BEFORE) {
		st = x->h.st;
		si = x->si;
		so = x->so;
		nstart = x->nstart;
		base = si < x->nseg && si < HTTP_SEGS ? x->seg_base[si] : 0;
		return;
	}
	if (!base)
		return;
	if (rec && body_state(st) && x->si == si)
		for (u64 k = so; k < x->so; k++) {
			size_t off = base + k - (u64)(uintptr_t)stream;

			if (off < MAXLEN)
				in_body[off] = 1;
		}
	if (x->nstart != nstart) {
		u32 seq = begun() + x->nstart - 1;

		if (seq < MAXREQ)
			cur->start_off[seq] = base + so - (u64)(uintptr_t)stream;
	}
}

static void h2_shim_opened(u32 sid)
{
	(void)sid;
}

static long h2_shim_output(struct h2_headers_event *e, u64 size)
{
	(void)e;
	(void)size;
	return 0;
}

static void shim_started(u64 id)
{
	if (id <= MAXREQ)
		seq_of[id] = begun();
	nstarted++;
}

static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags)
{
	u64 seq = id <= MAXREQ ? seq_of[id] : MAXREQ;

	(void)status;
	if (flags)
		abort();
	nended++;
	if (seq >= MAXREQ)
		return;
	if (req->line_len) {
		memcpy(cur->line[seq], req->line, REQ_LINE_LEN);
		cur->line[seq][req->line_len < REQ_LINE_LEN ? req->line_len : REQ_LINE_LEN] = 0;
		cur->has_line[seq] = 1;
	}
	if (req->flags & REQ_F_TRACE) {
		memcpy(cur->trace[seq], req->trace, 16);
		cur->has_trace[seq] = 1;
	}
}

static void shim_aborted(u64 id)
{
	(void)id;
	naborted++;
}

static struct conn conn;
static struct carrier carrier;
static u64 now;

static void call(bool rx, struct call_data *d)
{
	shim_scratch_dirty();
	on_client_data(&conn, conn.ref.sk, &carrier, rx, d, ++now);
}

/* Answer `n` more requests: a write of as many responses with no body. */
static void answer(u32 n)
{
	static const char one[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
	static char buf[16 * (sizeof(one) - 1)];

	while (n) {
		u32 k = n < 16 ? n : 16;
		struct call_data d = {};

		for (u32 i = 0; i < k; i++)
			memcpy(buf + i * (sizeof(one) - 1), one, sizeof(one) - 1);
		d.nseg = 1;
		d.base[0] = (u64)(uintptr_t)buf;
		d.len[0] = d.total = k * (sizeof(one) - 1);
		call(false, &d);
		n -= k;
	}
}

/*
 * One call of the stream's bytes [p, end), cut into buffers at `segcuts`
 * (fractions of 256): as an iovec array (call_iovecs), or, with `hole`, as
 * given buffers the end of which is not seen.
 */
static void put_call(struct call_data *d, const u8 *data, size_t p, size_t end, const int *segcuts,
		     int nseg_cuts)
{
	static struct iovec iov[HTTP_SEGS];
	size_t clen = end - p, pos = p;
	int ns = 0;

	memset(d, 0, sizeof(*d));
	if (vec) {
		size_t k = 0;

		for (size_t off = 0; off < clen; off += vec) {
			VEC[k].iov_base = (void *)(data + p + off);
			VEC[k].iov_len = clen - off < (size_t)vec ? clen - off : (size_t)vec;
			k++;
		}
		call_iovecs(d, (u64)(uintptr_t)VEC, k, clen);
		d->total = clen;
		return;
	}
	for (int s = 0; s < nseg_cuts && ns < HTTP_SEGS - 1; s++) {
		size_t q = pos + (clen ? (size_t)segcuts[s] * clen / 256 : 0);

		if (q < p)
			q = p;
		iov[ns].iov_base = (void *)(data + p);
		iov[ns].iov_len = q - p;
		ns++;
		p = q;
	}
	iov[ns].iov_base = (void *)(data + p);
	iov[ns].iov_len = end - p;
	ns++;
	if (!hole) {
		call_iovecs(d, (u64)(uintptr_t)iov, ns, clen);
		d->total = clen;
		return;
	}
	/* Given buffers, the end of the last from `hole` on not seen (no address). */
	for (int i = 0; i < ns; i++) {
		d->base[i] = (u64)(uintptr_t)iov[i].iov_base;
		d->len[i] = iov[i].iov_len;
	}
	d->nseg = ns;
	d->total = clen;
	{
		u32 last = ns - 1;
		u64 keep = d->len[last] * hole / 256;
		size_t from = end - (d->len[last] - keep);

		if (from == end || (!keep && !last))
			return; /* nothing left out, or the first buffer, which is always seen */
		if (keep && last + 1 < HTTP_SEGS) {
			d->base[last + 1] = 0;
			d->len[last + 1] = d->len[last] - keep;
			d->len[last] = keep;
			d->nseg++;
		} else {
			from = end - d->len[last];
			d->base[last] = 0;
		}
		for (size_t i = from; i < end && i < MAXLEN; i++)
			hole_bad |= !in_body[i];
	}
}

static void blame_run(const u8 *data, size_t len, const size_t *cuts, int ncuts, const int *segcuts,
		      int nseg_cuts, struct result *r)
{
	size_t pos = 0;
	u32 answered = 0;

	memset(r, 0, sizeof(*r));
	stream = data;
	cur = r;
	nstarted = 0;
	nended = 0;
	naborted = 0;
	memset(&conn, 0, sizeof(conn));
	/* A connection followed from its accept (conn_new). */
	conn_begin(&conn, CONN_CLIENT, true);
	conn.ref.sk = 0x1000;
	conn.ref.id = 1;
	memset(&carrier, 0, sizeof(carrier));
	shim_reset();
	shim_loop_seen = seen;
	for (int c = 0; c <= ncuts; c++) {
		size_t end = c < ncuts ? cuts[c] : len;
		struct call_data d;
		u8 was, missed;

		if (end < pos)
			continue;
		put_call(&d, data, pos, end, segcuts, nseg_cuts);
		was = conn.proto;
		missed = conn.h2rx.missed;
		call(true, &d);
		/*
		 * Nothing missed before this call: HTTP/2 takes it only by the
		 * preface it begins with, or one behind a PROXY version 2 header.
		 */
		if (was != PROTO_HTTP2 && conn.proto == PROTO_HTTP2 && !missed &&
		    !(end - pos >= 4 && !memcmp(data + pos, "PRI ", 4)) &&
		    !(end - pos >= 13 && !memcmp(data + pos, "\r\n\r\n\0\r\nQUIT\n", 12) &&
		      data[pos + 12] >> 4 == 2)) {
			fprintf(stderr, "MISMATCH h2-without-a-preface at %zu\n", pos);
			abort();
		}
		/* A connection HTTP/1 has is never HTTP/2's after (on_client_data). */
		if (was == PROTO_HTTP1 && conn.proto != PROTO_HTTP1) {
			fprintf(stderr, "MISMATCH http1-taken-by-h2 at %zu\n", pos);
			abort();
		}
		if (getenv("H1_DEBUG")) {
			fprintf(stderr, "call %zu..%zu rec %d hole %d vec %d:", pos, end, rec, hole,
				vec);
			for (u32 i = 0; i < d.nseg && i < HTTP_SEGS; i++)
				fprintf(stderr, " [%s%llu]", d.base[i] ? "" : "unseen ",
					(unsigned long long)d.len[i]);
			fprintf(stderr, " -> st %u desync %u begun %u\n", conn.rx.st,
				shim_bumps[REQ_PARSE_DESYNC], begun());
		}
		/*
		 * Lost, or taken for HTTP/2: before the first request has begun,
		 * a call that is the preface, or frames end to end, gets HTTP/2
		 * in step (request/http2.h: h2_sync); one begun inside a PROXY
		 * header never does. Not one of blame's requests is seen after.
		 */
		if (shim_bumps[REQ_PARSE_DESYNC] || conn.proto == PROTO_HTTP2) {
			if (conn.proto == PROTO_HTTP2 && getenv("H1_H2_TAKEN"))
				abort();
			r->gave_up = 1;
			r->gave_up_at = (int)pos;
			r->h2_taken = conn.proto == PROTO_HTTP2;
			break;
		}
		/* All but the last begun: its headers may still come. */
		if (begun() > answered + 1) {
			answer(begun() - 1 - answered);
			answered = begun() - 1;
		}
		pos = end;
	}
	if (!r->gave_up) {
		answer(begun() - answered);
		/* Every request answered: each one blame started is over. */
		if (naborted && !shim_bumps[REQ_UPGRADED]) {
			fprintf(stderr, "MISMATCH aborted-without-a-tunnel (%u)\n", naborted);
			abort();
		}
		if (nended + naborted != nstarted) {
			fprintf(stderr, "MISMATCH not-ended (%u of %u)\n",
				nstarted - nended - naborted, nstarted);
			abort();
		}
	}
	/* The answers are blame's own to read: they are never lost. */
	if (!r->gave_up && shim_bumps[REQ_PARSE_DESYNC])
		abort();
	shim_loop_seen = NULL;
	r->nreq = begun() < MAXREQ ? begun() : MAXREQ;
	/*
	 * Behind a CONNECT answered with a 2xx, the bytes are the tunnel's: the
	 * requests are those ended, up to it. How many were begun behind it
	 * depends on the reads the answer came between.
	 */
	if (!r->gave_up && shim_bumps[REQ_UPGRADED])
		r->nreq = nended;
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
		/*
		 * Whether HTTP/2 can take the connection (before the first
		 * request) depends on how the call is given: of buffers given
		 * one by one, h2_sync reads only the first.
		 */
		if (V.gave_up && !V.h2_taken)
			report("vectored-given-up", 0, data, len);
		if (!V.gave_up && V.nreq != B.nreq)
			report("vectored-count", 0, data, len);
		for (int i = 0; !V.gave_up && i < B.nreq && i < REQ_QUEUE; i++) {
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
