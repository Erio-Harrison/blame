/*
 * Fuzz blame's HTTP/1 response side against llhttp: every call goes to the
 * kernel side's on_client_data() (src/bpf/request/http2.h, which hands it to
 * on_client_write() of src/bpf/request/http1.h and the parser of
 * src/bpf/proto/http1.h), as it is (shim.h). Before each write the client
 * has asked as many requests as blame keeps (GET, in a read), so that the
 * responses end them with their statuses; responses past those are counted
 * (no request to answer). Input: byte 0 = call cuts (low 3 bits) and from
 * which fraction of each call its end is not seen (top 5 bits, 0 = all
 * seen), then cut bytes, then the server's byte stream.
 *
 * Checked when blame did not give up: responses finished and their status
 * codes equal llhttp's completed messages (those that end without EOF);
 * and the same whatever the cuts. With the end of each call not seen: the
 * same when all of those bytes are body, given up when one is not.
 */
#include "shim.h"
#include <stdbool.h>
#include "llhttp.h"

#define MAXR 4096
struct result {
	int gave_up;
	int opaque;
	int n;
	u16 status[MAXR];
	/* The status is known: the response ended a request (not one past them). */
	u8 known[MAXR];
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

/*
 * A run with `vec` set gives each call as an iovec of buffers of that many
 * bytes (call_iovecs: the first as segments, the others fetched as the
 * parser gets to them, the way a writev of more buffers than segments is
 * read).
 */
#define MAXVEC 8192
static struct iovec VEC[MAXVEC];
static int vec;

static const u8 *stream;
static struct result *cur;

/* The parser's steps on the response side: which bytes it passed as body. */
static void seen(void *fn, void *ctx, int when)
{
	static u8 st;
	static u32 si;
	static u64 so, base;
	struct http_run *x;

	if (fn != (void *)http_step || when == SHIM_LOOP_DONE || !rec)
		return;
	x = *(struct http_run **)ctx;
	if (!x->is_resp)
		return;
	if (when == SHIM_STEP_BEFORE) {
		st = x->h.st;
		si = x->si;
		so = x->so;
		base = si < x->nseg && si < HTTP_SEGS ? x->seg_base[si] : 0;
		return;
	}
	if (base && body_state(st) && x->si == si)
		for (u64 k = so; k < x->so; k++) {
			size_t off = base + k - (u64)(uintptr_t)stream;

			if (off < MAXLEN)
				in_body[off] = 1;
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
	(void)id;
}

static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags)
{
	(void)id;
	(void)req;
	if (flags)
		abort();
	if (cur->n < MAXR) {
		cur->status[cur->n] = status;
		cur->known[cur->n] = 1;
	}
	cur->n++;
}

static void shim_aborted(u64 id)
{
	(void)id;
}

static struct conn conn;
static struct carrier carrier;
static u64 now;

static void call(bool rx, struct call_data *d)
{
	shim_scratch_dirty();
	on_client_data(&conn, conn.ref.sk, &carrier, rx, d, ++now);
}

/* The client asks again as many requests as blame keeps: a read of GETs. */
static void ask(void)
{
	static const char one[] = "GET / HTTP/1.1\r\n\r\n";
	static char buf[REQ_QUEUE * (sizeof(one) - 1)];
	u32 n = REQ_QUEUE - (conn.pushed - conn.popped);
	struct call_data d = {};

	if (!n || conn.rx.st != HS_START)
		return;
	for (u32 i = 0; i < n; i++)
		memcpy(buf + i * (sizeof(one) - 1), one, sizeof(one) - 1);
	d.nseg = 1;
	d.base[0] = (u64)(uintptr_t)buf;
	d.len[0] = d.total = n * (sizeof(one) - 1);
	call(true, &d);
}

/* One call of the stream's bytes [p, end): one buffer, an iovec array, or its end not seen. */
static void put_call(struct call_data *d, const u8 *data, size_t p, size_t end)
{
	size_t clen = end - p;

	memset(d, 0, sizeof(*d));
	d->total = clen;
	if (vec && clen) {
		size_t k = 0;

		for (size_t off = 0; off < clen; off += vec) {
			VEC[k].iov_base = (void *)(data + p + off);
			VEC[k].iov_len = clen - off < (size_t)vec ? clen - off : (size_t)vec;
			k++;
		}
		call_iovecs(d, (u64)(uintptr_t)VEC, k, clen);
		return;
	}
	d->nseg = 1;
	d->base[0] = (u64)(uintptr_t)(data + p);
	d->len[0] = clen;
	if (hole) {
		u64 keep = clen * hole / 256;

		/* The first buffer is always seen, from its first byte. */
		if (keep < clen && keep) {
			d->len[0] = keep;
			d->base[1] = 0;
			d->len[1] = clen - keep;
			d->nseg = 2;
			for (size_t i = p + keep; i < end && i < MAXLEN; i++)
				hole_bad |= !in_body[i];
		}
	}
}

static void blame_run(const u8 *data, size_t len, const size_t *cuts, int ncuts, struct result *r)
{
	int n_up;
	size_t pos = 0;

	memset(r, 0, sizeof(*r));
	stream = data;
	cur = r;
	memset(&conn, 0, sizeof(conn));
	conn_begin(&conn, CONN_CLIENT, true);
	conn.ref.sk = 0x1000;
	conn.ref.id = 1;
	memset(&carrier, 0, sizeof(carrier));
	shim_reset();
	shim_loop_seen = seen;
	n_up = 0;
	for (int c = 0; c <= ncuts; c++) {
		size_t end = c < ncuts ? cuts[c] : len;
		struct call_data d;
		u8 was;
		u32 past;

		if (end < pos)
			continue;
		if (!r->opaque)
			ask();
		put_call(&d, data, pos, end);
		past = shim_bumps[REQ_RESPONSE_UNMATCHED];
		was = conn.proto;
		call(false, &d);
		/* A connection HTTP/1 has is never HTTP/2's after (on_client_data). */
		if (was == PROTO_HTTP1 && conn.proto != PROTO_HTTP1) {
			fprintf(stderr, "MISMATCH http1-taken-by-h2 at %zu\n", pos);
			abort();
		}
		/* Responses past the requests asked: counted, their statuses not known. */
		r->n += shim_bumps[REQ_RESPONSE_UNMATCHED] - past;
		if (shim_bumps[REQ_PARSE_DESYNC] || conn.proto != PROTO_HTTP1) {
			r->gave_up = 1;
			break;
		}
		if (shim_bumps[REQ_UPGRADED] && !r->opaque) {
			/* The rest is not HTTP: no response ends in it. */
			r->opaque = 1;
			n_up = r->n;
		}
		pos = end;
	}
	shim_loop_seen = NULL;
	if (r->opaque && r->n != n_up) {
		fprintf(stderr, "MISMATCH response-after-upgrade (%d, %d)\n", n_up, r->n);
		abort();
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
			for (int i = 0; i < B.n && i < MAXR; i++)
				if (B.known[i] && U.known[i] && B.status[i] != U.status[i])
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
		for (int i = 0; i < B.n && i < MAXR; i++)
			if (B.known[i] && V.known[i] && B.status[i] != V.status[i])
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
		for (int i = 0; i < B.n && i < MAXR; i++)
			if (B.known[i] && B1.known[i] && B.status[i] != B1.status[i])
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
	for (int i = 0; i < B.n && i < R.n && i < MAXR; i++)
		if (B.known[i] && B.status[i] != R.status[i])
			report("status", i, data, len);
	return 0;
}
