/*
 * blame's kernel side of HTTP/1 on one client connection, as it is: every
 * call goes to on_client_data() of src/bpf/request/http2.h, which tries
 * HTTP/2 (h2_call) and hands the rest to on_client_read() and
 * on_client_write() of src/bpf/request/http1.h (shim.h has the rest of the
 * kernel's world). What the connection carries is made here, from the
 * input, so what each request was is known:
 *
 *   exchanges of a request (method, path, a query, a trace id, a body by
 *   length or in chunks, Expect: 100-continue) and its response (interim
 *   ones first, a status, a body by length, in chunks, none, or to the
 *   close for the last; a HEAD's has none; a 101 for the last, to WebSocket
 *   or to HTTP/2 (h2c), or a 2xx to a CONNECT (a tunnel), after which both
 *   sides carry other bytes; a CONNECT answered otherwise), a PROXY
 *   header (v1 or v2) first, blank lines between;
 *
 * cut into calls, the server reading the requests and writing the answers in
 * order (it answers only what it has read; the client sends a body only after
 * its 100 Continue, and the next request only once this one is answered,
 * unless it pipelines), each call read or written whole, by a vector of
 * buffers or, for a body's bytes, unseen (sendfile).
 *
 * Checked on every request blame ends: it is the one whose response's last
 * byte the call wrote, its line (method and path, the query left out, at
 * most REQ_LINE_LEN bytes), its status and its trace id are that exchange's,
 * it is ended once, and requests end in the order they began (on a
 * connection joined in the middle of a pipelining client's, only the last
 * two: see shim_ended). On a
 * connection followed from its first byte (not one joined in the middle,
 * whose first calls are not seen): nothing is lost or given up, every
 * request begins once, and every one answered ends; one whose response runs
 * to the close does not (it ends at the close), and nothing begins after a
 * 101. Except those blame leaves out, more requests waiting for answers
 * than it keeps (REQ_QUEUE; worked out here as it should do it): they are
 * not begun, and a HEAD left out loses the connection, after which only the
 * first checks hold.
 */
#include "shim.h"
#include <stdarg.h>

#define MAXEX 48
#define MAXS 8192
#define MAXCALL 4096
#define MAXVEC 64

static const u8 *in_p;
static size_t in_n;

static u32 take(void)
{
	if (!in_n)
		return 0;
	in_n--;
	return *in_p++;
}

static bool in_left(void)
{
	return in_n != 0;
}

/* One exchange, where its bytes are in the two streams. */
struct ex {
	char line[REQ_LINE_LEN];
	u32 line_len;
	bool line_trunc;
	bool trace;
	u8 trace_id[16];
	u16 status;
	/* Its request: [rs, re), the head ending at rh. */
	size_t rs, rh, re;
	/* Its response: from ts, its 100 Continue ending at tc, its last byte before te. */
	size_t ts, tc, te;
	bool eof, upgrade, h2c;
	/* How often blame ended it. */
	int ended;
};

static struct ex EX[MAXEX];
static int nex;
/* Which the kernel side should leave out, and whether a HEAD is among them (queue_model). */
static bool left_out[MAXEX], head_left_out;
static u8 RX[MAXS], TX[MAXS];
static size_t rxn, txn;
/* The response stream's byte is a body's. */
static bool tx_body[MAXS];

static bool put(u8 *s, size_t *n, const char *b, size_t len)
{
	if (*n + len > MAXS)
		return false;
	memcpy(s + *n, b, len);
	*n += len;
	return true;
}

static bool putf(u8 *s, size_t *n, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static bool putf(u8 *s, size_t *n, const char *fmt, ...)
{
	char b[512];
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(b, sizeof(b), fmt, ap);
	va_end(ap);
	return len >= 0 && (size_t)len < sizeof(b) && put(s, n, b, len);
}

/*
 * Bodies, and what follows a 101, made of bytes that look like HTTP: on a
 * connection followed from its first byte, which knows where they are. One
 * joined in the middle gets in step again at a call that begins like a
 * message (proto/http1.h: http_parse), which such bytes can be.
 */
static bool lookalike;

static const char *const METHODS[] = { "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH" };
static const u16 STATUS[] = { 200, 201, 202, 204, 301, 304, 404, 500 };

/* A body of `len` bytes, by length (chunked 0) or in chunks. */
static bool put_body(u8 *s, size_t *n, size_t len, bool chunked, bool *mark)
{
	size_t at = 0;

	while (chunked && at < len) {
		size_t k = 1 + take() * 4;

		if (k > len - at)
			k = len - at;
		if (!putf(s, n, take() & 1 ? "%zx;ext=1\r\n" : "%zX\r\n", k))
			return false;
		for (size_t i = 0; i < k; i++) {
			if (mark && *n + i < MAXS)
				mark[*n + i] = true;
		}
		if (*n + k > MAXS)
			return false;
		memset(s + *n, 'a' + (at & 15), k);
		*n += k;
		at += k;
		if (!put(s, n, "\r\n", 2))
			return false;
	}
	if (chunked)
		return take() & 1 ? put(s, n, "0\r\nX-Trailer: 1\r\n\r\n", 19) :
				    put(s, n, "0\r\n\r\n", 5);
	if (*n + len > MAXS)
		return false;
	for (size_t i = 0; i < len; i++) {
		s[*n + i] = (lookalike ? "HTTP/1.1 200 GET /\r\n" :
					 "abcdefghijklmnopqrst")[(*n + i) % 20];
		if (mark)
			mark[*n + i] = true;
	}
	*n += len;
	return true;
}

static const char HEX[] = "0123456789abcdef";

/* The exchanges, from the input; false when the streams are full. */
static bool make_one(int j)
{
	struct ex *e = &EX[j];
	u32 a = take(), b = take(), c = take(), d = take(), f = take();
	const char *m = METHODS[a % 7];
	bool head = !strcmp(m, "HEAD");
	/*
	 * A CONNECT: with a 2xx, a tunnel from the end of its answer's head on
	 * (as after a 101, the last exchange); with another status, an answer
	 * as any.
	 */
	bool connect = (f & 4) && !head;
	/* The last exchange: one that switches protocols, or whose answer runs to the close. */
	bool upgrade = (a & 0x80) && (f & 0x80) && !head;
	/* To HTTP/2 (h2c), which blame does not follow: the frames after it are not its. */
	bool h2c = upgrade && !connect && (d & 0x80);
	size_t req_body = (c >> 4) & 3 ? 1 + take() * ((c >> 6) + 1) : 0;
	bool req_chunked = req_body && (c & 0x40);
	bool expect = req_body && (d & 1);
	char path[160];
	size_t plen;
	u32 nfill = b & 0x3f;

	memset(e, 0, sizeof(*e));
	if (connect) {
		m = "CONNECT";
		req_body = 0;
		req_chunked = expect = false;
	}
	/* Unique in the line's first bytes, so a line says whose it is. */
	plen = snprintf(path, sizeof(path), connect ? "e%02d.x:443" : "/e%02d", j);
	if (b & 0x40)
		nfill += 48;
	for (u32 i = 0; i < nfill && plen < sizeof(path) - 1; i++)
		path[plen++] = "abcdefgh/"[(i + a) % 9];
	path[plen] = 0;
	{
		char full[sizeof(path) + 16];

		e->line_len = snprintf(full, sizeof(full), "%s %s", m, path);
		e->line_trunc = e->line_len > REQ_LINE_LEN;
		if (e->line_trunc)
			e->line_len = REQ_LINE_LEN;
		memcpy(e->line, full, e->line_len);
	}
	/* Blank lines between messages are passed over. */
	if (j && (a & 0x40) && !put(RX, &rxn, "\r\n", 2))
		return false;
	e->rs = rxn;
	if (!putf(RX, &rxn, "%s %s%s HTTP/1.1\r\nHost: x\r\n", m, path,
		  b & 0x80 && !connect ? "?q=1&GET%20/=x" : ""))
		return false;
	for (u32 i = 0; i < (c & 3); i++)
		if (!putf(RX, &rxn, "X-Fill-%u: %.*s\r\n", i, (int)(take() % 100),
			  "0123456789012345678901234567890123456789012345678901234567890123456789"
			  "0123456789012345678901234567890"))
			return false;
	if (c & 4) {
		char v[56];
		int nz = 0;

		/* traceparent: version, a trace id of 16 bytes, a parent, flags. */
		for (int i = 0; i < 16; i++) {
			e->trace_id[i] = (f & 8) ? 0 : take();
			nz |= e->trace_id[i];
		}
		e->trace = nz;
		memcpy(v, "00-", 3);
		for (int i = 0; i < 16; i++) {
			v[3 + 2 * i] = HEX[e->trace_id[i] >> 4];
			v[4 + 2 * i] = HEX[e->trace_id[i] & 15];
		}
		memcpy(v + 35, "-00f067aa0ba902b7-01", 21);
		if (!putf(RX, &rxn, "%s: %s\r\n", c & 8 ? "TraceParent" : "traceparent", v))
			return false;
	}
	if (upgrade && !connect &&
	    !(h2c ? putf(RX, &rxn,
			 "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n"
			 "Connection: Upgrade, HTTP2-Settings\r\n") :
		    put(RX, &rxn, "Upgrade: websocket\r\nConnection: Upgrade\r\n", 41)))
		return false;
	if (req_body && !(req_chunked ? putf(RX, &rxn, "Transfer-Encoding: chunked\r\n") :
					putf(RX, &rxn, "Content-Length: %zu\r\n", req_body)))
		return false;
	if (expect && !putf(RX, &rxn, "Expect: 100-continue\r\n"))
		return false;
	if (!put(RX, &rxn, "\r\n", 2))
		return false;
	e->rh = rxn;
	if (req_body && !put_body(RX, &rxn, req_body, req_chunked, NULL))
		return false;
	e->re = rxn;

	e->ts = txn;
	if (expect && !putf(TX, &txn, "HTTP/1.1 100 Continue\r\n\r\n"))
		return false;
	e->tc = txn;
	if ((d & 2) && !putf(TX, &txn, "HTTP/1.1 103 Early Hints\r\nLink: </s>\r\n\r\n"))
		return false;
	if (upgrade && connect) {
		e->upgrade = true;
		e->status = 200;
		if (!putf(TX, &txn, "HTTP/1.1 200 Connection established\r\n\r\n"))
			return false;
		e->te = txn;
		/* The tunnel's: TLS records, or what looks like HTTP. */
		if (lookalike) {
			put(TX, &txn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 38);
			put(RX, &rxn, "GET /e99 HTTP/1.1\r\n\r\n", 21);
		} else {
			put(RX, &rxn, "\x16\x03\x01\x00\x05hello", 10);
			put(TX, &txn, "\x16\x03\x03\x00\x05hello", 10);
		}
		return true;
	}
	if (upgrade) {
		e->upgrade = true;
		e->h2c = h2c;
		e->status = 101;
		if (!putf(TX, &txn,
			  "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\n"
			  "Connection: Upgrade\r\n\r\n",
			  h2c ? "h2c" : "websocket"))
			return false;
		e->te = txn;
		/* Not HTTP any more: what looks like it is not. */
		if (h2c) {
			/* The server's SETTINGS and its answer to stream 1; the client's preface, SETTINGS and a stream 3. */
			static const u8 stx[] = {
				0, 0, 0, 4,    0, 0, 0, 0, 0, 0, 0, 1, 1, 4,   0,
				0, 0, 1, 0x88, 0, 0, 2, 0, 1, 0, 0, 0, 1, 'o', 'k'
			};
			static const u8 srx[] = { 'P',	'R',  'I',  ' ',  '*',	' ',  'H',  'T',
						  'T',	'P',  '/',  '2',  '.',	'0',  '\r', '\n',
						  '\r', '\n', 'S',  'M',  '\r', '\n', '\r', '\n',
						  0,	0,    0,    4,	  0,	0,    0,    0,
						  0,	0,    0,    5,	  1,	5,    0,    0,
						  0,	3,    0x82, 0x86, 0x84, 0x41, 0x80 };

			put(TX, &txn, (const char *)stx, sizeof(stx));
			put(RX, &rxn, (const char *)srx, sizeof(srx));
		} else if (lookalike) {
			put(TX, &txn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 38);
			put(RX, &rxn, "GET /e99 HTTP/1.1\r\n\r\n", 21);
		} else {
			put(TX, &txn, "\x81\x05hello", 7);
			put(RX, &rxn,
			    "\x81\x85"
			    "abcd\x09\x07\x0f\x08\x0e",
			    11);
		}
		return true;
	}
	e->status = STATUS[(d >> 2) & 7];
	/* A CONNECT not answered with a 2xx: no tunnel. */
	if (connect && e->status < 300)
		e->status = 407;
	{
		/* 0: by length, 1: in chunks, 2: none, 3: to the close (then the last). */
		u32 kind = (d >> 5) & 3;
		size_t len = take() * ((f & 3) + 1);
		bool none = e->status == 204 || e->status == 304;

		if (kind == 3 && !(f & 0x40))
			kind = 0;
		if (!putf(TX, &txn, "HTTP/1.1 %u R\r\nServer: s\r\n", e->status))
			return false;
		if (!none && (kind == 0 || kind == 2) &&
		    !putf(TX, &txn, "Content-Length: %zu\r\n", kind == 2 ? 0 : len))
			return false;
		if (!none && kind == 1 && !putf(TX, &txn, "Transfer-Encoding: chunked\r\n"))
			return false;
		if (!put(TX, &txn, "\r\n", 2))
			return false;
		/* A HEAD's response has no body, whatever its head says. */
		if (!head && !none && kind != 2 && !put_body(TX, &txn, len, kind == 1, tx_body))
			return false;
		e->eof = kind == 3 && !head && !none;
	}
	e->te = txn;
	return true;
}

/* The calls: which side, which bytes, and how they are handed over. */
enum { BY_BUF, BY_VEC, BY_SENDFILE };
struct call {
	bool rx;
	size_t from, to;
	u8 by, nvec;
	u8 vec[MAXVEC];
};
static struct call CALLS[MAXCALL];
static int ncall;

/* How far the server can have written once it has read `rpos`. */
static size_t tx_limit(size_t rpos)
{
	for (int j = 0; j < nex; j++) {
		if (rpos < EX[j].rh)
			return EX[j].ts;
		if (rpos < EX[j].re)
			return EX[j].tc;
	}
	return txn;
}

/*
 * How far the client can have sent once the server has written `tpos`: a
 * body only after its 100 Continue, and with `pipelined` not set, a request
 * only once the one before is answered (after a 101, nothing in HTTP).
 */
static bool pipelined;

static size_t rx_limit(size_t tpos)
{
	for (int j = 0; j < nex; j++) {
		if (EX[j].tc > EX[j].ts && tpos < EX[j].tc)
			return EX[j].rh;
		if ((!pipelined || EX[j].upgrade) && tpos < EX[j].te)
			return EX[j].re;
	}
	return rxn;
}

static void make_calls(void)
{
	size_t rpos = 0, tpos = 0;

	ncall = 0;
	while ((rpos < rxn || tpos < txn) && ncall < MAXCALL) {
		struct call *k = &CALLS[ncall];
		u32 op = take();
		size_t tl = tx_limit(rpos), rl = rx_limit(tpos), room, n;

		k->rx = !((op & 1) && tpos < tl) && rpos < rl;
		if (!k->rx && tpos >= tl)
			break; /* cannot happen: the server can always read or write */
		k->from = k->rx ? rpos : tpos;
		room = (k->rx ? rl : tl) - k->from;
		n = !in_left() || (op & 0x80) ? room : 1 + (take() << ((op >> 4) & 3));
		k->to = k->from + (n < room ? n : room);
		k->by = (op >> 2) & 3;
		if (k->by == BY_SENDFILE) {
			for (size_t i = k->from; i < k->to; i++)
				if (k->rx || !tx_body[i])
					k->by = BY_BUF;
		} else if (k->by == 3) {
			k->by = BY_VEC;
		}
		k->nvec = 0;
		if (k->by == BY_VEC) {
			size_t left = k->to - k->from;

			while (left && k->nvec < MAXVEC) {
				/* Some empty, the last one longer than what is left. */
				size_t l = take() % 24;

				k->vec[k->nvec++] = l;
				left -= l < left ? l : left;
			}
			if (left)
				k->vec[k->nvec - 1] = 255;
		}
		if (k->rx)
			rpos = k->to;
		else
			tpos = k->to;
		ncall++;
	}
}

/* ---------- what the kernel side does with them ---------- */

static int cur_call;
static bool followed;
static int nstarted;
static u64 last_ended_id;
static int last_ended_ex = -1;

/* H1CONN_DEBUG: every call and what came of it, to stderr. */
static bool debug;

static void fail(const char *what, int j)
{
	fprintf(stderr, "MISMATCH %s: exchange %d, call %d (%s %zu..%zu), followed %d\n", what, j,
		cur_call, CALLS[cur_call].rx ? "read" : "write", CALLS[cur_call].from,
		CALLS[cur_call].to, followed);
	for (int i = 0; i < nex; i++)
		fprintf(stderr, "  ex %d: [%.*s] %u rx %zu..%zu..%zu tx %zu..%zu%s%s\n", i,
			(int)EX[i].line_len, EX[i].line, EX[i].status, EX[i].rs, EX[i].rh, EX[i].re,
			EX[i].ts, EX[i].te, EX[i].eof ? " eof" : "", EX[i].upgrade ? " 101" : "");
	if (debug)
		for (int i = 0; i < nex; i++) {
			fprintf(stderr, "  ex %d's response: \"", i);
			for (size_t b = EX[i].ts; b < EX[i].te && b < EX[i].ts + 200; b++)
				fprintf(stderr, TX[b] >= 32 && TX[b] < 127 ? "%c" : "\\x%02x",
					TX[b]);
			fprintf(stderr, "\"\n");
		}
	abort();
}

/*
 * HTTP/2 after an h2c 101, on a connection joined in the middle, which
 * did not see the 101: the frames are HTTP/2's, and taken for them.
 */
static bool h2_after_h2c(void)
{
	const struct call *k = &CALLS[cur_call];

	return !followed && nex && EX[nex - 1].h2c &&
	       k->to > (k->rx ? EX[nex - 1].re : EX[nex - 1].te);
}

static void h2_shim_opened(u32 sid)
{
	(void)sid;
	if (!h2_after_h2c())
		fail("an HTTP/2 stream", -1);
}

static long h2_shim_output(struct h2_headers_event *e, u64 size)
{
	(void)e;
	(void)size;
	if (!h2_after_h2c())
		fail("an HTTP/2 header block", -1);
	return 0;
}

static void shim_started(u64 id)
{
	if (debug)
		fprintf(stderr, "    begun %llu\n", (unsigned long long)id);
	if (!CALLS[cur_call].rx)
		fail("begun by a write", -1);
	nstarted++;
}

static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags)
{
	const struct call *k = &CALLS[cur_call];
	struct ex *e = NULL;
	int j;

	if (debug)
		fprintf(stderr, "    ended %llu [%.*s] %u\n", (unsigned long long)id,
			(int)req->line_len, req->line, status);
	if (k->rx)
		fail("ended by a read", -1);
	if (id <= last_ended_id)
		fail("ended out of order", -1);
	last_ended_id = id;
	/*
	 * Joined while the client pipelines, a response may still be owed to a
	 * request not seen whole when blame gets in step again, and is taken for
	 * the next one's (request/http1.h: conn_lose): not checked.
	 */
	if (!followed && pipelined)
		return;
	/*
	 * Followed, and lost (a HEAD left out of a full queue): from then on as
	 * if joined, with the client pipelining and bodies that look like HTTP.
	 */
	if (followed && shim_bumps[REQ_PARSE_DESYNC])
		return;
	for (j = 0; j < nex; j++)
		if (req->line_len == EX[j].line_len &&
		    !memcmp(req->line, EX[j].line, EX[j].line_len)) {
			e = &EX[j];
			break;
		}
	if (!e)
		fail("ended, with a line no request had", -1);
	if (k->from >= e->te || k->to < e->te)
		fail("ended by a call that did not write its response's last byte", j);
	if (e->eof)
		fail("ended before the close, its response running to it", j);
	if (e->ended++)
		fail("ended twice", j);
	if (status != e->status || flags)
		fail("ended with another status", j);
	if (!!(req->flags & REQ_F_LINE_TRUNCATED) != e->line_trunc)
		fail("line truncated or not", j);
	if (!!(req->flags & REQ_F_TRACE) != e->trace ||
	    (e->trace && memcmp(req->trace, e->trace_id, 16)))
		fail("trace id", j);
	if (j <= last_ended_ex)
		fail("ended out of order", j);
	last_ended_ex = j;
}

static void shim_aborted(u64 id)
{
	(void)id;
	/* A HEAD left out of a full queue: where the responses end is not known any more. */
	if (followed && !head_left_out)
		fail("given up", -1);
}

/*
 * Which requests the kernel side should leave out (http_queue_starts): one
 * begun (its fourth byte read) while REQ_QUEUE are waiting for answers, or
 * while one left out is still waiting; an answer is a queued request's if
 * any is waiting, else a left-out one's (http_answered). Of the call `k`,
 * how many it left out; a HEAD among them is noted (the connection is lost).
 */
static int model_queued, model_skip, model_begun, model_answered;

static void queue_model_reset(void)
{
	memset(left_out, 0, sizeof(left_out));
	head_left_out = false;
	model_queued = model_skip = model_begun = model_answered = 0;
}

static int queue_model(const struct call *k)
{
	int left = 0;

	while (k->rx && model_begun < nex && EX[model_begun].rs + 3 < k->to) {
		struct ex *e = &EX[model_begun++];

		if (model_skip || model_queued >= REQ_QUEUE) {
			left_out[e - EX] = true;
			/* Where the answer to a HEAD or a CONNECT ends is not known without it. */
			head_left_out |=
				!memcmp(e->line, "HEAD ", 5) || !memcmp(e->line, "CONNECT ", 8);
			model_skip++;
			left++;
		} else {
			model_queued++;
		}
	}
	while (!k->rx && model_answered < nex && !EX[model_answered].eof &&
	       EX[model_answered].te <= k->to) {
		model_answered++;
		if (model_queued)
			model_queued--;
		else
			model_skip--;
	}
	return left;
}

static void run_call(struct conn *c, struct carrier *cr, const struct call *k)
{
	static struct iovec iov[MAXVEC];
	const u8 *s = (k->rx ? RX : TX) + k->from;
	size_t n = k->to - k->from;
	struct call_data d = {};

	if (k->by == BY_VEC) {
		size_t at = 0;

		for (int i = 0; i < k->nvec; i++) {
			iov[i].iov_base = (void *)(s + at);
			iov[i].iov_len = k->vec[i] == 255 ? n - at : k->vec[i];
			at += iov[i].iov_len < n - at ? iov[i].iov_len : n - at;
		}
		call_iovecs(&d, (u64)(uintptr_t)iov, k->nvec, n);
	} else {
		d.nseg = 1;
		d.base[0] = k->by == BY_SENDFILE ? 0 : (u64)(uintptr_t)s;
		d.len[0] = n;
	}
	d.total = n;
	if (debug) {
		fprintf(stderr, "call %d %s %zu..%zu by %d: \"", cur_call, k->rx ? "read" : "write",
			k->from, k->to, k->by);
		for (size_t i = 0; i < n && i < 120; i++)
			fprintf(stderr, s[i] >= 32 && s[i] < 127 ? "%c" : "\\x%02x", s[i]);
		fprintf(stderr, "%s\"\n", n > 120 ? "..." : "");
	}
	shim_scratch_dirty();
	on_client_data(c, c->ref.sk, cr, k->rx, &d, 1000 + cur_call);
}

int LLVMFuzzerTestOneInput(const u8 *in, size_t n)
{
	static struct conn conn;
	static struct carrier cr;
	struct conn *c = &conn;
	int join = 0;
	u32 mode;

	in_p = in;
	in_n = n;
	debug = getenv("H1CONN_DEBUG");
	mode = take();
	pipelined = mode & 4;
	lookalike = !(mode & 2);
	nex = 0;
	rxn = txn = 0;
	memset(tx_body, 0, sizeof(tx_body));
	if ((mode & 9) == 1) {
		/* PROXY v1: over TCP4, TCP6, UNKNOWN; the longest a line can be (107 bytes with its CRLF). */
		static const char *const v1[] = {
			"PROXY TCP4 10.0.0.1 10.0.0.2 4000 80\r\n",
			"PROXY TCP6 ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n",
			"PROXY UNKNOWN\r\n",
			"PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff "
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n",
		};
		const char *l = v1[(mode >> 4) & 3];

		if (!put(RX, &rxn, l, strlen(l)))
			return 0;
	}
	if ((mode & 9) == 9) {
		/* PROXY v2: its signature, PROXY over TCP4, the addresses and TLVs to its length. */
		u8 v2[16 + 12 + 7 * 7 + 280] = { '\r', '\n', '\r', '\n', 0,    '\r', '\n',
						 'Q',  'U',  'I',  'T',	 '\n', 0x21, 0x11 };
		/* 7 bytes of TLVs a step; the last step, past 255 bytes in all. */
		u32 tlv = ((mode >> 4) & 7) == 7 ? 7 * 7 + 280 : 7 * ((mode >> 4) & 7),
		    len = 12 + tlv;

		v2[14] = len >> 8;
		v2[15] = len & 0xff;
		memset(v2 + 16, 10, 12);
		for (u32 i = 0; i < tlv; i += 7) {
			/* PP2_TYPE_NOOP of 4 bytes, which may be NUL or CR LF. */
			v2[28 + i] = 4;
			v2[29 + i] = 0;
			v2[30 + i] = 4;
			memcpy(v2 + 31 + i, i & 1 ? "\r\n\r\n" : "\0\0\0\0", 4);
		}
		if (!put(RX, &rxn, (const char *)v2, 16 + len))
			return 0;
	}
	for (;;) {
		size_t r0 = rxn, t0 = txn;

		if (nex == MAXEX || !make_one(nex)) {
			/* Not all of it fits: none of it is sent. */
			rxn = r0;
			txn = t0;
			break;
		}
		nex++;
		if (EX[nex - 1].upgrade || EX[nex - 1].eof || !in_left())
			break;
	}
	if (!nex)
		return 0;
	make_calls();
	if (getenv("H1CONN_DUMP")) {
		FILE *f = fopen(getenv("H1CONN_DUMP"), "w");

		fprintf(f, "%d\n", ncall);
		for (int i = 0; i < ncall; i++)
			fprintf(f, "%d %zu %zu %d\n", CALLS[i].rx, CALLS[i].from, CALLS[i].to,
				CALLS[i].by);
		fwrite(RX, 1, rxn, f);
		fprintf(f, "\n--TX--\n");
		fwrite(TX, 1, txn, f);
		fclose(f);
	}

	/* Joined in the middle: the calls before `join` are not seen. */
	followed = !(mode & 2);
	if (!followed)
		join = ncall ? take() % ncall : 0;
	memset(c, 0, sizeof(*c));
	conn_begin(c, CONN_CLIENT, followed);
	c->ref.sk = 0x1000;
	c->ref.id = 1;
	memset(&cr, 0, sizeof(cr));
	shim_reset();
	nstarted = 0;
	queue_model_reset();
	last_ended_id = 0;
	last_ended_ex = -1;

	for (cur_call = join; cur_call < ncall; cur_call++) {
		const struct call *k = &CALLS[cur_call];
		u32 full = shim_bumps[REQ_QUEUE_FULL];
		int left = followed ? queue_model(k) : 0;

		run_call(c, &cr, k);
		if (debug)
			fprintf(stderr,
				"    rx %u tx %u queued %u..%u skip %u desync %u aborted %u full "
				"%u\n",
				c->rx.st, c->tx.st, c->popped, c->pushed, c->skip,
				shim_bumps[REQ_PARSE_DESYNC], shim_bumps[REQ_ABORTED],
				shim_bumps[REQ_QUEUE_FULL]);
		if (debug && !k->rx && c->proto == PROTO_HTTP1) {
			fprintf(stderr, "    done %u:", shim_http_run.ndone);
			for (u32 i = 0; i < shim_http_run.ndone && i < REQ_QUEUE; i++)
				fprintf(stderr, " %u", shim_http_run.status[i]);
			fprintf(stderr, " head_mask %x\n", shim_http_run.head_mask);
		}
		if (followed && !shim_bumps[REQ_PARSE_DESYNC]) {
			if (shim_bumps[REQ_QUEUE_FULL] - full != (u32)left)
				fail(left ? "not left out, the queue full" :
					    "left out, the queue not full",
				     -1);
		}
	}
	cur_call = ncall - 1;
	if (shim_bumps[REQ_H2_LOST] && !h2_after_h2c())
		fail("taken for HTTP/2", -1);
	/* A HEAD left out loses the connection (http_queue_starts): nothing after it is checked. */
	if (!followed || ncall == MAXCALL || head_left_out)
		return 0;
	if (shim_bumps[REQ_PARSE_DESYNC] || shim_bumps[REQ_RESPONSE_UNMATCHED] ||
	    shim_bumps[REQ_PARSE_RESYNC])
		fail("lost on a connection followed from its first byte", -1);
	if (c->proto != PROTO_HTTP1)
		fail("not taken for HTTP/1", -1);
	{
		int kept = 0;

		for (int j = 0; j < nex; j++)
			kept += !left_out[j];
		if (nstarted != kept)
			fail("begun not once for each request kept", nstarted);
	}
	for (int j = 0; j < nex; j++) {
		if (left_out[j] && EX[j].ended)
			fail("ended, left out", j);
		if (!left_out[j] && (EX[j].eof ? EX[j].ended : !EX[j].ended))
			fail(EX[j].eof ? "ended before the close" : "answered, not ended", j);
	}
	return 0;
}
