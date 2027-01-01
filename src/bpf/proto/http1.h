/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Where HTTP/1.1 messages start and end, and nothing more.
 *
 * One parser state per direction of a connection, fed the bytes of each read
 * or write call as it returns. Start lines and headers are scanned a byte at
 * a time; bodies are skipped by length. From a request it keeps the method
 * and path, from a response the status code, and from a request's
 * `traceparent` header the trace id (W3C trace context: "00-" then 32 hex
 * digits; anything else is not taken). Anything it cannot follow puts it in
 * HS_UNSYNC, where it waits for a call whose data begins a new message.
 */
#ifndef BLAME_HTTP1_H
#define BLAME_HTTP1_H

#include "iov.h"

/*
 * Segments of one call that are held at a time: three iovecs and "the rest",
 * whose iovecs are fetched one after the other as the parser gets to them.
 */
#define HTTP_SEGS 4
/*
 * Buffers of one rustls write kept (tls/rustls.h); a power of two. hyper
 * hands over up to 64 at a time.
 */
#define RS_CHUNKS 64
/* Bytes fetched from user memory at a time; a power of two. */
#define HTTP_BUF 256
/*
 * Parser steps per call. A step is one scanned byte, one skipped stretch of a
 * body, or up to HTTP_BUF bytes passed over that nothing is read from (a
 * header value that is not looked at, the query string of a request line).
 * A call whose data is not through by then is a desync: that is some 16 KB
 * of header names and chunk sizes, with their values and data not counted.
 */
#define HTTP_STEPS 16384
/* Requests that can await a response on one connection; a power of two. */
#define REQ_QUEUE 16
/* Messages of one call that are acted on; more than that is a desync. */
#define HTTP_BATCH 64

enum http_state {
	HS_START = 0,
	HS_LINE,
	HS_HNAME,
	HS_HVAL,
	HS_HEND,
	HS_CHUNK_SIZE,
	HS_CHUNK_EXT,
	HS_CHUNK_DATA,
	/* The CRLF after a chunk's data. */
	HS_CHUNK_END,
	HS_TRAILER,
	HS_BODY,
	/* A response with no length: it ends when the connection closes. */
	HS_BODY_EOF,
	HS_UNSYNC,
	/* The connection switched protocols: nothing more is parsed on it. */
	HS_OPAQUE,
	/*
	 * A PROXY protocol header, which a load balancer puts before the first
	 * request of a connection: version 1's line; version 2's fixed part
	 * after its first NUL; the addresses and TLVs its length counts.
	 */
	HS_PROXY_LINE,
	HS_PROXY_HEAD,
	HS_PROXY_SKIP,
};

/* The longest PROXY protocol version 1 line, with its CRLF. */
#define PROXY_LINE_MAX 107
/* Version 2's signature from its first NUL on; before it are two CRLF, read as blank lines. */
const char PROXY_V2_SIG[8] = "\0\r\nQUIT\n";

#define HF_LENGTH 1
#define HF_CHUNKED 2
/* A Transfer-Encoding header, chunked or not. */
#define HF_ENCODING 4

/* A length whose next digit could overflow http_dir.num is no length a body has: the message is given up. */
#define HTTP_NUM_FULL(n) ((n) >> 56)

/* http_dir.tpos while a Content-Length value is read. */
#define CL_NONE 0
#define CL_DIGITS 1
#define CL_AFTER 2

/* http_dir.npos while a chunk-size line is read: what has been seen. */
#define CS_DIGITS 1
#define CS_BLANK 2
#define CS_CR 4

/* http_dir.npos in the trailer section: the line has bytes; a CR was seen. */
#define TR_LINE 1
#define TR_CR 2

/* Header names looked for: bits of http_dir.cand, values of http_dir.hk. */
#define HK_LENGTH 1
#define HK_ENCODING 2
#define HK_TRACE 3
#define HK_ALL 7

/* Bytes of a traceparent value up to the end of its trace id: "00-" and 32 hex digits. */
#define TRACE_VALUE_END 35

/* One direction of a connection, kept between calls. */
struct http_dir {
	u8 st;
	/* Header names still matching: bit 0 content-length, bit 1 transfer-encoding, bit 2 traceparent. */
	u8 cand;
	u8 npos;
	/* Which of them the current header value belongs to (HK_*); 0 = none. */
	u8 hk;
	u8 tpos;
	u8 lpos;
	u8 flags;
	/* Spaces seen in a request line: 0 in the method, 1 in the path, 2 done. */
	u8 lsp;
	u16 status;
	u8 line_len;
	u8 line_trunc;
	/* First four bytes of the start line. */
	u32 m4;
	u64 num;
	u64 remain;
	/* The trace id of a traceparent value being read; any digit not zero. */
	u8 trace[16];
	u8 trace_nonzero;
	/*
	 * Nothing has been read in this direction since the connection was
	 * accepted: a PROXY protocol header can only come here.
	 */
	u8 first;
	/* The start line so far is "CONN", "CONNE", ...: a CONNECT if it goes on "ECT ". */
	u8 connect_m;
	u8 _pad[5];
};

/* One call's worth of parsing; lives in a per-CPU scratch slot. */
struct http_run {
	struct http_dir h;
	u64 seg_base[HTTP_SEGS];
	u64 seg_len[HTTP_SEGS];
	u32 nseg;
	u32 si;
	u64 so;
	/*
	 * A vectored call with more iovecs than segments: the array, how many
	 * it has, the next to fetch, the bytes of the call still in them, and
	 * the segment they are fetched into one by one (HTTP_SEGS: none).
	 * iov_unread: one of them could not be fetched.
	 */
	u64 iov;
	u64 iovcnt;
	u64 iov_next;
	u64 iov_left;
	u32 iov_seg;
	u32 iov_unread;
	/* The array is a copy in kernel memory, not the caller's. */
	u64 iov_kern;
	u64 buf_so;
	u64 buf_len;
	u32 buf_si;
	u32 desync;
	/* Requests whose start line began (request side). */
	u32 nstart;
	/* Request lines completed (request side). */
	u32 nlines;
	/* Bit i: the i-th of them is a HEAD; a CONNECT. */
	u64 head_new;
	u64 connect_new;
	/* Responses finished (response side). */
	u32 ndone;
	/* Bit i: bytes of the body of the i-th response to finish went by (response side). */
	u64 body_mask;
	/* Bit i: the i-th response still to finish answers a HEAD; a CONNECT. */
	u32 head_mask;
	u32 connect_mask;
	u8 is_resp;
	/* A response switched protocols (101), or made a tunnel (a 2xx to a CONNECT). */
	u8 upgraded;
	/* The request begun in an earlier call is a CONNECT, its method read to its end here. */
	u8 connect_prev;
	u8 _pad;
	u16 status[REQ_QUEUE];
	u8 line_len[REQ_QUEUE];
	u8 line_trunc[REQ_QUEUE];
	/*
	 * Trace ids read (request side): bit i of trace_mask, that of the
	 * request whose line is lines[i]; trace_prev, that of a request whose
	 * line came in an earlier call.
	 */
	u32 trace_mask;
	u8 trace_prev_ok;
	u8 _pad2[3];
	u8 traces[REQ_QUEUE][16];
	u8 trace_prev[16];
	char cur_line[REQ_LINE_LEN];
	char lines[REQ_QUEUE][REQ_LINE_LEN];
	u8 buf[HTTP_BUF * 2];
};

#define FOURCC(a, b, c, d) ((u32)(a) | ((u32)(b) << 8) | ((u32)(c) << 16) | ((u32)(d) << 24))

/*
 * Whether a start line's first four bytes begin a method: those of the IANA
 * HTTP method registry (HTTP itself, WebDAV and its extensions, QUERY) and
 * PURGE, which caches take. "PRI " is not one: it begins HTTP/2. A method a
 * program made up for itself is not known here, and its requests are not seen.
 */
static __always_inline bool http_method(u32 w)
{
	switch (w) {
	case FOURCC('G', 'E', 'T', ' '):
	case FOURCC('P', 'O', 'S', 'T'):
	case FOURCC('P', 'U', 'T', ' '):
	case FOURCC('H', 'E', 'A', 'D'):
	case FOURCC('D', 'E', 'L', 'E'):
	case FOURCC('O', 'P', 'T', 'I'):
	case FOURCC('P', 'A', 'T', 'C'):
	case FOURCC('C', 'O', 'N', 'N'):
	case FOURCC('T', 'R', 'A', 'C'):
	case FOURCC('Q', 'U', 'E', 'R'):
	case FOURCC('P', 'U', 'R', 'G'):
	/* PROPFIND, PROPPATCH */
	case FOURCC('P', 'R', 'O', 'P'):
	case FOURCC('M', 'K', 'C', 'O'):
	case FOURCC('C', 'O', 'P', 'Y'):
	case FOURCC('M', 'O', 'V', 'E'):
	case FOURCC('L', 'O', 'C', 'K'):
	case FOURCC('U', 'N', 'L', 'O'):
	case FOURCC('R', 'E', 'P', 'O'):
	case FOURCC('S', 'E', 'A', 'R'):
	case FOURCC('A', 'C', 'L', ' '):
	case FOURCC('B', 'I', 'N', 'D'):
	case FOURCC('U', 'N', 'B', 'I'):
	case FOURCC('R', 'E', 'B', 'I'):
	case FOURCC('L', 'I', 'N', 'K'):
	case FOURCC('U', 'N', 'L', 'I'):
	case FOURCC('M', 'E', 'R', 'G'):
	case FOURCC('L', 'A', 'B', 'E'):
	case FOURCC('U', 'P', 'D', 'A'):
	case FOURCC('O', 'R', 'D', 'E'):
	/* CHECKIN, CHECKOUT */
	case FOURCC('C', 'H', 'E', 'C'):
	case FOURCC('U', 'N', 'C', 'H'):
	case FOURCC('V', 'E', 'R', 'S'):
	case FOURCC('B', 'A', 'S', 'E'):
	case FOURCC('M', 'K', 'A', 'C'):
	case FOURCC('M', 'K', 'C', 'A'):
	case FOURCC('M', 'K', 'R', 'E'):
	case FOURCC('M', 'K', 'W', 'O'):
		return true;
	}
	return false;
}

static __always_inline u8 http_lower(u8 ch)
{
	return (ch >= 'A' && ch <= 'Z') ? ch + 32 : ch;
}

static __always_inline int http_hex(u8 ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	ch = http_lower(ch);
	if (ch >= 'a' && ch <= 'f')
		return ch - 'a' + 10;
	return -1;
}

static __always_inline void http_reset(struct http_dir *h)
{
	h->st = HS_START;
	h->flags = 0;
	h->num = 0;
	h->status = 0;
	h->lpos = 0;
}

static __always_inline void http_lost(struct http_run *x)
{
	x->h.st = HS_UNSYNC;
	x->h.first = 0;
	x->desync++;
}

static __always_inline void http_message_done(struct http_run *x)
{
	if (x->is_resp) {
		if (x->ndone < REQ_QUEUE)
			x->status[x->ndone & (REQ_QUEUE - 1)] = x->h.status;
		x->ndone++;
	}
	http_reset(&x->h);
}

static __always_inline void http_headers_done(struct http_run *x)
{
	struct http_dir *h = &x->h;

	if (x->is_resp) {
		/* The request is answered; what follows is not HTTP. */
		if (h->status == 101) {
			http_message_done(x);
			h->st = HS_OPAQUE;
			x->upgraded = 1;
			return;
		}
		/* An interim response; the real one follows. */
		if (h->status >= 100 && h->status < 200) {
			http_reset(h);
			return;
		}
		/*
		 * A CONNECT answered with a 2xx: the connection is a tunnel from
		 * the end of the head on (RFC 9110, 9.3.6), as after a 101.
		 */
		if (h->status < 300 && x->ndone < REQ_QUEUE &&
		    ((x->connect_mask >> (x->ndone & (REQ_QUEUE - 1))) & 1)) {
			http_message_done(x);
			h->st = HS_OPAQUE;
			x->upgraded = 1;
			return;
		}
		/*
		 * Only the first REQ_QUEUE responses of a call can answer queued
		 * requests, HEADs among them; those after answer requests left
		 * out, which are never HEADs (http_queue_starts).
		 */
		if (h->status == 204 || h->status == 304 ||
		    (x->ndone < REQ_QUEUE &&
		     ((x->head_mask >> (x->ndone & (REQ_QUEUE - 1))) & 1))) {
			http_message_done(x);
			return;
		}
		/*
		 * With both a length and a coding, a chunked body is read as
		 * chunked; with any other coding the message is given up.
		 */
		if ((h->flags & HF_LENGTH) && (h->flags & HF_ENCODING) &&
		    !(h->flags & HF_CHUNKED)) {
			http_lost(x);
			return;
		}
		if (h->flags & HF_CHUNKED) {
			h->st = HS_CHUNK_SIZE;
			h->num = 0;
			h->npos = 0;
		} else if (!(h->flags & HF_LENGTH)) {
			h->st = HS_BODY_EOF;
		} else if (h->num == 0) {
			http_message_done(x);
		} else {
			h->remain = h->num;
			h->st = HS_BODY;
		}
		return;
	}
	/*
	 * A request with a coding that is not chunked is given up. A chunked
	 * one is read as chunked, with a length or without.
	 */
	if ((h->flags & HF_ENCODING) && !(h->flags & HF_CHUNKED)) {
		http_lost(x);
		return;
	}
	if (h->flags & HF_CHUNKED) {
		h->st = HS_CHUNK_SIZE;
		h->num = 0;
		h->npos = 0;
	} else if ((h->flags & HF_LENGTH) && h->num) {
		h->remain = h->num;
		h->st = HS_BODY;
	} else {
		http_message_done(x);
	}
}

/* One byte of a start line. */
static __always_inline void http_line_byte(struct http_run *x, u8 ch)
{
	struct http_dir *h = &x->h;

	if (ch == '\n') {
		if (h->lpos < 4) {
			http_lost(x);
			return;
		}
		if (!x->is_resp) {
			/* Only as many as can be queued are kept; all are counted. */
			if (x->nlines < REQ_QUEUE) {
				u32 k = x->nlines & (REQ_QUEUE - 1);

				__builtin_memcpy(x->lines[k], x->cur_line, REQ_LINE_LEN);
				x->line_len[k] = h->line_len;
				x->line_trunc[k] = h->line_trunc;
			}
			x->nlines++;
		}
		h->st = HS_HNAME;
		h->npos = 0;
		h->cand = HK_ALL;
		return;
	}
	if (h->lpos < 4)
		h->m4 |= (u32)ch << (8 * h->lpos);
	if (h->lpos == 3) {
		u8 first = h->first;

		h->first = 0;
		if (first && !x->is_resp && h->m4 == FOURCC('P', 'R', 'O', 'X')) {
			h->st = HS_PROXY_LINE;
			h->lpos = 4;
			return;
		}
		/* The fourth byte says whether this is HTTP/1 at all. */
		if (x->is_resp ? h->m4 != FOURCC('H', 'T', 'T', 'P') : !http_method(h->m4)) {
			http_lost(x);
			return;
		}
		if (!x->is_resp) {
			if (h->m4 == FOURCC('H', 'E', 'A', 'D') && x->nstart < HTTP_BATCH)
				x->head_new |= 1ull << (x->nstart & (HTTP_BATCH - 1));
			/* Only the whole method says CONNECT: "CONNE /" is no tunnel's. */
			h->connect_m = h->m4 == FOURCC('C', 'O', 'N', 'N');
			x->nstart++;
		}
	} else if (h->connect_m && h->lpos >= 4 && h->lpos <= 7) {
		if (h->lpos == 7) {
			h->connect_m = 0;
			/* The request whose line this is: the last begun, in this call or before it. */
			if (ch == ' ' && !x->nstart)
				x->connect_prev = 1;
			else if (ch == ' ' && x->nstart <= HTTP_BATCH)
				x->connect_new |= 1ull << ((x->nstart - 1) & (HTTP_BATCH - 1));
		} else if (ch != (h->lpos == 4 ? 'E' : h->lpos == 5 ? 'C' : 'T')) {
			h->connect_m = 0;
		}
	}
	if (x->is_resp) {
		/* "HTTP/1.1 200": the status is bytes 9 to 11. */
		if (h->lpos >= 9 && h->lpos <= 11 && ch >= '0' && ch <= '9')
			h->status = h->status * 10 + (ch - '0');
	} else if (h->lsp < 2 &&
		   /* Spaces after the method are one separator. */
		   !(ch == ' ' && h->lsp == 1 && h->line_len &&
		     x->cur_line[(h->line_len - 1) & (REQ_LINE_LEN - 1)] == ' ')) {
		/* Method and path; the query string and the version are left out. */
		if (ch == ' ')
			h->lsp++;
		else if (ch == '?' || ch == '\r')
			h->lsp = 2;
		if (h->lsp < 2) {
			if (h->line_len < REQ_LINE_LEN) {
				x->cur_line[h->line_len & (REQ_LINE_LEN - 1)] = ch;
				h->line_len++;
			} else {
				h->line_trunc = 1;
			}
		}
	}
	if (h->lpos < 255)
		h->lpos++;
}

/*
 * Not static, here and above (PROXY_V2_SIG): clang 14 (Ubuntu 22.04's) leaves a static
 * array in .rodata without the symbol libbpf places it by, and the kernel
 * refuses the program's BTF (every one of them at offset 0).
 */
const char HTTP_H_LENGTH[16] = "content-length";
const char HTTP_H_ENCODING[32] = "transfer-encoding";
const char HTTP_CHUNKED[8] = "chunked";
const char HTTP_H_TRACE[16] = "traceparent";

/*
 * One byte of a traceparent value; tpos counts the bytes after leading
 * blanks, 255 once the value is found not to be one. The version is not
 * checked beyond being two hex digits: later versions start the same way.
 * The trace id goes to the request whose header this is: the last whose
 * line ended in this call, or one whose line came in an earlier call.
 */
static __always_inline void http_trace_byte(struct http_run *x, u8 ch)
{
	struct http_dir *h = &x->h;
	u8 p = h->tpos;
	int v;

	if (p == 255)
		return;
	if (p == 0 && (ch == ' ' || ch == '\t'))
		return;
	if (p == 2 || p == TRACE_VALUE_END) {
		if (ch != '-') {
			h->tpos = 255;
			return;
		}
		if (p == TRACE_VALUE_END) {
			h->tpos = 255;
			if (!h->trace_nonzero)
				return;
			if (x->nlines) {
				u32 k = (x->nlines - 1) & (REQ_QUEUE - 1);

				if (x->nlines <= REQ_QUEUE) {
					__builtin_memcpy(x->traces[k], h->trace, 16);
					x->trace_mask |= 1u << k;
				}
			} else {
				__builtin_memcpy(x->trace_prev, h->trace, 16);
				x->trace_prev_ok = 1;
			}
			return;
		}
		h->tpos++;
		return;
	}
	v = http_hex(ch);
	if (v < 0) {
		h->tpos = 255;
		return;
	}
	if (p >= 3) {
		u8 i = ((p - 3) >> 1) & 15;

		if ((p - 3) & 1)
			h->trace[i] |= v;
		else
			h->trace[i] = v << 4;
		if (v)
			h->trace_nonzero = 1;
	}
	h->tpos++;
}

/*
 * One byte of a Transfer-Encoding value. The body is chunked only when the
 * last coding of the list is "chunked": not for "chunked, gzip", "chunked1"
 * or "chunked,", and a response with any of these runs to the close. The
 * lines of a repeated header are one list. tpos holds the bytes of
 * "chunked" the current coding has matched; TE_OTHER, a coding that is not
 * it; TE_AFTER, blanks after one that may be.
 */
#define TE_AFTER 0x40
#define TE_OTHER 0x80
static __always_inline void http_encoding_byte(struct http_dir *h, u8 ch)
{
	u8 lc = http_lower(ch), p = h->tpos;

	if (ch == ',') {
		/* The next coding: until it is seen, the last is not "chunked". */
		h->tpos = 0;
		h->flags &= ~HF_CHUNKED;
		return;
	}
	if (ch == ' ' || ch == '\t' || ch == '\r') {
		if (p && !(p & TE_OTHER))
			h->tpos = p | TE_AFTER;
		return;
	}
	if (p == 0)
		p = lc == 'c' ? 1 : TE_OTHER;
	else if (!(p & (TE_AFTER | TE_OTHER)) && p < 7 && HTTP_CHUNKED[p & 7] == lc)
		p++;
	else
		p = TE_OTHER;
	h->tpos = p;
	if (p == 7)
		h->flags |= HF_CHUNKED;
	else
		h->flags &= ~HF_CHUNKED;
}

static __always_inline void http_byte(struct http_run *x, u8 ch)
{
	struct http_dir *h = &x->h;

	switch (h->st) {
	case HS_START:
		/* Blank lines between messages are allowed. */
		if (ch == '\r' || ch == '\n')
			return;
		if (ch == 0 && h->first && !x->is_resp) {
			h->first = 0;
			h->st = HS_PROXY_HEAD;
			h->npos = 1;
			return;
		}
		h->st = HS_LINE;
		h->lpos = 0;
		h->lsp = 0;
		h->m4 = 0;
		h->status = 0;
		h->line_len = 0;
		h->line_trunc = 0;
		http_line_byte(x, ch);
		return;
	case HS_LINE:
		http_line_byte(x, ch);
		return;
	case HS_PROXY_LINE:
		/* "PROXY " and the rest of its line: the request comes after it. */
		if ((h->lpos == 4 && ch != 'Y') || (h->lpos == 5 && ch != ' ') ||
		    h->lpos >= PROXY_LINE_MAX) {
			http_lost(x);
			return;
		}
		h->lpos++;
		if (ch == '\n')
			http_reset(h);
		return;
	case HS_PROXY_HEAD:
		/* npos: bytes from the signature's NUL on. 8: version and command, 9: family, 10 and 11: length. */
		if (h->npos < 8 ? ch != (u8)PROXY_V2_SIG[h->npos & 7] :
				  h->npos == 8 && (ch >> 4) != 2) {
			http_lost(x);
			return;
		}
		if (h->npos == 10)
			h->num = (u64)ch << 8;
		if (h->npos == 11) {
			h->remain = h->num | ch;
			if (h->remain)
				h->st = HS_PROXY_SKIP;
			else
				http_reset(h);
			return;
		}
		h->npos++;
		return;
	case HS_HNAME:
		if (h->npos == 0 && ch == '\r') {
			h->st = HS_HEND;
			return;
		}
		if (h->npos == 0 && ch == '\n') {
			http_headers_done(x);
			return;
		}
		if (ch == ':') {
			h->hk = 0;
			if ((h->cand & 1) && h->npos == 14)
				h->hk = HK_LENGTH;
			if ((h->cand & 2) && h->npos == 17)
				h->hk = HK_ENCODING;
			if ((h->cand & 4) && h->npos == 11 && !x->is_resp) {
				h->hk = HK_TRACE;
				h->trace_nonzero = 0;
			}
			if (h->hk == HK_LENGTH) {
				/* A second length: the message is given up. */
				if (h->flags & HF_LENGTH) {
					http_lost(x);
					return;
				}
				h->num = 0;
				h->flags |= HF_LENGTH;
			}
			if (h->hk == HK_ENCODING)
				h->flags |= HF_ENCODING;
			h->tpos = 0;
			h->st = HS_HVAL;
			return;
		}
		if (ch == '\n') {
			h->npos = 0;
			h->cand = HK_ALL;
			return;
		}
		/*
		 * A blank in a name, or at the start of a line that continues the
		 * one before: the message is given up.
		 */
		if (ch == ' ' || ch == '\t') {
			http_lost(x);
			return;
		}
		{
			u8 lc = http_lower(ch), n = h->npos;

			if (n >= 14 || HTTP_H_LENGTH[n & 15] != lc)
				h->cand &= ~1;
			if (n >= 17 || HTTP_H_ENCODING[n & 31] != lc)
				h->cand &= ~2;
			if (n >= 11 || HTTP_H_TRACE[n & 15] != lc)
				h->cand &= ~4;
		}
		if (h->npos < 255)
			h->npos++;
		return;
	case HS_HVAL:
		if (ch == '\n') {
			/* A length with no digits: the message is given up. */
			if (h->hk == HK_LENGTH && h->tpos == CL_NONE) {
				http_lost(x);
				return;
			}
			h->st = HS_HNAME;
			h->npos = 0;
			h->cand = HK_ALL;
			return;
		}
		if (h->hk == HK_LENGTH) {
			/* Digits, with blanks only around them; anything else gives the message up. */
			if (ch >= '0' && ch <= '9') {
				if (h->tpos == CL_AFTER || HTTP_NUM_FULL(h->num)) {
					http_lost(x);
					return;
				}
				h->num = h->num * 10 + (ch - '0');
				h->tpos = CL_DIGITS;
			} else if (ch == ' ' || ch == '\t' || ch == '\r') {
				if (h->tpos == CL_DIGITS)
					h->tpos = CL_AFTER;
			} else {
				http_lost(x);
				return;
			}
		} else if (h->hk == HK_TRACE) {
			http_trace_byte(x, ch);
		} else if (h->hk == HK_ENCODING) {
			http_encoding_byte(h, ch);
		}
		return;
	case HS_HEND:
		if (ch == '\n')
			http_headers_done(x);
		else
			http_lost(x);
		return;
	case HS_CHUNK_SIZE: {
		/*
		 * Hex digits, then blanks, a ';' that starts an extension, or
		 * the end of the line. npos: CS_DIGITS, CS_BLANK, CS_CR seen.
		 */
		int v = http_hex(ch);

		if (v >= 0 && !(h->npos & (CS_BLANK | CS_CR))) {
			if (HTTP_NUM_FULL(h->num)) {
				http_lost(x);
				return;
			}
			h->num = h->num * 16 + v;
			h->npos |= CS_DIGITS;
			return;
		}
		if (!(h->npos & CS_DIGITS)) {
			http_lost(x);
			return;
		}
		if ((ch == ' ' || ch == '\t') && !(h->npos & CS_CR)) {
			h->npos |= CS_BLANK;
			return;
		}
		if (ch == ';' && !(h->npos & CS_CR)) {
			h->st = HS_CHUNK_EXT;
			return;
		}
		if (ch != '\r' && ch != '\n') {
			http_lost(x);
			return;
		}
	}
		/* fallthrough */
	case HS_CHUNK_EXT:
		/* The line ends with CRLF; a CR or LF alone and it is given up. */
		if (h->npos & CS_CR) {
			if (ch != '\n') {
				http_lost(x);
				return;
			}
		} else if (ch == '\r') {
			h->npos |= CS_CR;
			return;
		} else if (ch == '\n') {
			http_lost(x);
			return;
		} else {
			return;
		}
		if (h->num == 0) {
			h->st = HS_TRAILER;
			h->npos = 0;
			return;
		}
		h->remain = h->num;
		h->st = HS_CHUNK_DATA;
		return;
	case HS_CHUNK_END:
		/* CRLF; anything else gives the message up. */
		if (ch == '\r' && !h->npos) {
			h->npos = 1;
		} else if (ch == '\n' && h->npos) {
			h->st = HS_CHUNK_SIZE;
			h->num = 0;
			h->npos = 0;
		} else {
			http_lost(x);
		}
		return;
	case HS_TRAILER:
		/* Lines that end with CRLF, up to an empty one. npos: TR_LINE, TR_CR. */
		if (h->npos & TR_CR) {
			if (ch != '\n') {
				http_lost(x);
				return;
			}
			if (!(h->npos & TR_LINE)) {
				http_message_done(x);
				return;
			}
			h->npos = 0;
			return;
		}
		if (ch == '\r') {
			h->npos |= TR_CR;
			return;
		}
		if (ch == '\n') {
			http_lost(x);
			return;
		}
		h->npos |= TR_LINE;
		return;
	}
}

/*
 * Bytes from `at` in the fetched part of the call, up to the end of their
 * line or of what was fetched. A global function, checked once on its own:
 * inlined in the parser's step, its up to 256 turns were walked again each
 * time the step was, and those were most of what HTTP/1 calls cost the
 * verifier on 7.0.
 */
__noinline u32 http_line_rest(const struct http_run *x, u32 at)
{
	u32 n = 0;

	if (!x)
		return 0;
	for (int j = 0; j < HTTP_BUF; j++) {
		if (at + n >= x->buf_len || x->buf[(at + n) & (HTTP_BUF - 1)] == '\n')
			break;
		n++;
	}
	return n;
}

/* bpf_loop callback: returns 1 when the call's data is used up or lost. */
static long http_step(u32 i, void *ctx)
{
	struct http_run *x = *(struct http_run **)ctx;
	struct http_dir *h;
	u64 left;
	u32 si;

	if (!x)
		return 1;
	h = &x->h;
	si = x->si;
	if (si >= x->nseg || si >= HTTP_SEGS)
		return 1;
	left = x->seg_len[si & (HTTP_SEGS - 1)] - x->so;
	if (left == 0) {
		if (si == x->iov_seg && x->iov_left) {
			/* The next iovec of the call takes the segment's place. */
			struct iovec v;

			if (x->iov_next >= x->iovcnt ||
			    iov_entry(&v, x->iov, x->iov_next, x->iov_kern)) {
				/* What is left is counted but cannot be looked at. */
				x->seg_base[si & (HTTP_SEGS - 1)] = 0;
				x->seg_len[si & (HTTP_SEGS - 1)] = x->iov_left;
				x->iov_left = 0;
				x->iov_unread = 1;
			} else {
				x->iov_next++;
				x->seg_base[si & (HTTP_SEGS - 1)] = (u64)v.iov_base;
				x->seg_len[si & (HTTP_SEGS - 1)] =
					v.iov_len < x->iov_left ? v.iov_len : x->iov_left;
				x->iov_left -= x->seg_len[si & (HTTP_SEGS - 1)];
			}
			x->so = 0;
			x->buf_si = ~0u;
			return 0;
		}
		x->si++;
		x->so = 0;
		return 0;
	}
	if (h->st == HS_UNSYNC || h->st == HS_OPAQUE) {
		/* A new message is only looked for at the start of a call. */
		x->si = x->nseg;
		return 1;
	}
	if (h->st == HS_BODY || h->st == HS_CHUNK_DATA || h->st == HS_PROXY_SKIP) {
		u64 k = h->remain < left ? h->remain : left;

		if (k && h->st != HS_PROXY_SKIP && x->ndone < 64)
			x->body_mask |= 1ull << x->ndone;
		x->so += k;
		h->remain -= k;
		if (h->remain == 0) {
			if (h->st == HS_BODY) {
				http_message_done(x);
			} else if (h->st == HS_PROXY_SKIP) {
				http_reset(h);
			} else {
				h->st = HS_CHUNK_END;
				h->npos = 0;
			}
		}
		return 0;
	}
	if (h->st == HS_BODY_EOF) {
		if (left && x->ndone < 64)
			x->body_mask |= 1ull << x->ndone;
		x->so += left;
		return 0;
	}
	if (!x->seg_base[si & (HTTP_SEGS - 1)]) {
		/* Bytes the parser needs but cannot see. */
		http_lost(x);
		return 1;
	}
	if (x->buf_si != si || x->so < x->buf_so || x->so >= x->buf_so + x->buf_len) {
		u32 n = left < HTTP_BUF ? left : HTTP_BUF;

		if (bpf_probe_read_user(x->buf, n & (2 * HTTP_BUF - 1),
					(void *)(x->seg_base[si & (HTTP_SEGS - 1)] + x->so))) {
			http_lost(x);
			return 1;
		}
		x->buf_si = si;
		x->buf_so = x->so;
		x->buf_len = n;
	}
	/*
	 * Bytes nothing is read from are passed over up to the end of their
	 * line, as far as they are fetched: a header value that is not looked
	 * at (a cookie of kilobytes), a request line past its path.
	 */
	if ((h->st == HS_HVAL && !h->hk) ||
	    (h->st == HS_LINE && !x->is_resp && h->lsp == 2 && h->lpos >= 4)) {
		u32 n = http_line_rest(x, x->so - x->buf_so);

		if (n) {
			x->so += n;
			return 0;
		}
	}
	http_byte(x, x->buf[(x->so - x->buf_so) & (HTTP_BUF - 1)]);
	x->so++;
	return 0;
}

#endif
