/*
 * Fuzz blame's HTTP/1 response parser (src/bpf/proto/http1.h, unchanged)
 * against llhttp. The per-call driver is http_parse's (response side, no
 * HEAD requests). Input: byte 0 = call cuts (low 3 bits), then cut bytes,
 * then the server's byte stream.
 *
 * Checked when blame did not give up: responses finished and their status
 * codes equal llhttp's completed messages (those that end without EOF);
 * and the same whatever the cuts.
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "llhttp.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define REQ_LINE_LEN 64
static long bpf_probe_read_user(void *dst, u32 n, const void *src)
{
	memcpy(dst, src, n);
	return 0;
}
#include "../../src/bpf/proto/http1.h"

#define MAXR 4096
struct result {
	int gave_up;
	int opaque;
	int n;
	u16 status[MAXR];
};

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
		x->nseg = 1;
		x->seg_base[0] = (u64)(uintptr_t)(data + pos);
		x->seg_len[0] = end - pos;
		if (x->h.st == HS_UNSYNC && end - pos >= 4) {
			u32 word;
			memcpy(&word, data + pos, 4);
			if (word == FOURCC('H', 'T', 'T', 'P'))
				http_reset(&x->h);
		}
		{
			void *ctx = x;
			for (u32 i = 0; i < HTTP_STEPS; i++)
				if (http_step(i, &ctx))
					break;
		}
		for (int i = 0; i < HTTP_SEGS; i++) {
			if (x->si >= x->nseg || x->si >= HTTP_SEGS || x->so < x->seg_len[x->si & 3])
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
	p.data = &f;
	e = llhttp_execute(&p, (const char *)data, len);
	ref_reason = p.reason ? p.reason : "";
	if (e == HPE_PAUSED_UPGRADE)
		return -2;
	if (e != HPE_OK)
		return llhttp_get_error_pos(&p) - (const char *)data;
	return -1;
}

static struct result B, B1, R;

static void report(const char *what, int i, const u8 *data, size_t len)
{
	fprintf(stderr, "MISMATCH %s at response %d\n", what, i);
	fprintf(stderr, "  blame: n=%d status=%d gave_up=%d\n", B.n, i < B.n ? B.status[i] : -1, B.gave_up);
	fprintf(stderr, "  ref:   n=%d status=%d (%s)\n", R.n, i < R.n ? R.status[i] : -1, ref_reason);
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
	blame_run(data, len, cuts, ncuts, &B);
	blame_run(data, len, cuts, 0, &B1);
	/* A seed of seeds/<target>-giveup: blame must give it up. */
	if (getenv("H1_EXPECT_GIVEUP") && !B.gave_up) {
		fprintf(stderr, "MISMATCH blame did not give up\n");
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
