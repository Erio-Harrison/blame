/*
 * blame's kernel side of HTTP/2 on one connection, as it is: a call goes to
 * on_client_data() of src/bpf/request/http2.h, whose h2_call() gets the
 * direction in step, runs the frame parser (src/bpf/proto/http2.h) over it
 * and makes requests of streams (shim.h has the rest of the kernel's world;
 * a connection HTTP/1 takes is not followed here), for
 * hpack/fuzz_targets/h2names.rs: what it sends of each call goes to the
 * caller's functions, the header block parts as the agent gets them.
 */
#include "shim.h"

/*
 * A header block part, its fields as struct h2_headers_event has them;
 * nonzero: it is not sent (a full ring buffer).
 */
typedef int (*h2k_part_fn)(void *ctx, u32 seq, u32 sid, u32 tx, u32 frame_type, u32 frame_flags,
			   u32 bits, u32 len, u32 left, const u8 *data);
/*
 * A stream event (H2_EV_*) as the kernel side acts on it: a request made of
 * a stream (H2_EV_OPEN), one ended by the server's END_STREAM (H2_EV_END)
 * or a reset (H2_EV_RST).
 */
typedef void (*h2k_stream_fn)(void *ctx, u32 kind, u32 tx, u32 sid);

static h2k_part_fn part_fn;
static h2k_stream_fn stream_fn;
static void *fn_ctx;
static u32 call_tx;

static long h2_shim_output(struct h2_headers_event *e, u64 size)
{
	if (size != __builtin_offsetof(struct h2_headers_event, data) + e->len)
		abort();
	return part_fn(fn_ctx, e->seq, e->sid, e->tx, e->frame_type, e->frame_flags, e->bits,
		       e->len, e->left, e->data);
}

static void h2_shim_opened(u32 sid)
{
	stream_fn(fn_ctx, H2_EV_OPEN, call_tx, sid);
}

static void shim_started(u64 id)
{
	(void)id;
}

static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags)
{
	(void)id;
	(void)status;
	stream_fn(fn_ctx, flags ? H2_EV_RST : H2_EV_END, call_tx, req->stream_id);
}

static void shim_aborted(u64 id)
{
	(void)id;
}

size_t h2k_conn_size(void)
{
	return sizeof(struct conn);
}

/*
 * A connection as the kernel side begins one it accepted: followed from its
 * first byte (`fresh`) or not; what it speaks not known yet.
 */
void h2k_conn_init(struct conn *c, u64 id, int fresh)
{
	memset(c, 0, sizeof(*c));
	conn_begin(c, CONN_CLIENT, fresh);
	c->ref.sk = 0x1000;
	c->ref.id = id;
	shim_reset();
}

/*
 * One call of `rx` (the client's bytes) or not, of `total` bytes in `nseg`
 * buffers (a base of 0: not seen), vectored or given (`vec`), as
 * on_client_data() takes it. Returns 0: not followed (the direction is not
 * in step, or HTTP/1 has the connection); 1:
 * followed; 2: lost (out of step from here, both directions, and every
 * stream given up).
 */
int h2k_call(struct conn *c, int rx, const u64 *base, const u64 *len, int nseg, int vec, u64 total,
	     h2k_part_fn part, h2k_stream_fn stream, void *ctx)
{
	static struct carrier cr;
	struct iovec iov[HTTP_SEGS];
	struct call_data d = {};
	struct h2_dir *dir = rx ? &c->h2rx : &c->h2tx;

	if (nseg > HTTP_SEGS)
		abort();
	for (int i = 0; i < nseg; i++) {
		iov[i].iov_base = (void *)(uintptr_t)base[i];
		iov[i].iov_len = len[i];
		d.base[i] = base[i];
		d.len[i] = len[i];
	}
	d.nseg = nseg;
	d.total = total;
	if (vec) {
		d.iov = (u64)(uintptr_t)iov;
		d.iovcnt = nseg;
	}
	part_fn = part;
	stream_fn = stream;
	fn_ctx = ctx;
	call_tx = !rx;
	shim_bumps[REQ_H2_LOST] = 0;
	shim_scratch_dirty();
	on_client_data(c, c->ref.sk, &cr, rx, &d, 1);
	if (c->proto == PROTO_HTTP1)
		return 0;
	if (shim_bumps[REQ_H2_LOST])
		return 2;
	return dir->synced;
}
