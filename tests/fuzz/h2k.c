/*
 * blame's HTTP/2 frame parser (src/bpf/proto/http2.h, unchanged) driven as
 * the kernel side drives it on one connection (src/bpf/request/http2.h:
 * h2_call, h2_sync, h2_round, copied here), for
 * hpack/fuzz_targets/h2names.rs: what it sends of each call goes to the
 * caller's functions, the header block parts as the agent gets them.
 */
#include "h2_shim.h"

/*
 * A header block part, its fields as struct h2_headers_event has them;
 * nonzero: it is not sent (a full ring buffer).
 */
typedef int (*h2k_part_fn)(void *ctx, u32 seq, u32 sid, u32 tx, u32 frame_type, u32 frame_flags,
			   u32 bits, u32 len, u32 left, const u8 *data);
/* A stream event (H2_EV_*) of a direction, as the round acts on it. */
typedef void (*h2k_stream_fn)(void *ctx, u32 kind, u32 tx, u32 sid);

/* What the kernel side keeps of a connection (struct conn) that this needs. */
struct h2k_conn {
	struct h2_dir rx, tx;
	u64 id;
	u32 max_sid;
	u8 fresh;
	u8 http2;
};

static h2k_part_fn part_fn;
static void *part_ctx;

static long h2_shim_output(struct h2_headers_event *e, u64 size)
{
	if (size != __builtin_offsetof(struct h2_headers_event, data) + e->len)
		abort();
	return part_fn(part_ctx, e->seq, e->sid, e->tx, e->frame_type, e->frame_flags, e->bits,
		       e->len, e->left, e->data);
}

size_t h2k_conn_size(void)
{
	return sizeof(struct h2k_conn);
}

void h2k_conn_init(struct h2k_conn *c, u64 id, int fresh)
{
	memset(c, 0, sizeof(*c));
	c->id = id;
	c->fresh = fresh;
}

/* h2_chain_iov(): a vectored call's bytes walked as the kernel walks them. */
static bool chain_iov(const struct iovec *v, u64 n, u64 total)
{
	struct h2_walk w = {}, *wp = &w;

	w.iov = (u64)(uintptr_t)v;
	w.iovcnt = n;
	w.left = total;
	for (u32 i = 0; i < H2_CHAIN_STEPS; i++)
		if (h2_walk_step(i, &wp))
			break;
	return !w.bad && !w.left && !w.have && !w.skip && w.frames;
}

/* h2_sync() */
static bool sync_dir(struct h2_dir *dir, bool rx, bool fresh, const u64 *base, const u64 *len,
		     int nseg, const struct iovec *iov, u64 total)
{
	u8 missed = dir->missed;

	if (!total)
		return false;
	if (!nseg || !base[0]) {
		h2_try_over(dir);
		return false;
	}
	if (rx && h2_preface(base[0], len[0], fresh)) {
		memset(dir, 0, sizeof(*dir));
		dir->skip = 24;
	} else if (len[0] == total ? h2_chain(base[0], len[0]) :
				     iov && chain_iov(iov, nseg, total)) {
		memset(dir, 0, sizeof(*dir));
		dir->joined = 1;
	} else if (len[0] != total) {
		h2_try_over(dir);
		return false;
	} else if (!h2_across(dir, base[0], len[0])) {
		return false;
	} else {
		dir->joined = 1;
	}
	dir->synced = 1;
	dir->missed = missed;
	return true;
}

/*
 * One call of `rx` (the client's bytes) or not, of `total` bytes in `nseg`
 * buffers (a base of 0: not seen), vectored or given (`vec`), as h2_call()
 * takes it. Returns 0: not followed (the direction is not in step); 1:
 * followed; 2: lost (out of step from here, both directions, and every
 * stream given up).
 */
int h2k_call(struct h2k_conn *c, int rx, const u64 *base, const u64 *len, int nseg, int vec,
	     u64 total, h2k_part_fn part, h2k_stream_fn stream, void *ctx)
{
	static struct h2_run X;
	struct h2_run *x = &X;
	struct h2_dir *dir = rx ? &c->rx : &c->tx;
	struct iovec iov[HTTP_SEGS];
	bool picked = false;

	if (nseg > HTTP_SEGS)
		abort();
	for (int i = 0; i < nseg; i++) {
		iov[i].iov_base = (void *)(uintptr_t)base[i];
		iov[i].iov_len = len[i];
	}
	if (!dir->synced) {
		if (!sync_dir(dir, rx, c->fresh, base, len, nseg, vec ? iov : NULL, total)) {
			if (total)
				dir->missed = 1;
			return 0;
		}
		c->http2 = 1;
		picked = dir->joined && !(c->fresh && !dir->missed);
	}
	part_fn = part;
	part_ctx = ctx;
	memset(x, 0x5a, sizeof(*x));
	x->h = *dir;
	x->iov = vec ? (u64)(uintptr_t)iov : 0;
	x->iovcnt = vec ? nseg : 0;
	x->iov_kern = 0;
	x->seg_base = vec ? 0 : base[0];
	x->seg_len = vec ? 0 : len[0];
	x->so = 0;
	x->left = total;
	x->si = vec ? 0 : 1;
	x->nseg = vec ? 0 : nseg;
	for (int i = 0; i < HTTP_SEGS; i++) {
		x->sb[i] = i < nseg ? base[i] : 0;
		x->sl[i] = i < nseg ? len[i] : 0;
	}
	x->max_sid = c->max_sid;
	x->nev = 0;
	x->steps = 0;
	x->is_tx = !rx;
	x->lost = 0;
	x->fresh = c->fresh && !dir->missed;
	x->picked = picked;
	x->opened = 0;
	x->exported = 0;
	x->conn = c->id;
	x->cgroup_id = 0;
	x->tgid = 1;
	x->tid = 1;
	for (int round = 0; round < H2_ROUNDS; round++) {
		void *p = x;
		long done = 0;

		if (x->steps >= H2_STEPS)
			break;
		for (u32 i = 0; i < H2_STEPS - x->steps; i++) {
			done++;
			if (h2_step(i, &p))
				break;
		}
		x->steps += done;
		if (x->lost)
			break;
		for (u32 i = 0; i < x->nev && i < H2_BATCH; i++)
			stream(ctx, x->ev[i].kind, !rx, x->ev[i].sid);
		x->nev = 0;
		if (!x->left)
			break;
	}
	if (x->left || x->lost) {
		c->rx.synced = 0;
		c->tx.synced = 0;
		c->fresh = 0;
		c->max_sid = 0;
		return 2;
	}
	*dir = x->h;
	c->max_sid = x->max_sid;
	return 1;
}
