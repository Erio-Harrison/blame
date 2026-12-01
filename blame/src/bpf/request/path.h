/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * What delayed a unit's wake-up: a request's goroutine or task waiting on a
 * channel, a lock or a call is woken by another unit (the goroutine that
 * reads the connection, the task that drives it, a helper), which was itself
 * woken by a thread of the runtime once the data arrived. When the process
 * is short of CPU, each of those waits for a CPU or to be run before it can
 * pass the wake-up on, and the request's wait grows by that much though what
 * it waited for was there: the time is its process's lack of CPU, not its
 * reason's.
 *
 * Every unit keeps the stretches of the path that led to it running
 * (struct unit_path): the waits for a CPU of the thread that woke it, its own
 * wait to be run once woken, the waits for a CPU of the threads it ran on
 * since. A unit woken by another takes that one's stretches, cut to after it
 * began to wait and after the data that one read last had all arrived; one
 * woken by a thread of the runtime (Go's netpoll, tokio's I/O driver) takes
 * that thread's last wait for a CPU, cut to after the data on the socket it
 * waited on arrived (the thread was woken by that very socket, or the
 * socket's latest arrival). So nothing is counted that was not, by then, a
 * wait for a CPU with the data there.
 *
 * What it misses, so that the sum can only be short, never long: data read
 * together with later data, whose wait before the later data arrived is cut
 * off (an HTTP/2 connection's frames of several streams in one read); a
 * socket whose arrival is not known; stretches older than the latest
 * PATH_IVLS; a unit that is busy (on a CPU, running other units) rather
 * than waiting for one.
 */
#ifndef BLAME_REQUEST_PATH_H
#define BLAME_REQUEST_PATH_H

static __always_inline struct unit_path *path_of(const struct unit_key *unit, bool create)
{
	struct unit_path *p = bpf_map_lookup_elem(&UNIT_PATH, unit);
	struct unit_path *fresh;
	u32 zero = 0;

	if (p || !create)
		return p;
	fresh = bpf_map_lookup_elem(&UNIT_PATH_NEW, &zero);
	if (!fresh)
		return NULL;
	__builtin_memset(fresh, 0, sizeof(*fresh));
	bpf_map_update_elem(&UNIT_PATH, unit, fresh, BPF_NOEXIST);
	return bpf_map_lookup_elem(&UNIT_PATH, unit);
}

/* Add the stretch [from, to): the oldest is dropped when full. */
static __always_inline void path_add(struct unit_path *p, u64 from, u64 to)
{
	u8 n = p->n;

	if (!from || to <= from)
		return;
	if (n >= PATH_IVLS) {
#pragma unroll
		for (int i = 0; i < PATH_IVLS - 1; i++) {
			p->from[i] = p->from[i + 1];
			p->to[i] = p->to[i + 1];
		}
		n = PATH_IVLS - 1;
	}
	if (n < PATH_IVLS) {
		p->from[n] = from;
		p->to[n] = to;
		p->n = n + 1;
	}
}

/* What of the path lies in [from, to). */
static __always_inline u64 path_sum(const struct unit_path *p, u64 from, u64 to)
{
	u64 sum = 0;

#pragma unroll
	for (int i = 0; i < PATH_IVLS; i++) {
		u64 f = p->from[i], t = p->to[i];

		if (i >= p->n)
			break;
		if (f < from)
			f = from;
		if (t > to)
			t = to;
		if (t > f)
			sum += t - f;
	}
	return sum;
}

/*
 * `dst` is woken by the unit whose path is `src`: it takes that path from
 * `clip` on (when it began to wait), and from when the data `src` read last
 * had all arrived.
 */
static __always_inline void path_inherit(struct unit_path *dst, const struct unit_path *src, u64 clip)
{
	if (src->data_clip > clip)
		clip = src->data_clip;
	dst->n = 0;
#pragma unroll
	for (int i = 0; i < PATH_IVLS; i++) {
		u64 f = src->from[i];

		if (i >= src->n)
			break;
		if (f < clip)
			f = clip;
		path_add(dst, f, src->to[i]);
	}
	dst->data_clip = clip;
#pragma unroll
	for (int i = 0; i < PATH_GCS; i++) {
		u64 f = src->gfrom[i] > clip ? src->gfrom[i] : clip;

		dst->gfrom[i] = src->gto[i] > f ? f : 0;
		dst->gto[i] = src->gto[i] > f ? src->gto[i] : 0;
	}
#pragma unroll
	for (int i = 0; i < 2; i++) {
		u64 f = src->bfrom[i] > clip ? src->bfrom[i] : clip;

		dst->bfrom[i] = src->bto[i] > f ? f : 0;
		dst->bto[i] = src->bto[i] > f ? src->bto[i] : 0;
	}
}

/* When the latest data on `sk` arrived, as far as is known (0: not known). */
static __always_inline u64 sk_arrived(u64 sk)
{
	struct conn *c = sk ? bpf_map_lookup_elem(&REQ_CONNS, &sk) : NULL;

	return c ? c->rx_ns : 0;
}

/*
 * `dst` is woken by the thread `cr` of the runtime itself (Go's netpoll,
 * tokio's I/O driver), for the data on the socket it waited on: the thread's
 * last wait for a CPU counts from when that data was there. If it was the
 * arrival on that socket that woke the thread, from its wake-up; otherwise
 * from the socket's latest arrival. Nothing if the socket or its arrival is
 * not known.
 */
static __always_inline void path_from_thread(struct unit_path *dst, const struct carrier *cr, u64 clip, u64 now)
{
	u64 arrived = 0;

	dst->n = 0;
	dst->data_clip = 0;
	dst->bfrom[0] = dst->bto[0] = dst->bfrom[1] = dst->bto[1] = 0;
#pragma unroll
	for (int i = 0; i < PATH_GCS; i++)
		dst->gfrom[i] = dst->gto[i] = 0;
	if (!dst->parked_sk)
		return;
	if (dst->parked_sk == cr->wake_sk) {
		arrived = cr->rq_from;
	} else {
		/*
		 * A connection whose streams are told apart (request/h2c.h): from
		 * the first data since it was last read; each stream's wake is
		 * cut to its own data's arrival further on.
		 */
		struct h2c *h = bpf_map_lookup_elem(&H2C_CONNS, &dst->parked_sk);

		arrived = h && h->first_ns ? h->first_ns : sk_arrived(dst->parked_sk);
		/*
		 * A socket it only used last: data came on it after it began to
		 * wait, so that is what it was woken for; older data was not.
		 */
		if (dst->sk_guess && arrived <= clip)
			arrived = 0;
	}
	if (!arrived)
		return;
	if (arrived > clip)
		clip = arrived;
	dst->data_clip = arrived;
	path_add(dst, cr->rq_from > clip ? cr->rq_from : clip, cr->rq_to);
	/*
	 * The rest, from the arrival to now, outside that wait: the runtime had
	 * not looked for the data yet (its thread ran other units first, or no
	 * thread was looking). A thread woken by this very socket waited from
	 * the arrival on: nothing before its wait.
	 */
	if (cr->rq_from > clip) {
		dst->bfrom[0] = clip;
		dst->bto[0] = cr->rq_from;
	}
	if (now > (cr->rq_to > clip ? cr->rq_to : clip)) {
		dst->bfrom[1] = cr->rq_to > clip ? cr->rq_to : clip;
		dst->bto[1] = now;
	}
}

/*
 * `unit` leaves its thread to wait, at `now`, on the socket `sk` (0: none
 * known; `guess`: the one it used last, not one it found nothing on). Its
 * path so far led to this run, not the next. Unless it is the garbage
 * collector that stops it (`gc`), in the middle of what it was doing: then
 * its path stands, and the stop is added to it when it ends (path_wake).
 */
static __always_inline void path_park(const struct unit_key *unit, u64 now, u64 sk, bool guess, bool gc)
{
	struct unit_path *p = path_of(unit, true);

	if (!p)
		return;
	p->gc_park = gc;
	if (gc) {
		p->park_ns = now;
		p->woken_ns = 0;
		return;
	}
#pragma unroll
	for (int i = 0; i < PATH_GCS; i++)
		p->gfrom[i] = p->gto[i] = 0;
	p->n = 0;
	p->park_ns = now;
	p->woken_ns = 0;
	p->parked_sk = sk;
	p->sk_guess = guess;
	p->data_clip = 0;
}

/* The timeline of a thread or a unit (struct disk_tl), made if asked. */
static __always_inline struct disk_tl *dtl_of(const struct unit_key *key, bool create)
{
	struct disk_tl *tl = bpf_map_lookup_elem(&DISK_TL, key);
	struct disk_tl *zero;
	u32 z = 0;

	if (tl || !create)
		return tl;
	zero = bpf_map_lookup_elem(&DISK_TL_ZERO, &z);
	if (!zero)
		return NULL;
	bpf_map_update_elem(&DISK_TL, key, zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&DISK_TL, key);
}

static __always_inline void dtl_ring_add(struct dtl_ring *r, u64 slice, u64 cum, u64 start, u64 dur)
{
	u32 i = slice & (DTL_SLOTS - 1);

	if (r->tag[i] == slice + 1)
		return;
	r->cstart[i] = cum;
	r->fs[i] = start;
	r->fd[i] = dur;
	r->tag[i] = slice + 1;
}

/* A wait for the disk from `start` to `end`, of which `dur` counts. */
static __always_inline void dtl_add(struct disk_tl *tl, u64 start, u64 end, u64 dur)
{
	if (!dur || end <= start)
		return;
	dtl_ring_add(&tl->fine, end >> DTL_FINE, tl->cum, start, dur);
	dtl_ring_add(&tl->coarse, end >> DTL_COARSE, tl->cum, start, dur);
	tl->cum += dur;
	tl->last_end = end;
}

static __always_inline u64 dtl_ring_query(const struct dtl_ring *r, u64 cum, u32 shift, u64 t0,
					  u64 now)
{
	u64 n0 = (t0 >> shift) + 1, n1 = now >> shift;

	if (n1 < n0)
		return 0;
	if (n1 - n0 >= DTL_SLOTS)
		n0 = n1 - DTL_SLOTS + 1;
	for (int k = 0; k < DTL_SLOTS; k++) {
		u64 n = n0 + k, v, cut;
		u32 i = n & (DTL_SLOTS - 1);

		if (n > n1)
			break;
		if (r->tag[i] != n + 1)
			continue;
		v = cum > r->cstart[i] ? cum - r->cstart[i] : 0;
		if (r->fs[i] < t0) {
			cut = t0 - r->fs[i];
			if (cut > r->fd[i])
				cut = r->fd[i];
			v = v > cut ? v - cut : 0;
		}
		return v;
	}
	return 0;
}

/* Of the timeline, what lies in [t0, now): never more than there was. */
static __noinline u64 dtl_query(struct disk_tl *tl, u64 t0, u64 now)
{
	u64 fine, coarse;

	if (!tl || now <= t0 || tl->last_end <= t0)
		return 0;
	fine = dtl_ring_query(&tl->fine, tl->cum, DTL_FINE, t0, now);
	coarse = dtl_ring_query(&tl->coarse, tl->cum, DTL_COARSE, t0, now);
	if (coarse > fine)
		fine = coarse;
	return fine > now - t0 ? now - t0 : fine;
}

/*
 * `wakee` is woken at `now` after waiting since p->park_ns: what the thread
 * passing the wake on (current) and the unit `waker` it runs (kind 0: none)
 * waited for the disk in that time, by their timelines, is the wakee's wait
 * for the disk too. It goes on the wakee's path, for the request it may be
 * bound to (path_waker), and on its own timeline, for what it wakes in turn:
 * so the disk shows through a helper, a blocking pool, a worker's channel.
 */
static __always_inline void path_disk(struct unit_path *p, const struct unit_key *wakee,
				      const struct unit_key *waker, u64 now)
{
	struct carrier *self = bpf_task_storage_get(&REQ_CARRIER, bpf_get_current_task_btf(), 0, 0);
	u64 t0 = p->park_ns, d = 0;
	struct disk_tl *tl;

	p->dns = 0;
	if (now <= t0)
		return;
	if (self && self->self_tid && self->dtl_last > t0) {
		struct unit_key me = thread_unit(self->unit.tgid, self->self_tid);

		d = dtl_query(bpf_map_lookup_elem(&DISK_TL, &me), t0, now);
	}
	if (waker && waker->kind) {
		struct unit_path *w = path_of(waker, false);

		if (w && w->dtl_last > t0)
			d += dtl_query(bpf_map_lookup_elem(&DISK_TL, waker), t0, now);
	}
	if (d > now - t0)
		d = now - t0;
	if (!d)
		return;
	p->dns = d;
	p->dfrom = t0;
	p->dto = now;
	tl = dtl_of(wakee, true);
	if (tl) {
		dtl_add(tl, t0, now, d);
		p->dtl_last = now;
	}
}

/*
 * `wakee` is made runnable at `now`, by the unit `waker` (kind 0: by the
 * thread `cr` of the runtime itself, or none known). Only after it was seen
 * to leave its thread: a wait older than the agent is not cut where it began.
 */
static __always_inline struct unit_path *path_wake(const struct unit_key *wakee,
						   const struct unit_key *waker,
						   const struct carrier *cr, u64 now)
{
	struct unit_path *p = path_of(wakee, false), *w;

	if (!p || !p->park_ns || p->woken_ns)
		return p;
	p->woken_ns = now;
	if (p->gc_park) {
		/* Stopped for the collector: that stretch, apart from the waits for a CPU. */
#pragma unroll
		for (int i = 0; i < PATH_GCS - 1; i++) {
			p->gfrom[i] = p->gfrom[i + 1];
			p->gto[i] = p->gto[i + 1];
		}
		p->gfrom[PATH_GCS - 1] = p->park_ns;
		p->gto[PATH_GCS - 1] = now;
		return p;
	}
	if (waker && waker->kind) {
		w = path_of(waker, false);
		if (w)
			path_inherit(p, w, p->park_ns);
		else
			p->n = 0;
	} else if (cr) {
		path_from_thread(p, cr, p->park_ns, now);
	} else {
		p->n = 0;
	}
	path_disk(p, wakee, waker, now);
	return p;
}

/*
 * `unit` is put on a thread at `now`. Its wait to be run since it was woken
 * is on its path from here on, for what it wakes in turn. Returns its path
 * as it was woken, with `woken` set to when (0: not seen), for the request
 * it may be bound to.
 */
static __always_inline struct unit_path *path_run(const struct unit_key *unit, u64 now, u64 *woken)
{
	struct unit_path *p = path_of(unit, false);

	*woken = 0;
	if (!p)
		return NULL;
	if (p->woken_ns) {
		*woken = p->woken_ns;
		path_add(p, p->woken_ns, now);
	}
	p->woken_ns = 0;
	p->park_ns = 0;
	return p;
}

/*
 * A request's unit, woken at `woken` after it left its thread at `off`: of
 * that wait, what its waker's path waited for a CPU (PARK_WAKER), what the
 * runtime had not looked for the data yet (PARK_BUSY), and what the thread
 * that passed the wake on waited for the disk (PARK_WAKER_DISK). All are
 * taken out of the wait's reason: what is returned.
 */
static __always_inline u64 path_waker(struct req_state *req, const struct unit_path *p, u64 off,
				      u64 woken)
{
	u64 waker, busy = 0, gc = 0, disk = 0;

	if (!req || woken <= off)
		return 0;
	waker = path_sum(p, off, woken);
	if (waker > woken - off)
		waker = woken - off;
#pragma unroll
	for (int i = 0; i < 2; i++) {
		u64 f = p->bfrom[i] > off ? p->bfrom[i] : off, t = p->bto[i] < woken ? p->bto[i] : woken;

		if (p->bto[i] && t > f)
			busy += t - f;
	}
	if (busy > woken - off - waker)
		busy = woken - off - waker;
	if (waker)
		__sync_fetch_and_add(&req->park[PARK_WAKER], waker);
	if (busy)
		__sync_fetch_and_add(&req->park[PARK_BUSY], busy);
#pragma unroll
	for (int i = 0; i < PATH_GCS; i++) {
		u64 f = p->gfrom[i] > off ? p->gfrom[i] : off, t = p->gto[i] < woken ? p->gto[i] : woken;

		if (p->gto[i] && t > f)
			gc += t - f;
	}
	if (gc > woken - off - waker - busy)
		gc = woken - off - waker - busy;
	if (gc)
		__sync_fetch_and_add(&req->park[PARK_WAKER_GC], gc);
	if (p->dns && p->dto) {
		u64 f = p->dfrom > off ? p->dfrom : off, t = p->dto < woken ? p->dto : woken;

		if (t > f)
			disk = p->dns < t - f ? p->dns : t - f;
	}
	if (disk > woken - off - waker - busy - gc)
		disk = woken - off - waker - busy - gc;
	if (disk)
		__sync_fetch_and_add(&req->park[PARK_WAKER_DISK], disk);
	return waker + busy + gc + disk;
}

#endif
