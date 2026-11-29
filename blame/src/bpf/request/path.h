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
	struct unit_path fresh = {};

	if (p || !create)
		return p;
	bpf_map_update_elem(&UNIT_PATH, unit, &fresh, BPF_NOEXIST);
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
static __always_inline void path_from_thread(struct unit_path *dst, const struct carrier *cr, u64 clip)
{
	u64 arrived = 0;

	dst->n = 0;
	dst->data_clip = 0;
	if (!dst->parked_sk)
		return;
	if (dst->parked_sk == cr->wake_sk) {
		arrived = cr->rq_from;
	} else {
		arrived = sk_arrived(dst->parked_sk);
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
}

/*
 * `unit` leaves its thread to wait, at `now`, on the socket `sk` (0: none
 * known; `guess`: the one it used last, not one it found nothing on). Its
 * path so far led to this run, not the next.
 */
static __always_inline void path_park(const struct unit_key *unit, u64 now, u64 sk, bool guess)
{
	struct unit_path *p = path_of(unit, true);

	if (!p)
		return;
	p->n = 0;
	p->park_ns = now;
	p->woken_ns = 0;
	p->parked_sk = sk;
	p->sk_guess = guess;
	p->data_clip = 0;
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
	if (waker && waker->kind) {
		w = path_of(waker, false);
		if (w)
			path_inherit(p, w, p->park_ns);
		else
			p->n = 0;
	} else if (cr) {
		path_from_thread(p, cr, p->park_ns);
	} else {
		p->n = 0;
	}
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
 * that wait, what its waker's path waited for a CPU, which goes to
 * PARK_WAKER (and no longer to the wait's reason).
 */
static __always_inline u64 path_waker(struct req_state *req, const struct unit_path *p, u64 off,
				      u64 woken)
{
	u64 waker;

	if (!req || woken <= off)
		return 0;
	waker = path_sum(p, off, woken);
	if (waker > woken - off)
		waker = woken - off;
	if (waker)
		__sync_fetch_and_add(&req->park[PARK_WAKER], waker);
	return waker;
}

#endif
