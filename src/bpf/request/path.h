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

/*
 * The path that led to a unit running (request/path.h): when, on the way from
 * what it waited for to it being run, the units and threads that had to wake
 * it waited to be run or for a CPU. The latest PATH_IVLS stretches; older
 * ones are dropped, so what is added up from them can only be short.
 */
#define PATH_IVLS 6
/* The waits for the garbage collector a path keeps (the latest). */
#define PATH_GCS 3

struct unit_path {
	u64 from[PATH_IVLS];
	u64 to[PATH_IVLS];
	/* It left its thread to wait since (0: not waiting, or not seen to leave). */
	u64 park_ns;
	/* Made runnable since, after that (0: not yet). */
	u64 woken_ns;
	/* The socket its last call found nothing on, before it left (0: none). */
	u64 parked_sk;
	/*
	 * What it read last, or was woken for, had all arrived by then: what
	 * it hands on from before is not a wait for that.
	 */
	u64 data_clip;
	/*
	 * The stretches of the path, after the data arrived, where the runtime's
	 * thread that woke it from the socket had not looked for it yet (not
	 * waiting for a CPU): at most two, before and after that thread's wait.
	 */
	u64 bfrom[2];
	u64 bto[2];
	u8 n;
	/*
	 * parked_sk is only the socket it used last, not one it found nothing
	 * on (tokio does not ask a socket again that it saw drained): taken
	 * only if data arrived on it after the unit began to wait.
	 */
	u8 sk_guess;
	/*
	 * Parked for the garbage collector, in the middle of what it was
	 * doing: its path so far stands for what it does next too.
	 */
	u8 gc_park;
	/* Go: why it parked (enum park), as its probe said; 0 where not said. */
	u8 park_why;
	/* It read rd_sk since it last left its thread to wait. */
	u8 rd_run;
	/*
	 * It was waiting when the runtime's thread woke it for data that had
	 * come on a socket meanwhile (data_clip: when), and has not left its
	 * thread since.
	 */
	u8 io_data;
	u8 _pad[2];
	/*
	 * What its wake goes back to, until it leaves its thread to wait again:
	 * data that came at ans_ns on the socket ans_sk, read by the unit the
	 * runtime's thread woke for it, which woke this one or the one that did
	 * (0: none known). For the request whose call is out on that socket
	 * (req_state.call_sk), the wait of what is woken from here on was for
	 * that answer (path_takeover). In the unit woken for the data itself
	 * (io_data), ans_ns alone: the socket is the one it reads (rd_sk).
	 */
	u64 ans_sk;
	u64 ans_ns;
	/* The stretches it was stopped so, the latest PATH_GCS (to 0: none). */
	u64 gfrom[PATH_GCS];
	u64 gto[PATH_GCS];
	/*
	 * Of the wait that just ended, what the thread and the unit that woke
	 * it waited for meanwhile, by kind (their timelines, WAIT_TL), and the
	 * wait it lies in (all 0: none). Written at the wake (request/path.h:
	 * path_takeover).
	 */
	u64 tl_ns[TL_KINDS];
	u64 dfrom;
	u64 dto;
	/* As carrier.tl_last, for the unit's own timelines. */
	u64 tl_last[TL_KINDS];
	/*
	 * The socket it read last (0: none seen). Its own, not its thread's:
	 * it may go on on another thread before it acts on what it read.
	 */
	u64 rd_sk;
	/*
	 * The request the unit that woke it worked for (0: none, or no unit woke
	 * it), until it leaves its thread to wait again: what it does meanwhile
	 * on a connection the process calls out on is that request's call
	 * (works_for). for_next: woken so while it ran, which is for its next
	 * run.
	 */
	u64 for_req;
	u64 for_next;
};

/*
 * A thread's or a unit's waits of one kind over time (enum tl_kind;
 * request/path.h): its own (a thread's sleeps the kernel marked as waits for
 * the disk; a unit's wait for a socket it called out on, or for a timer), and
 * the waits in which what had to wake it waited so (taken over at the wake,
 * so that the cause shows through a lock, a channel, a helper). Asked at a
 * wake: how much of it lies in the wait that just ended. Nothing is used up
 * by asking: several requests queued behind one worker each waited for what
 * it waited for.
 *
 * Two rings of time slices, the last half second finely and the last 8.6 s
 * coarsely. A slot keeps, for its slice, the total before the first wait that
 * ended in it, and that wait's start and length: the total now, less that, is
 * what ended from that slice on; of the first wait, what began before the
 * asked-for time is taken out. Waits that ended in the slice the asked-for
 * time falls in are left out, and what is older than a ring: the answer can
 * only be short.
 *
 * And the latest DTL_RAW waits as they were (start, end, how much counted,
 * the total before): a wait that began no earlier than the oldest of them
 * ended is answered from those, exactly. A server whose waits are a fraction
 * of a millisecond has all of a wait and what it waited on inside one slice.
 */
#define DTL_SLOTS 32
#define DTL_FINE 24
#define DTL_COARSE 28
#define DTL_RAW 8

struct dtl_ring {
	/* The slice the slot holds, plus one (0: none). */
	u64 tag[DTL_SLOTS];
	u64 cstart[DTL_SLOTS];
	u64 fs[DTL_SLOTS];
	u64 fd[DTL_SLOTS];
};

struct wait_tl {
	/* All of it so far. */
	u64 cum;
	/* When the latest wait ended. */
	u64 last_end;
	struct dtl_ring fine;
	struct dtl_ring coarse;
	/* The latest waits, the next one going to rn % DTL_RAW (re 0: none). */
	u64 rn;
	u64 rs[DTL_RAW];
	u64 re[DTL_RAW];
	u64 rd[DTL_RAW];
	u64 rc[DTL_RAW];
};

/* Whose timeline, and of what (enum tl_kind). */
struct tl_key {
	struct unit_key unit;
	u64 kind;
};

/* By thread (thread_unit) and by unit, a timeline for each kind it has. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct tl_key);
	__type(value, struct wait_tl);
} WAIT_TL SEC(".maps");

/* All zeroes, never written: what a new timeline starts as. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct wait_tl);
} WAIT_TL_ZERO SEC(".maps");

/* Where a new struct unit_path is made: too big for the stack of the calls that make one. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct unit_path);
} UNIT_PATH_NEW SEC(".maps");

/* Every unit of a runtime whose processes have PROC_F_PARK: its path (request/path.h). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct unit_key);
	__type(value, struct unit_path);
} UNIT_PATH SEC(".maps");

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

/*
 * The request a unit works for. Its own, where it is bound to one it read or
 * was pointed out as the handler of. Else, a goroutine or a task, the one it
 * was woken for: the goroutine of net/http's transport that writes a
 * connection's requests is woken by each handler in turn, as is the task of
 * hyper's client that owns the connection. A unit a request spawned is that
 * request's unless it was woken for another since (the transport's goroutines
 * were spawned by the request that dialled).
 * Not a thread, by what woke it (carrier.relay_req): threads wake each other
 * for more than handing work on (a lock passed along, an interpreter's lock),
 * and one in twenty calls of a server that hands them to I/O threads went to
 * a request that had not made it.
 * A function of its own: the paths that call it have no stack to spare.
 */
static __noinline u64 works_for(struct carrier *cr)
{
	u64 id;

	if (!cr)
		return 0;
	if (cr->req_id && cr->source != SRC_SPAWN)
		return cr->req_id;
	id = 0;
	if (unit_moves(&cr->unit)) {
		struct unit_path *p = path_of(&cr->unit, false);

		id = p ? p->for_req : 0;
	}
	return id ? id : cr->req_id;
}

/*
 * `p`'s unit was woken by the unit on `cr`'s thread: whose work it does when
 * it runs next. The latest such wake says, also one that comes after the
 * runtime's own (for a socket, a timer), which says nothing; one that finds
 * it running is for its run after this one.
 */
static __always_inline void path_woken_for(struct unit_path *p, struct carrier *cr, const struct unit_key *wakee)
{
	struct binding *b;
	u64 id;

	if (!p || p->gc_park)
		return;
	id = works_for(cr);
	if (!id)
		return;
	/*
	 * It wakes that request's own unit: the work is handed back, and what
	 * it does next is not that request's (the next job off a channel,
	 * taken without leaving its thread).
	 */
	b = cr->req_id ? NULL : bpf_map_lookup_elem(&UNIT_BINDING, wakee);
	if (b && b->req_id == id && b->source != SRC_SPAWN) {
		struct unit_path *w = path_of(&cr->unit, false);

		if (w)
			w->for_req = w->for_next = 0;
		return;
	}
	if (p->park_ns)
		p->for_req = id;
	else
		p->for_next = id;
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
 * `why`: what its runtime said it parked for (enum park; 0 where it says
 * nothing).
 */
static __always_inline void path_park(const struct unit_key *unit, u64 now, u64 sk, bool guess, bool gc,
				      u8 why)
{
	struct unit_path *p = path_of(unit, true);

	if (!p)
		return;
	p->gc_park = gc;
	p->park_why = why;
	if (gc) {
		p->park_ns = now;
		p->woken_ns = 0;
		return;
	}
#pragma unroll
	for (int i = 0; i < PATH_GCS; i++)
		p->gfrom[i] = p->gto[i] = 0;
	p->n = 0;
	p->for_req = p->for_next;
	p->for_next = 0;
	p->rd_run = 0;
	p->io_data = 0;
	p->ans_sk = 0;
	p->ans_ns = 0;
	p->park_ns = now;
	p->woken_ns = 0;
	/*
	 * A run that used no socket, of a unit whose runtime does not say what
	 * it waits for: the one it used before stands. tokio asks a socket once
	 * and stays registered on it, so the task that owns a connection, woken
	 * to pass something on that needs no write, still waits for that
	 * connection's data when it leaves again. A guess as before: taken only
	 * if data arrived on it after this wait began.
	 */
	if (sk || !guess || !p->sk_guess)
		p->parked_sk = sk;
	p->sk_guess = guess;
	p->data_clip = 0;
}

/* The timeline of `kind` of a thread or a unit (struct wait_tl), made if asked. */
static __always_inline struct wait_tl *tl_of(const struct unit_key *unit, u32 kind, bool create)
{
	struct tl_key key = {};
	struct wait_tl *tl, *zero;
	u32 z = 0;

	key.unit = *unit;
	key.kind = kind;
	tl = bpf_map_lookup_elem(&WAIT_TL, &key);
	if (tl || !create)
		return tl;
	zero = bpf_map_lookup_elem(&WAIT_TL_ZERO, &z);
	if (!zero)
		return NULL;
	bpf_map_update_elem(&WAIT_TL, &key, zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&WAIT_TL, &key);
}

static __always_inline void tl_ring_add(struct dtl_ring *r, u64 slice, u64 cum, u64 start, u64 dur)
{
	u32 i = slice & (DTL_SLOTS - 1);

	if (r->tag[i] == slice + 1)
		return;
	r->cstart[i] = cum;
	r->fs[i] = start;
	r->fd[i] = dur;
	r->tag[i] = slice + 1;
}

/* A wait from `start` to `end`, of which `dur` counts. */
static __always_inline void tl_add(struct wait_tl *tl, u64 start, u64 end, u64 dur)
{
	if (!dur || end <= start)
		return;
	u32 i = tl->rn & (DTL_RAW - 1);

	tl_ring_add(&tl->fine, end >> DTL_FINE, tl->cum, start, dur);
	tl_ring_add(&tl->coarse, end >> DTL_COARSE, tl->cum, start, dur);
	tl->rs[i] = start;
	tl->rd[i] = dur;
	tl->rc[i] = tl->cum;
	tl->re[i] = end;
	tl->rn++;
	tl->cum += dur;
	tl->last_end = end;
}

/*
 * The same question as tl_ring_query, of the latest waits kept as they were,
 * oldest first. `*whole`: they reach back to before t0 (one of them ended by
 * then, or there never were more), so the answer is all there is.
 */
static __always_inline u64 tl_raw_query(const struct wait_tl *tl, u64 t0, bool *whole, u64 *from)
{
	u64 n = tl->rn;

	*whole = n < DTL_RAW;
	for (int j = 0; j < DTL_RAW; j++) {
		u32 i = (n + j) & (DTL_RAW - 1);
		u64 v, cut;

		if (!tl->re[i])
			continue;
		if (tl->re[i] <= t0) {
			*whole = true;
			continue;
		}
		v = tl->cum > tl->rc[i] ? tl->cum - tl->rc[i] : 0;
		if (tl->rs[i] < t0) {
			cut = t0 - tl->rs[i];
			if (cut > tl->rd[i])
				cut = tl->rd[i];
			v = v > cut ? v - cut : 0;
		}
		*from = tl->rs[i] > t0 ? tl->rs[i] : t0;
		return v;
	}
	return 0;
}

static __always_inline u64 tl_ring_query(const struct dtl_ring *r, u64 cum, u32 shift, u64 t0,
					 u64 now, u64 *from)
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
		*from = r->fs[i] > t0 ? r->fs[i] : t0;
		return v;
	}
	return 0;
}

/*
 * Of the timeline, what lies in [t0, now): never more than there was.
 * `*from` is brought down to when the first wait counted began (no earlier
 * than t0): what is counted lies between there and `now`.
 */
static __always_inline u64 tl_query(struct wait_tl *tl, u64 t0, u64 now, u64 *from)
{
	u64 best, other, bf = now, of = now;
	bool whole = false;

	if (!tl || now <= t0 || tl->last_end <= t0)
		return 0;
	best = tl_raw_query(tl, t0, &whole, &bf);
	if (!whole) {
		other = tl_ring_query(&tl->fine, tl->cum, DTL_FINE, t0, now, &of);
		if (other > best) {
			best = other;
			bf = of;
		}
		of = now;
		other = tl_ring_query(&tl->coarse, tl->cum, DTL_COARSE, t0, now, &of);
		if (other > best) {
			best = other;
			bf = of;
		}
	}
	if (best && bf < *from)
		*from = bf;
	return best > now - t0 ? now - t0 : best;
}

/*
 * What is asked of the timelines of one kind at a wake, and the answer: of
 * those of the thread `thr` and of the unit `unit` (as has_thr, has_unit
 * say), what lies in [t0, now) (`d`), and where the first wait counted began
 * (`from`; `now` if none).
 */
struct tl_ask {
	struct unit_key thr;
	struct unit_key unit;
	u64 t0;
	u64 now;
	u64 from;
	u64 d;
	u32 kind;
	u8 has_thr;
	u8 has_unit;
	u8 _pad[2];
};

/*
 * Not static: the verifier checks a global function once, on its own. Inlined
 * into the wake of a thread, once for each kind, the loops over the rings were
 * more than it would walk.
 */
__noinline int tl_window(struct tl_ask *ask)
{
	u64 from, d = 0;

	if (!ask)
		return 0;
	from = ask->now;
	if (ask->has_thr)
		d = tl_query(tl_of(&ask->thr, ask->kind, false), ask->t0, ask->now, &from);
	if (ask->has_unit)
		d += tl_query(tl_of(&ask->unit, ask->kind, false), ask->t0, ask->now, &from);
	ask->from = from;
	ask->d = d;
	return 0;
}

/*
 * A wait of `kind` of `unit`, from `start` to `end`, of which `dur` counts:
 * on its timeline, for what it wakes in turn, and for the request that
 * spawned it, if one did (req_state.helper_wait).
 */
static __always_inline int tl_credit_here(const struct unit_key *unit, u32 kind, u64 start, u64 end,
					  u64 dur)
{
	struct wait_tl *tl;

	if (!unit || kind >= TL_KINDS || !dur || end <= start)
		return 0;
	tl = tl_of(unit, kind, true);
	if (tl)
		tl_add(tl, start, end, dur);
	if (unit_moves(unit)) {
		struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, unit);
		struct req_state *req = b && b->source == SRC_SPAWN ?
						bpf_map_lookup_elem(&REQ_TABLE, &b->req_id) : NULL;

		if (req)
			__sync_fetch_and_add(&req->helper_wait[kind & 3], dur);
	}
	return 0;
}

/* When the latest wait on any of a unit's timelines ended (0: it has none). */
static __always_inline u64 tl_latest(const struct unit_path *p)
{
	u64 last = 0;

#pragma unroll
	for (int k = 0; k < TL_KINDS; k++)
		if (p->tl_last[k] > last)
			last = p->tl_last[k];
	return last;
}

/* The same, out of line: the calls that lead here have little stack left. */
static __noinline int tl_credit(const struct unit_key *unit, u32 kind, u64 start, u64 end, u64 dur)
{
	return tl_credit_here(unit, kind, start, end, dur);
}

/*
 * Data came at `at` on the socket `sk`, and the wake of `wakee`, waiting
 * since `t0`, goes back to it. If the request `wakee` is bound to has its
 * latest call out on that socket (written by its own unit or by one that
 * worked for it, http1.h: on_down_write), how long it waited for the answer:
 * from the later of `t0` and the call's last write (`*from`) to `at`.
 */
static __noinline u64 path_answer(const struct unit_key *wakee, u64 sk, u64 at, u64 *from, u64 t0)
{
	struct binding *b = bpf_map_lookup_elem(&UNIT_BINDING, wakee);
	struct req_state *req = b && b->req_id ? bpf_map_lookup_elem(&REQ_TABLE, &b->req_id) : NULL;
	struct conn *c;

	if (!req || req->call_sk != sk || !req->call_ns)
		return 0;
	c = bpf_map_lookup_elem(&REQ_CONNS, &sk);
	if (!c || c->cls != CONN_DOWN)
		return 0;
	if (req->call_ns > t0)
		t0 = req->call_ns;
	*from = t0;
	return at > t0 ? at - t0 : 0;
}

/*
 * `wakee` is woken at `now` after waiting since p->park_ns: what the thread
 * passing the wake on (current) and the unit `waker` it runs (kind 0: none)
 * waited for in that time, by kind and by their timelines, is what the wakee
 * waited for too. It goes on the wakee's path, for the request it may be
 * bound to (path_waker), and on its own timelines, for what it wakes in turn:
 * so the disk, a downstream answer or a timer shows through a helper, a
 * blocking pool, a worker's channel.
 */
static __noinline int path_takeover(struct unit_path *p, const struct unit_key *wakee,
				    const struct unit_key *waker, u64 now)
{
	struct carrier *self = bpf_task_storage_get(&REQ_CARRIER, bpf_get_current_task_btf(), 0, 0);
	struct unit_path *w = waker && waker->kind ? path_of(waker, false) : NULL;
	struct tl_ask ask = {};
	u64 t0, left, answer = 0, afrom = 0;

	if (!p || !wakee)
		return 0;
	t0 = p->park_ns;
#pragma unroll
	for (int k = 0; k < TL_KINDS; k++)
		p->tl_ns[k] = 0;
	if (!t0 || now <= t0)
		return 0;
	if (self && self->self_tid)
		ask.thr = thread_unit(self->unit.tgid, self->self_tid);
	if (waker && waker->kind)
		ask.unit = *waker;
	ask.t0 = t0;
	ask.now = now;
	left = now - t0;
	p->dfrom = t0;
	p->dto = now;
	/*
	 * What the wake goes back to: the waker was itself waiting when data
	 * came on a socket, was woken for it by the runtime's thread and has
	 * read that socket since; or it was woken by one that had. If the
	 * wakee's request has a call out on that socket, the wakee waited for
	 * its answer from when the call was last written to when the data was
	 * there, whatever else the waker waited for meanwhile: the task that
	 * owns an HTTP/2 client connection is woken for every call to send as
	 * well as for every answer, and of its waits only those an answer
	 * ended are on its timeline, with what the senders had waited for
	 * (their clients) taken over at the others. Not from before the call
	 * was written: what the waker did before it called out (computing, a
	 * lock, a timer) was no wait for the answer.
	 */
	if (w) {
		u64 sk = w->io_data && w->rd_run && w->rd_sk ? w->rd_sk : w->ans_sk;

		p->ans_sk = sk;
		p->ans_ns = w->ans_ns;
		if (sk)
			answer = path_answer(wakee, sk, w->ans_ns, &afrom, t0);
	}
#pragma unroll
	for (int k = 0; k < TL_KINDS; k++) {
		bool thr = self && self->self_tid && self->tl_last[k] > t0;
		/*
		 * The waker's own timelines: by its path, or, for one that
		 * has none (it never left a thread: a closure of tokio's
		 * blocking pool), by what the thread it is on noted of it.
		 */
		bool unit = waker && waker->kind && ((w && w->tl_last[k] > t0) || (self && self->utl_last > t0));
		u64 d = 0, from = now;

		if (thr || unit) {
			ask.kind = k;
			ask.has_thr = thr;
			ask.has_unit = unit;
			tl_window(&ask);
			d = ask.d;
			from = ask.from;
		}
		if (k == TL_DOWN && answer > d) {
			d = answer;
			from = afrom;
		}
		if (d > left)
			d = left;
		if (!d)
			continue;
		left -= d;
		p->tl_ns[k] = d;
		p->tl_last[k] = now;
		/* From where what was counted began: what is passed on is cut by less. */
		tl_credit_here(wakee, k, from < now ? from : t0, now, d);
	}
	/*
	 * Nobody asks for what this returns, the compiler knows it, and leaves
	 * in the register whatever was there last: an address on the stack on
	 * some paths, which the verifier does not let a function return.
	 */
	asm volatile("r0 = 0" ::: "r0");
	return 0;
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
		/*
		 * As it was at the wake: what it reads may raise data_clip to a
		 * later arrival, which what it wakes first did not wait for.
		 */
		p->io_data = p->data_clip != 0;
		p->ans_sk = 0;
		p->ans_ns = p->data_clip;
	} else {
		p->n = 0;
	}
	path_takeover(p, wakee, waker, now);
	/*
	 * Its own wait, where what it waited for is known, for what it wakes in
	 * turn: an answer on a socket the process called out on or the client
	 * to send (woken by the runtime's thread for the socket), or a timer (Go says so when it parks; tokio
	 * when it wakes, request/../runtime/tokio_tasks.h).
	 */
	if (cr && p->parked_sk) {
		struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &p->parked_sk);

		if (c && (!p->sk_guess || c->rx_ns > p->park_ns)) {
			u32 kind = c->cls == CONN_DOWN ? TL_DOWN : TL_CLIENT;

			tl_credit(wakee, kind, p->park_ns, now, now - p->park_ns);
			p->tl_last[kind & 3] = now;
		}
	} else if (p->park_why == PARK_SLEEP) {
		tl_credit(wakee, TL_SLEEP, p->park_ns, now, now - p->park_ns);
		p->tl_last[TL_SLEEP] = now;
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
 * that wait, what its waker's path waited for a CPU (PARK_WAKER), what the
 * runtime had not looked for the data yet (PARK_BUSY), and what the thread
 * and the unit that passed the wake on waited for meanwhile, by kind
 * (PARK_WAKER_DISK and on; path_takeover). All are taken out of the wait's
 * reason: what is returned. `room`: what of the wait is the unit's own.
 */
static __always_inline u64 path_waker(struct req_state *req, const struct unit_path *p, u64 off,
				      u64 woken, u64 room)
{
	u64 waker, busy = 0, gc = 0, taken;

	if (!req || woken <= off)
		return 0;
	/* No more than the unit's own part of the wait (units.h: park_own). */
	if (room > woken - off)
		room = woken - off;
	waker = path_sum(p, off, woken);
	if (waker > room)
		waker = room;
#pragma unroll
	for (int i = 0; i < 2; i++) {
		u64 f = p->bfrom[i] > off ? p->bfrom[i] : off, t = p->bto[i] < woken ? p->bto[i] : woken;

		if (p->bto[i] && t > f)
			busy += t - f;
	}
	if (busy > room - waker)
		busy = room - waker;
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
	if (gc > room - waker - busy)
		gc = room - waker - busy;
	if (gc)
		__sync_fetch_and_add(&req->park[PARK_WAKER_GC], gc);
	taken = waker + busy + gc;
#pragma unroll
	for (int k = 0; k < TL_KINDS; k++) {
		u64 d = 0;

		if (p->tl_ns[k] && p->dto) {
			u64 f = p->dfrom > off ? p->dfrom : off, t = p->dto < woken ? p->dto : woken;

			if (t > f)
				d = p->tl_ns[k] < t - f ? p->tl_ns[k] : t - f;
		}
		if (d > room - taken)
			d = room - taken;
		if (d)
			__sync_fetch_and_add(&req->park[PARK_WAKER_DISK + k], d);
		taken += d;
	}
	return taken;
}

#endif
