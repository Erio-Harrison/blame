/*
 * The kernel side's protocol code built outside the kernel, as it is, for
 * the fuzz targets that run it (h1req.c, h1resp.c, h1conn.c, h2.c; h2k.c
 * for hpack/fuzz_targets/h2names.rs): the parsers (src/bpf/proto/http1.h,
 * http2.h) and what drives them on a client connection
 * (src/bpf/request/http1.h, http2.h: on_client_data, which hands a call to
 * HTTP/2's h2_call or to HTTP/1's on_client_read and on_client_write), with
 * the kernel's own types (kernel.h, blame.h, request/maps.h), so that a
 * change there is a change here. What is not theirs is here:
 *
 * - the BPF helpers, over a few tables in memory: the scratch slots, the
 *   streams (REQ_STREAMS) and the requests (REQ_TABLE) of one connection;
 * - what a request is made of elsewhere (request/core.h, conn.h, units.h):
 *   a request begun, ended or given up is told to the target (shim_started,
 *   shim_ended, shim_aborted), and what threads did for it is not kept;
 * - a counter bumped is counted in shim_bumps; an HTTP/2 header block part
 *   sent to user space goes to h2_shim_output(), and a stream made a request
 *   of to h2_shim_opened();
 * - what the parsers do step by step is for the target to see, if it wants
 *   (shim_loop_seen).
 *
 * A table or helper the code reaches for that is not here aborts.
 */
#ifndef BLAME_FUZZ_SHIM_H
#define BLAME_FUZZ_SHIM_H
/* Before libc's headers: its types, and its struct iovec. */
#include "../../src/bpf/kernel.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEC(name)
#define __ksym
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define __array(name, val) typeof(val) *name[]
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#undef __noinline
#define __noinline __attribute__((noinline))
#define BPF_CORE_READ(p, f) ((p)->f)

#include "../../src/bpf/blame.h"

/* The ring buffer, which the HTTP/2 frame parser sends header block parts to. */
static struct {
	int unused;
} EVENTS;

/* 0: sent; otherwise not (a full ring buffer). */
static long h2_shim_output(struct h2_headers_event *e, u64 size);
/* A stream the kernel side made a request of. */
static void h2_shim_opened(u32 sid);
struct req_state;
/* A request begun (req_start), ended (req_end_mark: `req` as it is then), given up (req_abort). */
static void shim_started(u64 id);
static void shim_ended(u64 id, const struct req_state *req, u16 status, u8 flags);
static void shim_aborted(u64 id);
/* How often each counter was bumped since shim_reset(). */
static u32 shim_bumps[COUNTER_MAX];

static void bump(enum counter k)
{
	if (k == REQ_STREAM_INSERT_FAILED)
		abort();
	if ((unsigned)k < COUNTER_MAX)
		shim_bumps[k]++;
}

static long bpf_probe_read_user(void *dst, u32 n, const void *src)
{
	memcpy(dst, src, n);
	return 0;
}
#define bpf_probe_read_kernel bpf_probe_read_user

static u64 bpf_ringbuf_query(void *m, u64 f)
{
	(void)m;
	(void)f;
	return 0;
}

static long bpf_ringbuf_output(void *m, void *data, u64 size, u64 flags)
{
	(void)m;
	(void)flags;
	return h2_shim_output(data, size);
}

/*
 * What a target sees of the kernel side's loops (bpf_loop), which is where
 * the parsers step: each turn before (SHIM_STEP_BEFORE) and after
 * (SHIM_STEP_AFTER) it is taken, and the loop once it is over
 * (SHIM_LOOP_DONE), with its callback and context. NULL: nothing is seen.
 */
enum { SHIM_STEP_BEFORE, SHIM_STEP_AFTER, SHIM_LOOP_DONE };
static void (*shim_loop_seen)(void *fn, void *ctx, int when);

static long bpf_loop(u32 n, void *fn, void *ctx, u64 flags)
{
	long (*cb)(u32, void *) = fn;
	u32 i = 0;
	long stop = 0;

	(void)flags;
	while (i < n && !stop) {
		if (shim_loop_seen)
			shim_loop_seen(fn, ctx, SHIM_STEP_BEFORE);
		stop = cb(i++, ctx);
		if (shim_loop_seen)
			shim_loop_seen(fn, ctx, SHIM_STEP_AFTER);
	}
	if (shim_loop_seen)
		shim_loop_seen(fn, ctx, SHIM_LOOP_DONE);
	return i;
}

static u64 bpf_get_current_cgroup_id(void)
{
	return 1;
}

static void *bpf_map_lookup_elem(void *map, const void *key);
static long bpf_map_update_elem(void *map, const void *key, const void *value, u64 flags);
static long bpf_map_delete_elem(void *map, const void *key);
static long bpf_for_each_map_elem(void *map, void *fn, void *ctx, u64 flags);

/* Of request/core.h, request/conn.h, request/units.h, pidns.h: what is not the protocols'. */
struct conn;
struct carrier;
struct unit_key;
struct seg_acc;
static u64 req_start(const struct conn *c, const struct carrier *cr, u64 now, u64 ready,
		     u64 pid_tgid);
static void req_abort(u64 id);
static bool req_end_mark(u64 id, u64 end_ns, u16 status, u8 flags, const struct unit_key *last_unit,
			 u32 last_tid, bool answered);
static int req_handler_settle(u64 id);
/* When a response's bytes were written (request/core.h), which no target looks at. */
static int resp_wrote(u64 id, u64 now, u32 body)
{
	(void)id;
	(void)now;
	(void)body;
	return 0;
}
static int req_end_of(u64 id);
static u64 ready_take(struct conn *c);
static bool unit_moves(const struct unit_key *unit);
static u64 cur_pid_tgid(void)
{
	return 1ull << 32 | 1;
}
/* What a thread did for a request (units.h): which request it works for is kept, nothing else. */
static void bind_observed(struct carrier *cr, u64 req_id, u64 sk);
static void unbind(struct carrier *cr);
static int unbind_once(struct carrier *cr);
static bool req_add(u64 req_id, struct seg_acc *acc, u8 source);
static bool acc_empty(const struct seg_acc *acc)
{
	(void)acc;
	return true;
}
static u64 acc_total(const struct seg_acc *acc)
{
	(void)acc;
	return 0;
}
static void acc_add_to(struct seg_acc *to, const struct seg_acc *acc)
{
	(void)to;
	(void)acc;
}
static void acc_clear(struct seg_acc *acc)
{
	(void)acc;
}
/* Downstream connections' (request/http1.h: on_down_*), which are not run. */
static u64 works_for(struct carrier *cr);
static void call_mark(struct carrier *cr, u64 sk, u64 start);
static bool switches_exact(const struct carrier *cr);
/* And request/http2.h's h2d_call: the clock it reads, the unit's path (request/path.h). */
static u64 bpf_ktime_get_boot_ns(void);
static bool unit_own_call(const void *key);

#include "../../src/bpf/proto/http1.h"
#include "../../src/bpf/proto/http2.h"
#include "../../src/bpf/request/maps.h"
#include "../../src/bpf/request/scratch.h"
#include "../../src/bpf/request/http1.h"
#include "../../src/bpf/request/http2.h"

/* The tables: one connection's. */
#define SHIM_STREAMS 1024
#define SHIM_REQS 1024
static struct {
	struct stream_key key;
	u64 id;
	bool used;
} shim_streams[SHIM_STREAMS];
static struct {
	struct req_state req;
	u64 id;
	bool used;
} shim_reqs[SHIM_REQS];
static u64 shim_next_id;
static struct http_run shim_http_run;
static struct h2_run shim_h2_run;
static struct h2_walk shim_h2_walk;

/* Every table, request and count forgotten: a new connection. */
static __attribute__((unused)) void shim_reset(void)
{
	memset(shim_streams, 0, sizeof(shim_streams));
	for (int i = 0; i < SHIM_REQS; i++)
		shim_reqs[i].used = false;
	shim_next_id = 0;
	memset(shim_bumps, 0, sizeof(shim_bumps));
}

/* What the parsers keep between calls is the kernel's to set: not 0 by luck. */
static __attribute__((unused)) void shim_scratch_dirty(void)
{
	memset(&shim_http_run, 0x5a, sizeof(shim_http_run));
	memset(&shim_h2_run, 0x5a, sizeof(shim_h2_run));
	memset(&shim_h2_walk, 0x5a, sizeof(shim_h2_walk));
}

static int shim_stream_at(const struct stream_key *k)
{
	for (int i = 0; i < SHIM_STREAMS; i++)
		if (shim_streams[i].used && shim_streams[i].key.sk == k->sk &&
		    shim_streams[i].key.sid == k->sid)
			return i;
	return -1;
}

static int shim_req_at(u64 id)
{
	for (int i = 0; i < SHIM_REQS; i++)
		if (shim_reqs[i].used && shim_reqs[i].id == id)
			return i;
	return -1;
}

static void *bpf_map_lookup_elem(void *map, const void *key)
{
	int i;

	if (map == &REQ_SCRATCH_HTTP)
		return &shim_http_run;
	if (map == &REQ_SCRATCH_H2)
		return &shim_h2_run;
	if (map == &REQ_SCRATCH_H2_WALK)
		return &shim_h2_walk;
	if (map == &REQ_STREAMS)
		return (i = shim_stream_at(key)) < 0 ? NULL : &shim_streams[i].id;
	if (map == &REQ_TABLE)
		return (i = shim_req_at(*(const u64 *)key)) < 0 ? NULL : &shim_reqs[i].req;
	if (map == &UNIT_READS)
		return NULL;
	abort();
}

static long bpf_map_update_elem(void *map, const void *key, const void *value, u64 flags)
{
	const struct stream_key *k = key;
	int i;

	(void)flags;
	if (map == &UNIT_READS)
		return 0;
	if (map != &REQ_STREAMS)
		abort();
	if ((i = shim_stream_at(k)) < 0)
		for (i = 0; i < SHIM_STREAMS && shim_streams[i].used; i++)
			;
	if (i == SHIM_STREAMS)
		return -1;
	shim_streams[i].key = *k;
	shim_streams[i].id = *(const u64 *)value;
	shim_streams[i].used = true;
	h2_shim_opened(k->sid);
	return 0;
}

static long bpf_map_delete_elem(void *map, const void *key)
{
	int i;

	if (map != &REQ_STREAMS)
		abort();
	if ((i = shim_stream_at(key)) < 0)
		return -1;
	shim_streams[i].used = false;
	return 0;
}

static long bpf_for_each_map_elem(void *map, void *fn, void *ctx, u64 flags)
{
	long (*cb)(struct bpf_map *, struct stream_key *, u64 *, void *) = fn;
	long n = 0;

	(void)flags;
	if (map != &REQ_STREAMS)
		abort();
	for (int i = 0; i < SHIM_STREAMS; i++) {
		struct stream_key k;
		u64 id;

		if (!shim_streams[i].used)
			continue;
		k = shim_streams[i].key;
		id = shim_streams[i].id;
		n++;
		if (cb((struct bpf_map *)map, &k, &id, ctx))
			break;
	}
	return n;
}

static u64 req_start(const struct conn *c, const struct carrier *cr, u64 now, u64 ready,
		     u64 pid_tgid)
{
	int i;

	(void)c;
	(void)cr;
	(void)now;
	(void)ready;
	(void)pid_tgid;
	for (i = 0; i < SHIM_REQS && shim_reqs[i].used; i++)
		;
	if (i == SHIM_REQS)
		return 0;
	memset(&shim_reqs[i].req, 0, sizeof(shim_reqs[i].req));
	shim_reqs[i].id = ++shim_next_id;
	shim_reqs[i].used = true;
	bump(REQ_STARTED);
	shim_started(shim_reqs[i].id);
	return shim_reqs[i].id;
}

static void req_forget(u64 id)
{
	int i = shim_req_at(id);

	if (i >= 0)
		shim_reqs[i].used = false;
}

static void req_abort(u64 id)
{
	if (shim_req_at(id) < 0)
		return;
	req_forget(id);
	bump(REQ_ABORTED);
	shim_aborted(id);
}

static bool req_end_mark(u64 id, u64 end_ns, u16 status, u8 flags, const struct unit_key *last_unit,
			 u32 last_tid, bool answered)
{
	int i = shim_req_at(id);

	(void)end_ns;
	(void)last_unit;
	(void)last_tid;
	(void)answered;
	if (i < 0)
		return false;
	shim_ended(id, &shim_reqs[i].req, status, flags);
	return true;
}

static int req_handler_settle(u64 id)
{
	(void)id;
	return 0;
}

static int req_end_of(u64 id)
{
	req_forget(id);
	return 0;
}

static u64 ready_take(struct conn *c)
{
	(void)c;
	return 0;
}

static bool unit_moves(const struct unit_key *unit)
{
	(void)unit;
	return false;
}

static void bind_observed(struct carrier *cr, u64 req_id, u64 sk)
{
	(void)sk;
	cr->req_id = req_id;
}

static void unbind(struct carrier *cr)
{
	cr->req_id = 0;
}

static int unbind_once(struct carrier *cr)
{
	cr->req_id = 0;
	return 0;
}

static bool req_add(u64 req_id, struct seg_acc *acc, u8 source)
{
	(void)req_id;
	(void)acc;
	(void)source;
	return true;
}

static u64 works_for(struct carrier *cr)
{
	(void)cr;
	abort();
}

static void call_mark(struct carrier *cr, u64 sk, u64 start)
{
	(void)cr;
	(void)sk;
	(void)start;
	abort();
}

static bool switches_exact(const struct carrier *cr)
{
	(void)cr;
	abort();
}

static u64 bpf_ktime_get_boot_ns(void)
{
	abort();
}

static bool unit_own_call(const void *key)
{
	(void)key;
	abort();
}

#endif
