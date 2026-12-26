/*
 * The kernel side's HTTP/2 code built outside the kernel, as it is, for the
 * fuzz targets that run it (h2.c, h2k.c for hpack/fuzz_targets/h2names.rs):
 * the frame parser (src/bpf/proto/http2.h) and what drives it on a
 * connection (src/bpf/request/http2.h: h2_call, h2_sync, h2_round), with
 * the kernel's own types (kernel.h, blame.h, request/maps.h), so that a
 * change there is a change here. What is not theirs is here:
 *
 * - the BPF helpers, over a few tables in memory: the scratch slots, the
 *   streams (REQ_STREAMS) and the requests (REQ_TABLE) of one connection;
 * - what a request is made of elsewhere (request/core.h, conn.h, units.h):
 *   a stream that becomes a request and one that ends are told to the
 *   target (h2_shim_opened, h2_shim_ended), and nothing else is kept;
 * - a header block part sent to user space goes to h2_shim_output(), and
 *   bump(REQ_H2_LOST) to h2_shim_lost.
 *
 * A table or helper the code reaches for that is not here aborts.
 */
#ifndef BLAME_FUZZ_H2_SHIM_H
#define BLAME_FUZZ_H2_SHIM_H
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

#include "../../src/bpf/blame.h"

/* The ring buffer, which the frame parser sends header block parts to. */
static struct {
	int unused;
} EVENTS;

/* 0: sent; otherwise not (a full ring buffer). */
static long h2_shim_output(struct h2_headers_event *e, u64 size);
/* A stream the kernel side made a request of, and one it ended (h2_close). */
static void h2_shim_opened(u32 sid);
static void h2_shim_ended(u32 sid, u8 flags);
/* bump(REQ_H2_LOST): the call was given up, both directions are out of step. */
static int h2_shim_lost;

static void bump(enum counter k)
{
	if (k == REQ_H2_LOST)
		h2_shim_lost = 1;
	else if (k == REQ_STREAM_INSERT_FAILED)
		abort();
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

static long bpf_loop(u32 n, void *fn, void *ctx, u64 flags)
{
	long (*cb)(u32, void *) = fn;
	u32 i = 0;

	(void)flags;
	while (i < n)
		if (cb(i++, ctx))
			break;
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

/* Of request/core.h, request/conn.h, request/units.h, pidns.h: what is not HTTP/2's. */
struct conn;
struct carrier;
struct unit_key;
static u64 req_start(const struct conn *c, const struct carrier *cr, u64 now, u64 ready,
		     u64 pid_tgid);
static void req_abort(u64 id);
static bool req_end_mark(u64 id, u64 end_ns, u16 status, u8 flags, const struct unit_key *last_unit,
			 u32 last_tid, bool answered);
static int req_handler_settle(u64 id);
static int req_end_of(u64 id);
static u64 ready_take(struct conn *c);
static bool unit_moves(const struct unit_key *unit);
static u64 cur_pid_tgid(void)
{
	return 1ull << 32 | 1;
}

#include "../../src/bpf/proto/http1.h"
#include "../../src/bpf/proto/http2.h"
#include "../../src/bpf/request/maps.h"
#include "../../src/bpf/request/scratch.h"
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
static struct h2_run shim_h2_run;
static struct h2_walk shim_h2_walk;

/* Every table and every request forgotten: a new connection. */
static void h2_shim_reset(void)
{
	memset(shim_streams, 0, sizeof(shim_streams));
	for (int i = 0; i < SHIM_REQS; i++)
		shim_reqs[i].used = false;
	shim_next_id = 0;
	h2_shim_lost = 0;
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
	req_forget(id);
}

static bool req_end_mark(u64 id, u64 end_ns, u16 status, u8 flags, const struct unit_key *last_unit,
			 u32 last_tid, bool answered)
{
	int i = shim_req_at(id);

	(void)end_ns;
	(void)status;
	(void)last_unit;
	(void)last_tid;
	(void)answered;
	if (i < 0)
		return false;
	h2_shim_ended(shim_reqs[i].req.stream_id, flags);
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

#endif
