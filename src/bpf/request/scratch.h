/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* Where the programs put values that are too large for their stack. */
#ifndef BLAME_REQUEST_SCRATCH_H
#define BLAME_REQUEST_SCRATCH_H

/*
 * Per-CPU scratch: values too large for the stack. The socket-call programs
 * use them; those are tracepoint programs, which run with preemption off, so
 * the first slot is never shared by two of them. A TLS library's probes feed
 * the same parsers from a uprobe, which a kernel that preempts its own code
 * (preempt=full, lazy) takes off its CPU in the middle like any other: the
 * thread that runs next there may make a socket call or be in the same probe,
 * and what the first had in the scratch was another's when it was back
 * (requests lost, streams mixed up). So such a program claims a slot of its
 * own on its CPU for as long as it runs (it cannot move to another: programs
 * run with migration off), and the parsers take the slot its thread has.
 */
#define SCRATCH_SLOTS 8

/* The slots claimed on this CPU, a bit each; never the first. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} SCRATCH_BUSY SEC(".maps");

/*
 * A slot of this CPU's scratch that no thread has, claimed; 0 if none is
 * free. Not static: the verifier checks it once, and its callers go on with
 * a number it does not know, not once for each slot it may be.
 */
__noinline int scratch_take(void)
{
	u32 zero = 0;
	u64 *busy = bpf_map_lookup_elem(&SCRATCH_BUSY, &zero);

	if (!busy)
		return 0;
	for (u32 i = 1; i < SCRATCH_SLOTS; i++) {
		u64 bit = 1ULL << i;

		if (!(__sync_fetch_and_or(busy, bit) & bit))
			return i;
	}
	return 0;
}

/* A slot of this CPU's scratch for the thread of `cr`, until scratch_release(); false if none is free. */
static __always_inline bool scratch_claim(struct carrier *cr)
{
	u32 slot = scratch_take();

	cr->scratch = slot & (SCRATCH_SLOTS - 1);
	return cr->scratch != 0;
}

static __always_inline void scratch_release(struct carrier *cr)
{
	u32 zero = 0;
	u64 *busy = bpf_map_lookup_elem(&SCRATCH_BUSY, &zero);
	u64 bit = 1ULL << (cr->scratch & (SCRATCH_SLOTS - 1));

	cr->scratch = 0;
	if (busy && bit != 1)
		__sync_fetch_and_and(busy, ~bit);
}

/* The slot of scratch the thread of `cr` works in. */
static __always_inline u32 scratch_of(const struct carrier *cr)
{
	return cr ? cr->scratch & (SCRATCH_SLOTS - 1) : 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct conn);
} REQ_SCRATCH_CONN SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct req_state);
} REQ_SCRATCH_REQ SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct http_run);
} REQ_SCRATCH_HTTP SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct h2_run);
} REQ_SCRATCH_H2 SEC(".maps");

/* What h2_chain_iov() walks a vectored call with: kept off the stack, where the loop's every pass would be verified apart. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct h2_walk);
} REQ_SCRATCH_H2_WALK SEC(".maps");

/*
 * The call a socket call's exit describes (call_exit): on its stack it took
 * a fifth of the 512 bytes the chain of frames under it shares, the parsers'
 * and the ends of requests'.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SCRATCH_SLOTS);
	__type(key, u32);
	__type(value, struct call_data);
} REQ_SCRATCH_CALL SEC(".maps");

#endif
