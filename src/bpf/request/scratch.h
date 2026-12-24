/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/* Where the programs put values that are too large for their stack. */
#ifndef BLAME_REQUEST_SCRATCH_H
#define BLAME_REQUEST_SCRATCH_H

/*
 * Per-CPU scratch: values too large for the stack. Only the socket-call
 * programs use them; those are tracepoint programs, which run with preemption
 * off, so a slot is never shared by two of them.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct conn);
} REQ_SCRATCH_CONN SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct req_state);
} REQ_SCRATCH_REQ SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct http_run);
} REQ_SCRATCH_HTTP SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct h2_run);
} REQ_SCRATCH_H2 SEC(".maps");

/* What h2_chain_iov() walks a vectored call with: kept off the stack, where the loop's every pass would be verified apart. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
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
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct call_data);
} REQ_SCRATCH_CALL SEC(".maps");

/* Per-CPU scratch for a task sample (too large for the stack). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct task_sample_event);
} REQ_SCRATCH_TASK SEC(".maps");

#endif
