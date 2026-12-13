// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include "kernel.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "blame.h"
#include "pidns.h"
#include "arch.h"

/* Power-of-two multiple of the page size; the agent can override it. */
#define RINGBUF_BYTES (256 * 1024)

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, RINGBUF_BYTES);
} EVENTS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_MAX);
	__type(key, u32);
	__type(value, u64);
} COUNTERS SEC(".maps");

/* Per-CPU slots are not shared between CPUs, so no atomics. */
static __always_inline void bump(enum counter c)
{
	u32 key = c;
	u64 *slot = bpf_map_lookup_elem(&COUNTERS, &key);

	if (slot)
		*slot += 1;
}

static __always_inline void bump_by(enum counter c, u64 n)
{
	u32 key = c;
	u64 *slot = bpf_map_lookup_elem(&COUNTERS, &key);

	if (slot)
		*slot += n;
}

static __always_inline void fill_header(struct event_header *hdr, enum event_kind kind)
{
	u64 pid_tgid = cur_pid_tgid();

	hdr->version = EVENT_VERSION;
	hdr->kind = kind;
	hdr->cpu = bpf_get_smp_processor_id();
	hdr->_pad = 0;
	hdr->ts_boot_ns = bpf_ktime_get_boot_ns();
	hdr->cgroup_id = bpf_get_current_cgroup_id();
	hdr->netns_id = 0;
	hdr->ifindex = 0;
	hdr->pid = pid_tgid >> 32;
	hdr->tid = (u32)pid_tgid;
}

/*
 * A __data_loc field packs the payload's offset from the start of the record
 * (low 16 bits) and its length (high 16 bits).
 */
static __always_inline const void *data_loc(const void *ctx, u32 loc)
{
	return (const char *)ctx + (loc & 0xFFFF);
}

SEC("tracepoint/sched/sched_process_exec")
int sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	/* Built on the stack and copied in, so no reservation is held across reads. */
	struct exec_event event = {};
	long copied;

	fill_header(&event.hdr, EVENT_EXEC);
	event.old_pid = ctx->old_pid;
	if (bpf_get_current_comm(event.comm, sizeof(event.comm)))
		bump(FIELD_READ_FAILED);

	copied = bpf_probe_read_kernel_str(event.filename, sizeof(event.filename),
					   data_loc(ctx, ctx->__data_loc_filename));
	/* The count includes the NUL, so a full buffer means a longer source. */
	if (copied < 0)
		bump(FIELD_READ_FAILED);
	else if (copied == FILENAME_LEN)
		bump(FILENAME_TRUNCATED);

	if (bpf_ringbuf_output(&EVENTS, &event, sizeof(event), 0)) {
		bump(RINGBUF_FULL);
		return 0;
	}
	bump(EVENTS_PRODUCED);
	return 0;
}

/*
 * cgroup creation, so that a cgroup can still be named after it is removed:
 * its path is only readable from cgroupfs while it exists.
 */
SEC("tracepoint/cgroup/cgroup_mkdir")
int cgroup_mkdir(struct trace_event_raw_cgroup *ctx)
{
	/* Too large for the stack, so it is filled in place. */
	struct cgroup_mkdir_event *event = bpf_ringbuf_reserve(&EVENTS, sizeof(*event), 0);
	long copied;

	if (!event) {
		bump(RINGBUF_FULL);
		return 0;
	}
	fill_header(&event->hdr, EVENT_CGROUP_MKDIR);
	event->id = ctx->id;
	event->root = ctx->root;
	event->_pad2 = 0;
	copied = bpf_probe_read_kernel_str(event->path, sizeof(event->path),
					   data_loc(ctx, ctx->__data_loc_path));
	if (copied < 0) {
		bump(FIELD_READ_FAILED);
		bpf_ringbuf_discard(event, 0);
		return 0;
	}
	if (copied >= CGROUP_PATH_LEN)
		bump(CGROUP_PATH_TRUNCATED);
	bpf_ringbuf_submit(event, 0);
	bump(EVENTS_PRODUCED);
	return 0;
}

/* What the scheduler programs of request/ share. */

/*
 * Set in a start taken while the woken thread was still switching out: its
 * switch-out, which normally clears the start of a sleeping thread, comes
 * after the wakeup and must keep it.
 */
#define RUNQ_RACE (1ULL << 63)

static __always_inline u32 runq_bucket(u64 delta_ns)
{
	u64 us = delta_ns / 1000;
	u32 bits = 0, top;

	if (us >= RUNQ_OVERFLOW_US)
		return RUNQ_BUCKETS - 1;
	if (us < 4)
		return us;
	/* Bit length by halving; clang 18 cannot lower ctlz for BPF. */
	top = us;
	if (top >> 16) { bits += 16; top >>= 16; }
	if (top >> 8) { bits += 8; top >>= 8; }
	if (top >> 4) { bits += 4; top >>= 4; }
	if (top >> 2) { bits += 2; top >>= 2; }
	if (top >> 1) { bits += 1; top >>= 1; }
	/* bits = floor(log2(us)) >= 2; the two bits below the top pick the quarter. */
	return ((bits - 1) << 2) | ((us >> (bits - 2)) & 3);
}

/* Too large for the stack; never written. */
struct runq_hist runq_zero_hist;

/* Count one sample in `group`'s histogram of a per-group map. */
static __always_inline void hist_add(void *map, u64 group, u32 bucket, enum counter full)
{
	struct runq_hist *hist;

	if (bucket >= RUNQ_BUCKETS)
		return;
	hist = bpf_map_lookup_elem(map, &group);
	if (!hist) {
		if (bpf_map_update_elem(map, &group, &runq_zero_hist, BPF_ANY)) {
			bump(full);
			return;
		}
		hist = bpf_map_lookup_elem(map, &group);
		if (!hist)
			return;
	}
	hist->bucket[bucket] += 1;
}

static __always_inline u32 task_state(struct task_struct *p)
{
	if (bpf_core_field_exists(p->__state))
		return p->__state;
	return ((struct task_struct___pre514 *)p)->state;
}

static __always_inline bool runnable_now(struct task_struct *p)
{
	return task_state(p) == 0;
}

/* On the run queue: running, or queued after a preemption. */
static __always_inline bool queued(struct task_struct *p)
{
	if (!p->on_rq)
		return false;
	/* With delayed dequeue a sleeping thread can stay on the queue. */
	if (bpf_core_field_exists(p->se.sched_delayed) && p->se.sched_delayed)
		return false;
	return true;
}

#include "request/request.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";
