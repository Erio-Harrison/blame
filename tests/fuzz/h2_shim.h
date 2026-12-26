/*
 * What src/bpf/proto/http2.h needs to be built outside the kernel, for the
 * fuzz targets that run it as it is (h2.c, hpack/fuzz_targets/h2names.rs):
 * the types, the event it sends, and the helpers it calls. A header block
 * part it sends goes to h2_shim_output(), which the target defines.
 */
#ifndef BLAME_FUZZ_H2_SHIM_H
#define BLAME_FUZZ_H2_SHIM_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#undef __noinline
#define __noinline __attribute__((noinline))
#define HTTP_SEGS 4
#define H2_HDR_CHUNK 256
#define EVENT_VERSION 8
#define EVENT_H2_HEADERS 4
#define H2H_FRAME_START 1
#define H2H_FROM_START 2
#define H2H_PICKED_UP 4
#define BPF_RB_AVAIL_DATA 0
#define BPF_RB_NO_WAKEUP 1
#define BPF_RB_FORCE_WAKEUP 2
#define FOURCC(a, b, c, d) ((u32)(a) | ((u32)(b) << 8) | ((u32)(c) << 16) | ((u32)(d) << 24))
enum { FIELD_READ_FAILED, RINGBUF_FULL };
static int EVENTS;
static void bump(int k)
{
	(void)k;
}
struct event_header {
	u16 version, kind;
	u32 cpu;
	u32 _pad;
	u64 ts_boot_ns, cgroup_id, netns_id;
	u32 ifindex, pid, tid;
};
struct h2_headers_event {
	struct event_header hdr;
	u64 conn;
	u32 seq;
	u32 sid;
	u8 tx, frame_type, frame_flags, bits;
	u16 len, left;
	u8 data[H2_HDR_CHUNK];
};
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

/* 0: sent; otherwise not (a full ring buffer). */
static long h2_shim_output(struct h2_headers_event *e, u64 size);
static long bpf_ringbuf_output(void *m, void *data, u64 size, u64 flags)
{
	(void)m;
	(void)flags;
	return h2_shim_output(data, size);
}

#include "../../src/bpf/proto/http2.h"

#endif
