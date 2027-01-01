/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * Wire format shared with userspace. `src/wire.rs` defines the same types
 * in Rust; both sides assert the sizes and offsets below, so a change on one
 * side that is not mirrored on the other fails the build. Any layout change
 * must bump EVENT_VERSION.
 */
#ifndef BLAME_H
#define BLAME_H

#define EVENT_VERSION 10
#define CGROUP_PATH_LEN 512
/*
 * Run-queue histogram: 0-3 us one bucket each, then 4 linear buckets per power
 * of two up to 2^25 us (~33.5 s), then one overflow bucket.
 */
#define RUNQ_BUCKETS 97
#define RUNQ_OVERFLOW_US (1ULL << 25)
/* Bytes kept of a request line ("GET /path"); the query string is not kept. */
#define REQ_LINE_LEN 64
/* Bytes of an HTTP/2 header block carried by one event. */
#define H2_HDR_CHUNK 256

enum event_kind {
	EVENT_CGROUP_MKDIR = 1,
	EVENT_REQUEST = 2,
	EVENT_H2_HEADERS = 3,
	EVENT_H2_FIELDS = 4,
	EVENT_CONN_CLOSED = 5,
};

struct event_header {
	u16 version;
	u16 kind;
	u16 cpu;
	u16 _pad;
	/* bpf_ktime_get_boot_ns: includes suspend, so it maps to wall clock. */
	u64 ts_boot_ns;
	u64 cgroup_id;
	/* Reserved for Kubernetes deduplication; zero on bare metal. */
	u32 netns_id;
	u32 ifindex;
	u32 pid;
	u32 tid;
};

struct cgroup_mkdir_event {
	struct event_header hdr;
	u64 id;
	/* Hierarchy id; 0 is cgroup v2. */
	s32 root;
	u32 _pad2;
	char path[CGROUP_PATH_LEN];
};

/*
 * What a runtime schedules. Threads, goroutines and tokio tasks are
 * produced; the other values are reserved so the wire format does not change
 * when their adapters arrive.
 */
enum unit_kind {
	UNIT_THREAD = 1,
	/* The carrier runs the runtime's own code, not any unit. */
	UNIT_RUNTIME = 2,
	UNIT_GOROUTINE = 3,
	UNIT_VTHREAD = 4,
	UNIT_TOKIO_TASK = 5,
	UNIT_PY_CONTEXT = 6,
	UNIT_NODE_ASYNC = 7,
	UNIT_DOTNET_TASK = 8,
	UNIT_COROUTINE = 9,
};

struct unit_key {
	u32 tgid;
	u8 kind;
	u8 _pad[3];
	/* Thread: tid. */
	u64 id;
};

/* What schedules the execution units of a process. */
enum runtime {
	/* Not looked at yet: treated as RT_NONE until user space has. */
	RT_UNKNOWN = 0,
	/* The kernel: the unit is the thread. */
	RT_NONE = 1,
	RT_GO = 2,
	RT_TOKIO = 3,
};

/*
 * A traced process, and how to read the unit running on one of its threads.
 * User space fills this in from the process's binary.
 */
struct proc_cfg {
	u8 runtime;
	/* PROC_F_* */
	u8 flags;
	/* Go: offsets of g.m, g.goid, m.g0, m.curg and m.gsignal. */
	u16 go_g_m;
	u16 go_g_goid;
	u16 go_m_g0;
	u16 go_m_curg;
	u16 go_m_gsignal;
	/* tokio: where the current task id is, relative to the thread pointer. */
	s32 tokio_task_id;
	/*
	 * grpc-go: how the HTTP/2 stream id is read behind the stream pointer
	 * the server hands to a handler. GRPC_ID_*; the offset is in bytes.
	 */
	u8 grpc_id_how;
	/*
	 * grpc-go: the argument register (0-based, as go_arg counts) that holds
	 * the decoded header frame in (*http2Server).operateHeaders. 0: the
	 * decoded headers of this version cannot be read.
	 */
	u8 grpc_frame_arg;
	u16 grpc_id_off;
	/*
	 * Rust (h2): where the Vec of a http::HeaderMap's entries keeps its
	 * pointer and its length, in the map. 0: not readable.
	 */
	u16 rs_entries_ptr;
	u16 rs_entries_len;
	/*
	 * Go: the number the agent gave the process's binary: what its probes
	 * look up (SPAWN_SKIP, GO_SEMA_CALLER, GO_WAIT_KIND and the two link
	 * addresses) is kept once for the binary, for however many processes
	 * run it. 0: none.
	 */
	u32 go_bin;
};

/*
 * Probes in the process report every unit switch on its threads, so the
 * runtime is not asked which unit is running.
 */
#define PROC_F_UNIT_PROBES 1
/*
 * Goroutines and tasks spawned by a unit bound to a request work for that
 * request (SRC_SPAWN). Set where they can be followed: Go needs probes on
 * goroutine creation for it.
 */
#define PROC_F_SPAWN 2
/*
 * Go: probes say when a goroutine parks and why, and when it is run again:
 * where a request's goroutine was while on no thread (request_event.parked_ns).
 * tokio: probes say what woke a task (runtime/tokio_tasks.h).
 */
#define PROC_F_PARK 4
/*
 * Go: a probe where the scheduler puts a goroutine on a thread
 * (runtime.execute) reports every switch to one; switches away are seen at
 * the next of those or the next kernel event.
 */
#define PROC_F_GO_EXECUTE 8
/*
 * tokio, with PROC_F_PARK: a task of the blocking pool is one seen spawned
 * there (TOKIO_BLOCKING), not one polled through a poll function of the
 * pool's kind of task: user space could not tell those apart by name (the
 * legacy mangling leaves their type arguments out).
 */
#define PROC_F_TOKIO_BLOCKING 16
/*
 * The process's TLS library is read (--tls): a connection that begins with
 * a TLS handshake is not counted as unread (TLS_UNREAD).
 */
#define PROC_F_TLS_READ 32
/* setsockopt: kernel TLS's level, and its option that takes up reading. */
#define SOL_TLS 282
#define TLS_TX 1
#define TLS_RX 2
/* The cmsg of a kernel TLS record's type (TLS_SET_RECORD_TYPE on send, TLS_GET_ on receive). */
#define TLS_SET_RECORD_TYPE 1
#define TLS_GET_RECORD_TYPE 2
#define TLS_APPLICATION_DATA 23
#define KTLS_RX 1
#define KTLS_TX 2
/*
 * Go's crypto/tls is read: its calls in flight are kept by goroutine
 * (GO_TLS_CALLS), and a socket call made inside one shows its connection.
 */
#define PROC_F_GO_TLS 64
/*
 * Go's HTTP/2 clients are probed where they handle a stream's frame
 * (request/h2c.h): a client connection is followed from its preface on.
 */
#define PROC_F_H2C 128

enum {
	GRPC_ID_NONE = 0,
	/* A u32 at the offset from the stream pointer. */
	GRPC_ID_DIRECT = 1,
	/* The stream starts with a pointer; a u32 at the offset from that. */
	GRPC_ID_BEHIND_PTR = 2,
};

/* How a stretch of time came to be attributed to a request. */
enum attr_source {
	SRC_NONE = 0,
	/* The unit itself read the request. */
	SRC_OBSERVED = 1,
	/* The runtime's own record of a handoff. */
	SRC_RUNTIME = 2,
	/* A marker from an in-process component. */
	SRC_INPROC = 3,
	/* Claimed when the unit wrote the response. */
	SRC_RETRO = 4,
	/* Joined in userspace after the fact. */
	SRC_JOINED = 5,
	/* The parent unit's binding, read lazily. */
	SRC_LAZY_PARENT = 6,
	/* Inferred; never shown for a single request. */
	SRC_INFERRED = 7,
	/*
	 * Started by a unit bound to the request, while it was: a goroutine or
	 * task the request spawned. Its time is the request's helpers'.
	 */
	SRC_SPAWN = 8,
};

/* request_event.flags */
#define REQ_F_LINE_TRUNCATED 1
/* The response had no length and ended when the connection closed. */
#define REQ_F_ENDED_BY_CLOSE 2
/* An HTTP/2 stream: there is no request line, and no time by thread. */
#define REQ_F_HTTP2 4
/*
 * An HTTP/2 stream that was reset instead of answered: by the client (a
 * call cancelled, or past its deadline), or by the server (refused). Its
 * end is the reset, and its times are those up to then.
 */
#define REQ_F_RESET_CLIENT 8
#define REQ_F_RESET_SERVER 16
/*
 * A runtime handed the request to a handler and probes reported its
 * switches: before_handler_ns and after_handler_ns are known.
 */
#define REQ_F_HANDLER_TIMED 32
/* HTTP/1: the request had a traceparent header; request_event.trace holds its trace id. */
#define REQ_F_TRACE 64
/* The request came over TLS: its bytes were taken from the TLS library's calls. */
#define REQ_F_TLS 128

/*
 * One finished request: from the first byte of the request read on a
 * client-facing socket to the last byte of the response written.
 * hdr.ts_boot_ns is the start; hdr.pid/tid/cgroup_id are of the thread that
 * read it.
 */
/* The places a request's unit waited at that are kept (request_event.waited_at). */
#define WAIT_PLACES 8
/* The other stacks kept of a wait that has several (request/waits.h: wait_from.also). */
#define WAIT_ALSO 3

struct wait_at {
	/* Its stack's id in WAIT_FRAMES; 0: no place here. */
	u32 stack;
	/* What else the task had its waker copied for in that poll, the same way; 0: none. */
	u32 also[WAIT_ALSO];
	/*
	 * Where the function the stack was taken at the entry of returns to:
	 * its caller, which the stack lacks (a frame pointer walk from a
	 * function's entry starts at its caller's caller).
	 */
	u64 caller;
	u64 ns;
	/*
	 * tokio: what woke it from the longest of its waits there, which was
	 * that long (WOKEN_*; 0: not seen), and for a wake by another task
	 * or a thread of no driver, that thread's stack at the wake, an id as
	 * `stack`: where in its code it did what the task waited for.
	 */
	u64 by_ns;
	u32 by_stack;
	u8 by;
	u8 _pad[3];
};

/* wait_at.by: the time driver fired a timer, the I/O driver found a socket ready, a task, a task of the blocking pool, another thread. */
enum {
	WOKEN_TIMER = 1,
	WOKEN_NET = 2,
	WOKEN_TASK = 3,
	WOKEN_BLOCKING = 4,
	WOKEN_OTHER = 5,
	WOKEN_ITSELF = 6,
};

struct request_event {
	struct event_header hdr;
	u64 req_id;
	u64 end_boot_ns;
	/* When the socket became readable before the first read; 0 = not seen. */
	u64 ready_boot_ns;
	/* The unit that read the request, and the one that wrote its last byte. */
	struct unit_key first_unit;
	struct unit_key last_unit;
	/* Time of the units working for this request, by what they were doing. */
	u64 cpu_ns;
	u64 runq_ns;
	/* Asleep until the request's own downstream socket had data. */
	u64 blocked_down_ns;
	/* Asleep until the client sent more of the request. */
	u64 blocked_client_ns;
	/* Asleep in the block layer: a disk read or write. */
	u64 blocked_io_ns;
	/* Asleep because memory was short: reclaim, throttling, refault. */
	u64 blocked_mem_ns;
	u64 blocked_other_ns;
	/* The same time split by how it was attributed. */
	u64 observed_ns;
	u64 retro_ns;
	/*
	 * Downstream calls made while a unit was bound to the request. A call
	 * runs from the start of the write on the downstream socket to the last
	 * read of its answer (wait). Of that: until the first byte of the answer
	 * arrived (service), and from then until the last byte arrived
	 * (transfer). The rest is the answer waiting to be read.
	 */
	u64 down_wait_ns;
	u64 down_service_ns;
	u64 down_transfer_ns;
	u32 down_calls;
	u32 last_tid;
	/* HTTP/2 (REQ_F_HTTP2): the stream the request was. */
	u32 stream_id;
	/*
	 * REQ_B_IN_FLIGHT: what the request's own unit is in the middle of
	 * (OPEN_*), and for OPEN_OFF why (enum park, or OPEN_WHY_UNKNOWN).
	 */
	u8 open;
	u8 open_why;
	u8 _pad2[2];
	u16 lport;
	u16 rport;
	u16 status;
	u8 flags;
	u8 line_len;
	char line[REQ_LINE_LEN];
	/* The connection the request came in on: what h2_headers_event.conn names. */
	u64 conn;
	/*
	 * Time of the units the request spawned (SRC_SPAWN), and of what they
	 * spawned, by what they were doing, as for the unit serving it. They
	 * can run side by side, so this can add up to more than the latency.
	 */
	u64 helper_cpu_ns;
	u64 helper_runq_ns;
	u64 helper_down_ns;
	u64 helper_client_ns;
	u64 helper_io_ns;
	u64 helper_mem_ns;
	u64 helper_other_ns;
	/* Units spawned for the request. */
	u32 helpers;
	/* REQ_B_*: what more is known of the fields. */
	u32 bits;
	/*
	 * Asleep waiting for a file service (NFS, SMB, FUSE, virtiofs): the
	 * request's, and its spawned units'.
	 */
	u64 blocked_fsvc_ns;
	u64 helper_fsvc_ns;
	/*
	 * Go, with PROC_F_PARK: of the time the request's own goroutine was on
	 * no thread, by why: waiting to be run again (it was preempted), parked
	 * on a channel, on a sync primitive, asleep, waiting for the network,
	 * for the garbage collector, for something else (enum park).
	 */
	u64 parked_ns[7];
	/*
	 * Of blocked_fsvc_ns and helper_fsvc_ns: asleep waiting for a lock
	 * (rwsem, mutex) while in a file service's call.
	 */
	u64 blocked_fsvc_lock_ns;
	u64 helper_fsvc_lock_ns;
	/*
	 * With REQ_F_HANDLER_TIMED: of the time no thread worked for the
	 * request, from its start to when the handler a runtime gave it to
	 * first ran (the runtime's own units read it, and the handler waited to
	 * be run), and from when that handler last left its thread to the end
	 * (it was done; the runtime's own units wrote the response).
	 */
	u64 before_handler_ns;
	u64 after_handler_ns;
	/* With REQ_F_TRACE (HTTP/1): the trace id of the request's traceparent. */
	u8 trace[16];
	/*
	 * tokio, with PROC_F_PARK: of the time the request's own task was on
	 * no thread, until it was woken by another task, and by the blocking
	 * pool (enum park, past parked_ns).
	 */
	u64 parked_task_ns;
	u64 parked_blocking_ns;
	/*
	 * Go and tokio, with PROC_F_PARK: of the time the request's own unit was
	 * on no thread, after what it waited for was there, what the units and
	 * threads that had to wake it waited to be run or for a CPU (enum park,
	 * PARK_WAKER): its process was short of CPU, not what it waited for.
	 */
	u64 parked_waker_ns;
	/*
	 * Of the same, the time the runtime's thread that would pass the data on
	 * had not looked for it yet, busy with other units (PARK_BUSY).
	 */
	u64 parked_busy_ns;
	/*
	 * Of the same, the time what had to wake it was itself stopped for the
	 * garbage collector (PARK_WAKER_GC).
	 */
	u64 parked_waker_gc_ns;
	/*
	 * Of the same, what the thread and the unit that passed the wake on
	 * waited for the disk while the unit waited, themselves or through
	 * what woke them in turn (PARK_WAKER_DISK; request/path.h: path_disk):
	 * what it waited for was being read from, or flushed to, the disk.
	 */
	u64 parked_waker_disk_ns;
	/*
	 * The same for an answer on a connection the process called out on
	 * (PARK_WAKER_DOWN), and for a timer (PARK_WAKER_SLEEP).
	 */
	u64 parked_waker_down_ns;
	u64 parked_waker_sleep_ns;
	/* And for the client to send (PARK_WAKER_CLIENT). */
	u64 parked_waker_client_ns;
	/*
	 * On a CPU that was handling an interrupt meanwhile: not in cpu_ns. The
	 * request's, and its spawned units'.
	 */
	u64 irq_ns;
	u64 helper_irq_ns;
	/*
	 * Of cpu_ns (and helper_cpu_ns): inside a memory stall section, the
	 * kernel reclaiming or compacting memory for the thread.
	 */
	u64 reclaim_ns;
	u64 helper_reclaim_ns;
	/*
	 * With --where, Go and tokio with PROC_F_PARK: where in the program
	 * the request's own goroutine or task was when it left its thread to
	 * wait, and how long it was off for that (request/waits.h): the
	 * places of the time in parked_ns and the fields after it, of the
	 * waits that have one. No more than WAIT_PLACES of them; what was
	 * waited at others, or at one whose stack could not be kept, is
	 * waited_elsewhere_ns.
	 */
	struct wait_at waited_at[WAIT_PLACES];
	u64 waited_elsewhere_ns;
	/*
	 * Of the same waits, what came after the unit was woken, until it was
	 * run again: it waited for a thread of its runtime then, not at the
	 * place. In none of the two above.
	 */
	u64 waited_to_run_ns;
	/*
	 * With REQ_B_HANDLER_RUNNABLE: of before_handler_ns, from when the
	 * handler was made runnable (spawned to run, or woken) to its first
	 * run for the request: it waited for a thread. The rest of it the
	 * request was not the handler's yet (the runtime's own units had not
	 * read it or handed it over).
	 */
	u64 before_handler_runnable_ns;
	/*
	 * REQ_B_IN_FLIGHT: how long `open` has lasted (ns), and with --where,
	 * for OPEN_OFF, the place the unit waits at (stack, also, caller).
	 */
	struct wait_at open_at;
	/*
	 * Off every thread waiting on a socket: its own client's connection
	 * (PARK_CLIENT), one the process called out on (PARK_DOWN).
	 */
	u64 parked_client_ns;
	u64 parked_down_ns;
	/*
	 * The response as the server wrote it (boot time): its first byte, the
	 * first byte of its body, and the last written so far. 0: not yet, or
	 * not seen.
	 */
	u64 resp_ns;
	u64 resp_body_ns;
	u64 resp_last_ns;
	/*
	 * The longest time between two writes of the response that follow one
	 * another (ns; 0: fewer than two), and when the first of the two was
	 * (boot time).
	 */
	u64 resp_gap_ns;
	u64 resp_gap_at_ns;
};

/* request_event.bits: before_handler_runnable_ns is known. */
#define REQ_B_HANDLER_RUNNABLE 1
/*
 * The request has not ended: the record is what it has come to up to
 * end_boot_ns, when it was looked at (request/flight.h). It has no status,
 * no last unit and no time after its handler.
 */
#define REQ_B_IN_FLIGHT 2

/*
 * request_event.open. Running or waiting for a CPU, that time is in the
 * record's parts too (cpu_ns and irq_ns; runq_ns). A wait is in none of
 * them: what it is for is settled when it ends.
 */
enum {
	OPEN_NONE = 0,
	OPEN_RUNNING,
	OPEN_RUNQ,
	/* On its thread, asleep in the kernel. */
	OPEN_ASLEEP,
	/* On no thread. */
	OPEN_OFF,
	/* Handed to a handler that has not run yet: since the request began. */
	OPEN_NOT_STARTED,
};
/* tokio: a task that left its thread says nothing of what it waits for, until it is woken. */
#define OPEN_WHY_UNKNOWN 0xff

/* h2_headers_event.bits */
/* The first bytes of the frame's payload. */
#define H2H_FRAME_START 1
/* The direction was followed from its first byte, so its header blocks can be decoded. */
#define H2H_FROM_START 2
/*
 * Of the call that got a direction in step by what its bytes look like
 * (frames from first to last, or ending a run of them), not from its first
 * byte: they may be a payload's, and no header block of them is to be
 * believed.
 */
#define H2H_PICKED_UP 4
/*
 * The first part since the direction got in step (anew, after it was lost):
 * the header compression state before it is not this part's.
 */
#define H2H_IN_STEP 8

/*
 * Part of the payload of a HEADERS or CONTINUATION frame on a client-facing
 * HTTP/2 connection, in the order the bytes went by. `seq` counts the parts
 * of one direction of one connection, also those that could not be sent: a
 * gap means the header compression state of that direction is lost. It
 * never starts again on a connection, not when the direction gets in step
 * anew (H2H_IN_STEP says where): a stretch whose first parts are not sent
 * is a gap, and not taken for the one before going on.
 */
struct h2_headers_event {
	struct event_header hdr;
	/*
	 * Which connection: a number given to each when it is first seen, never
	 * to another (not its socket's address, which the next connection has).
	 * The same in every event that names a connection.
	 */
	u64 conn;
	u32 seq;
	u32 sid;
	/* 0: from the client; 1: from the server. */
	u8 tx;
	u8 frame_type;
	u8 frame_flags;
	u8 bits;
	u16 len;
	/* Bytes of the frame's payload still to come after these (capped). */
	u16 left;
	u8 data[H2_HDR_CHUNK];
};

/* h2_fields_event.what */
#define H2F_REQUEST 1
#define H2F_RESPONSE 2
/* Bytes of the request's :path carried by an h2_fields_event. */
#define H2F_PATH_LEN 112

/*
 * What a server process has decoded of the headers of one stream, read in the
 * process itself (see runtime/go_grpc.h, runtime/rust_h2.h). Sent only for
 * connections that were not followed from their first byte, whose header
 * blocks cannot be decoded here. The values are as the process holds them;
 * user space checks their form.
 */
struct h2_fields_event {
	struct event_header hdr;
	u64 conn;
	u32 sid;
	/* H2F_*. */
	u8 what;
	/* The trace field holds a traceparent's trace id. */
	u8 has_trace;
	u8 has_status;
	/* Bytes of path: 0 if the request had no :path. */
	u8 path_len;
	u32 status;
	u32 _pad;
	/* The 32 hex digits of the trace id. */
	char trace[32];
	char path[H2F_PATH_LEN];
};

/*
 * A client-facing HTTP/2 connection the agent was sent header blocks of
 * (h2_headers_event) is closed: nothing more comes of it. Sent after every
 * other event of the connection.
 */
struct conn_closed_event {
	struct event_header hdr;
	u64 conn;
};

/* Index into COUNTERS. Every discard path lands in one of these. */
enum counter {
	EVENTS_PRODUCED = 0,
	RINGBUF_FULL = 1,
	FIELD_READ_FAILED = 2,
	CGROUP_PATH_TRUNCATED = 3,
	/* Requests: started = finished + aborted + those still in flight. */
	REQ_STARTED = 4,
	REQ_FINISHED = 5,
	/* The connection closed, or its parser lost track, before the response ended. */
	REQ_ABORTED = 6,
	/* A table was full; the connection or request is not tracked. */
	REQ_CONN_INSERT_FAILED = 7,
	REQ_INSERT_FAILED = 8,
	REQ_PROC_INSERT_FAILED = 9,
	/* More requests outstanding on one connection than the queue holds. */
	REQ_QUEUE_FULL = 10,
	/* A parser met bytes it cannot follow; it waits for the next message start. */
	REQ_PARSE_DESYNC = 11,
	REQ_PARSE_RESYNC = 12,
	/* A response ended with no request outstanding. */
	REQ_RESPONSE_UNMATCHED = 13,
	/* Time reported for a request that had already finished. */
	REQ_LATE_TIME = 14,
	/* A vectored call had more segments than are read; the rest count as body. */
	REQ_IOV_TRUNCATED = 15,
	REQ_CARRIER_FAILED = 16,
	/* The per-cgroup latency table is full; the request is not counted there. */
	REQ_GROUP_INSERT_FAILED = 17,
	/* A connection switched protocols (101) or became a tunnel (a 2xx to a CONNECT); it is no longer parsed. */
	REQ_UPGRADED = 18,
	/*
	 * A request wrote on a downstream connection while another request's
	 * answer was still outstanding there (pipelined or multiplexed); the
	 * calls involved are not timed.
	 */
	REQ_DOWN_MIXED = 19,
	/* Times a runtime was asked which unit is running on a thread ... */
	UNIT_READ = 20,
	/*
	 * Times the runtime's own scheduler ran on a thread (Go: runtime.execute)
	 * and its memory did not name the thread: the offsets are wrong.
	 */
	UNIT_READ_INCONSISTENT = 21,
	/*
	 * CPU time, in ns, during which a thread went from one unit to another
	 * with no kernel event in between; it is charged to no request.
	 */
	UNIT_CPU_UNSEEN_NS = 22,
	/* An HTTP/2 connection's frames could no longer be followed; its open streams are dropped. */
	REQ_H2_LOST = 23,
	/* The stream table is full; the stream is not tracked. */
	REQ_STREAM_INSERT_FAILED = 24,
	/*
	 * A gRPC server handed a stream to a handler and the stream id read
	 * there cannot be one of the connection's: it was not read from where
	 * the stream id is. The handler's time is not attributed.
	 */
	GRPC_HANDOFF_UNMATCHED = 25,
	/*
	 * HTTP/2 streams that were reset instead of answered. They are reported
	 * like finished requests: started = finished + reset + aborted + those
	 * still in flight.
	 */
	REQ_RESET = 26,
	/* Goroutines and tasks bound to the request of the unit that spawned them. */
	SPAWN_FOLLOWED = 27,
	/*
	 * Time, in ns, of spawned units after their request had finished (work
	 * left running in the background), up to the unit's next switch:
	 * charged to no request. From then on the unit is not followed, and
	 * what it does is not counted here either.
	 */
	HELPER_LATE_NS = 28,
	/*
	 * A traced process's figures on a CPU had no room in PROC_CPU: its
	 * threads' waits there, and what they ran there, are not counted.
	 */
	PROC_CPU_INSERT_FAILED = 29,
	/*
	 * A probe in a server process was given a request's headers or its
	 * status, on a connection whose header blocks cannot be decoded here,
	 * and what it read there did not hold together (where the arguments
	 * are could not be told, or the stream is not the request's): the
	 * request's method and trace id, or its status, are not known from the
	 * process. The process's layout is not the one these probes know.
	 */
	H2_PROCESS_UNREAD = 30,
	/* Client connections whose bytes are taken from a TLS library's calls. */
	TLS_FOLLOWED = 31,
	/*
	 * Calls of a TLS library whose socket is not known (its session was set
	 * up before the probes were there, and no socket call has shown it
	 * since): their bytes are not looked at.
	 */
	TLS_NO_SOCKET = 32,
	/*
	 * Client connections that began with a TLS handshake, in a process
	 * whose TLS library is not read (no --tls, or a library blame does not
	 * know): their requests are not seen. Those of them kernel TLS took up
	 * after the handshake are counted again in TLS_KERNEL, and user space
	 * takes them off: their plaintext goes through the socket calls.
	 */
	TLS_UNREAD = 33,
	TLS_KERNEL = 34,
	/*
	 * Reads of an HTTP/2 client connection followed by stream (request/h2c.h)
	 * whose frames were not all placed: out of step with its frames (a frame
	 * header cut between reads, more frames than are walked, attached in the
	 * middle). Until it is in step again, its streams' waits are cut at the
	 * read's latest arrival.
	 */
	H2C_UNSYNCED = 35,
	/*
	 * Frames such a client handled whose arrival was not known: the read
	 * that brought them was not walked, or more than H2C_ARR arrivals came
	 * after theirs, or it came before the connection was followed. The
	 * wait it ends is cut at a later arrival, short of the frame's own.
	 */
	H2C_UNPLACED = 36,
	/* Client connections followed so (request/h2c.h). */
	H2C_FOLLOWED = 37,
	/*
	 * With --where: waits of a request's unit whose stack could not be
	 * kept (the table of stacks was full, or two stacks fell on one
	 * entry). Their time is in request_event.waited_elsewhere_ns.
	 */
	WAIT_STACK_FAILED = 38,
	/*
	 * With --where: stacks walked by a binary's unwind rules (waits.h),
	 * and those of them that stopped before they were out of the binary's
	 * code (no rule for an address, memory that could not be read, deeper
	 * than is kept): kept as far as they go.
	 */
	WAIT_UNWOUND = 39,
	WAIT_UNWIND_CUT = 40,
	/*
	 * With --where, tokio: timers a request's task waited for that fired
	 * late, and by how much in all (runtime/tokio_tasks.h): its wait up
	 * to when the timer was due is the timer's, the rest its runtime's.
	 */
	TIMER_LATE = 41,
	TIMER_LATE_NS = 42,
	/*
	 * Responses written by a thread that had not read the request, whose
	 * time since it last had nothing to do was more than the request had
	 * lasted: what could only be from before the request was left out, the
	 * waits first, and what the request is given may not be what was its.
	 */
	REQ_RETRO_CLIPPED = 43,
	/*
	 * Calls of a TLS library's function whose plaintext, or how much of it
	 * the library took, was not at any place it is known to be given at
	 * (tls/rustls.h): their bytes are not looked at, and the requests and
	 * responses they carry are not seen.
	 */
	TLS_CALL_UNREAD = 44,
	COUNTER_MAX = 45,
};

struct runq_hist {
	u64 bucket[RUNQ_BUCKETS];
};

#define ASSERT_LAYOUT(type, size) _Static_assert(sizeof(type) == size, #type " size")
#define ASSERT_OFFSET(type, field, off) \
	_Static_assert(__builtin_offsetof(type, field) == off, #type "." #field " offset")

ASSERT_LAYOUT(struct event_header, 40);
ASSERT_OFFSET(struct event_header, ts_boot_ns, 8);
ASSERT_OFFSET(struct event_header, cgroup_id, 16);
ASSERT_OFFSET(struct event_header, pid, 32);
ASSERT_LAYOUT(struct cgroup_mkdir_event, 568);
ASSERT_OFFSET(struct cgroup_mkdir_event, id, 40);
ASSERT_OFFSET(struct cgroup_mkdir_event, root, 48);
ASSERT_OFFSET(struct cgroup_mkdir_event, path, 56);
ASSERT_LAYOUT(struct unit_key, 16);
ASSERT_OFFSET(struct unit_key, id, 8);
ASSERT_LAYOUT(struct proc_cfg, 28);
ASSERT_OFFSET(struct proc_cfg, tokio_task_id, 12);
ASSERT_OFFSET(struct proc_cfg, grpc_id_off, 18);
ASSERT_OFFSET(struct proc_cfg, rs_entries_ptr, 20);
ASSERT_OFFSET(struct proc_cfg, rs_entries_len, 22);
ASSERT_OFFSET(struct proc_cfg, go_bin, 24);
ASSERT_LAYOUT(struct request_event, 1088);
ASSERT_OFFSET(struct request_event, req_id, 40);
ASSERT_OFFSET(struct request_event, first_unit, 64);
ASSERT_OFFSET(struct request_event, cpu_ns, 96);
ASSERT_OFFSET(struct request_event, blocked_other_ns, 144);
ASSERT_OFFSET(struct request_event, down_calls, 192);
ASSERT_OFFSET(struct request_event, stream_id, 200);
ASSERT_OFFSET(struct request_event, lport, 208);
ASSERT_OFFSET(struct request_event, line, 216);
ASSERT_OFFSET(struct request_event, conn, 280);
ASSERT_OFFSET(struct request_event, helper_cpu_ns, 288);
ASSERT_OFFSET(struct request_event, helpers, 344);
ASSERT_OFFSET(struct request_event, blocked_fsvc_ns, 352);
ASSERT_OFFSET(struct request_event, parked_ns, 368);
ASSERT_OFFSET(struct request_event, blocked_fsvc_lock_ns, 424);
ASSERT_OFFSET(struct request_event, before_handler_ns, 440);
ASSERT_OFFSET(struct request_event, trace, 456);
ASSERT_OFFSET(struct request_event, parked_task_ns, 472);
ASSERT_OFFSET(struct request_event, parked_waker_ns, 488);
ASSERT_OFFSET(struct request_event, parked_busy_ns, 496);
ASSERT_OFFSET(struct request_event, parked_waker_gc_ns, 504);
ASSERT_OFFSET(struct request_event, parked_waker_disk_ns, 512);
ASSERT_OFFSET(struct request_event, parked_waker_sleep_ns, 528);
ASSERT_OFFSET(struct request_event, parked_waker_client_ns, 536);
ASSERT_OFFSET(struct request_event, irq_ns, 544);
ASSERT_OFFSET(struct request_event, reclaim_ns, 560);
ASSERT_OFFSET(struct request_event, waited_at, 576);
ASSERT_OFFSET(struct request_event, waited_elsewhere_ns, 960);
ASSERT_OFFSET(struct request_event, waited_to_run_ns, 968);
ASSERT_OFFSET(struct request_event, before_handler_runnable_ns, 976);
ASSERT_OFFSET(struct request_event, parked_client_ns, 1032);
ASSERT_LAYOUT(struct h2_headers_event, 320);
ASSERT_OFFSET(struct h2_headers_event, data, 64);
ASSERT_LAYOUT(struct conn_closed_event, 48);
ASSERT_OFFSET(struct conn_closed_event, conn, 40);
ASSERT_LAYOUT(struct h2_fields_event, 208);
ASSERT_OFFSET(struct h2_fields_event, trace, 64);
ASSERT_OFFSET(struct h2_fields_event, path, 96);

#endif
