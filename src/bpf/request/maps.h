/* SPDX-License-Identifier: (MIT OR GPL-2.0-only) */
/*
 * The types and tables requests are followed with that more than one part
 * uses. A table that one part alone uses is defined where it is used, with
 * its types; the scratch space of the programs is in scratch.h.
 */
#ifndef BLAME_REQUEST_MAPS_H
#define BLAME_REQUEST_MAPS_H

/* Only requests at least this slow are sent to user space. */
const volatile u64 req_slow_ns = 0;
/* Trace only the processes user space listed, not every one that accepts. */
const volatile u8 req_only_listed = 0;
/* --where: note where a request's goroutine or task waits (waits.h). */
const volatile u8 req_where = 0;

/* User space raises this whenever it changes REQ_PROCS. */
volatile u32 rt_gen = 1;

/*
 * Nonzero while user space is still attaching the programs. A connection
 * that begins meanwhile is not one followed from its first byte: the
 * programs that would have seen its first calls may not have been on yet
 * (the accepts' are attached before the reads' and writes', and the probes
 * of TLS libraries after both).
 */
volatile u32 req_attaching = 1;

/*
 * Zero once user space sums the run up: a request that would end from
 * there on stays in flight, so that what user space reads last (the records
 * of the requests that ended, then the counts) is of the same requests.
 */
volatile u32 req_running = 1;

/*
 * A bit per pid (its low 16 bits) that may be a traced process: set with its
 * entry in REQ_PROCS, never cleared. Lets the scheduler hook pass over the
 * threads of every other process without a lookup.
 */
#define PROC_BITS 65536
volatile u64 proc_bits[PROC_BITS / 64];

/* The agent is woken once for every this many unread bytes in the ring buffer. */
#define REQ_WAKE_BYTES (64 * 1024)
/* What one request takes in the ring buffer: the event and the record header. */
#define REQ_EVENT_BYTES (sizeof(struct request_event) + 8)

enum { CONN_CLIENT = 1, CONN_DOWN = 2 };

/* What a client-facing connection speaks, once that is known. */
enum { PROTO_UNKNOWN = 0, PROTO_HTTP1, PROTO_HTTP2 };
/* carrier.would_block. */
enum { WB_READ = 1, WB_WRITE };

/* What a thread's time is spent on, as far as the kernel can tell. */
enum seg {
	SEG_CPU = 0,
	SEG_RUNQ,
	SEG_BLK_DOWN,
	SEG_BLK_CLIENT,
	SEG_BLK_IO,
	SEG_BLK_MEM,
	SEG_BLK_OTHER,
	/* Waiting for a file service: NFS, SMB, FUSE, virtiofs (request/fsvc.h). */
	SEG_BLK_FSVC,
	/*
	 * Of the waits for a file service, those for a lock (a sleep in a
	 * lock's slow path, request/fsvc.h): mostly, another request's write
	 * or flush of the same file holds it.
	 */
	SEG_BLK_FSVC_LOCK,
	/*
	 * On a CPU, which was handling an interrupt meanwhile (a device's or a
	 * timer's handler, or the work those leave for right after: packets
	 * received, timers run out). The kernel counts that as the interrupted
	 * thread's own time on the CPU; it is not what the thread computed.
	 */
	SEG_IRQ,
	SEG_MAX,
};

struct seg_acc {
	u64 ns[SEG_MAX];
	/*
	 * Of ns[SEG_CPU]: inside a memory stall section (psi_memstall_enter to
	 * psi_memstall_leave), the kernel reclaiming or compacting memory for
	 * the thread, which waits for it. Its own CPU time, but what it waits
	 * for is memory. Not a part of its own: the loops over the parts stay
	 * as they are (one more is two more stack slots in programs that have
	 * none to spare).
	 */
	u64 reclaim_ns;
};

/*
 * Why a goroutine bound to a request was off every thread (Go, with probes):
 * what it parked for (runtime.gopark's reason, by kind), or, PARK_QUEUE, it
 * did not park but was taken off its thread (preempted, yielded, or back
 * from a syscall whose P was taken) and waited to be run again.
 */
enum park {
	PARK_QUEUE = 0,
	PARK_CHAN,
	PARK_SYNC,
	PARK_SLEEP,
	PARK_NET,
	PARK_GC,
	PARK_OTHER,
	/*
	 * tokio, which says nothing of why a task waits; what woke it does
	 * (runtime/tokio_tasks.h): another task (a channel, a lock, a join
	 * handle: not told apart), or the blocking pool finishing work.
	 */
	PARK_TASK,
	PARK_BLOCKING,
	/*
	 * Of a wait, after what it waited for was there: the units and threads
	 * that had to wake it waited to be run or for a CPU (request/path.h).
	 * The rest of the wait stays with its reason.
	 */
	PARK_WAKER,
	/*
	 * Of a wait, after what it waited for was there: the runtime's thread
	 * that would pass it on (Go's netpoll, tokio's I/O driver) had not
	 * looked for it yet, busy with other units (request/path.h).
	 */
	PARK_BUSY,
	/*
	 * Of a wait, after what it waited for was there: what had to wake it
	 * was itself stopped for the garbage collector (Go: a goroutine that
	 * allocates while a cycle ends waits for every P to stop), in the
	 * middle of getting to it (request/path.h).
	 */
	PARK_WAKER_GC,
	/*
	 * Of a wait, what the thread and the unit that passed the wake on
	 * waited for the disk meanwhile, themselves or through what woke them
	 * in turn: what it waited for was being read from, or flushed to, the
	 * disk (request/path.h: path_disk).
	 */
	PARK_WAKER_DISK,
	/*
	 * The same for an answer on a connection the process called out on (a
	 * downstream call, a peer): what had to wake it waited for that.
	 */
	PARK_WAKER_DOWN,
	/* The same for a timer: what had to wake it slept until one fired. */
	PARK_WAKER_SLEEP,
	/*
	 * The same for the client: what had to wake it waited for the client
	 * to send (the goroutine or task that reads the connection).
	 */
	PARK_WAKER_CLIENT,
	/*
	 * Waiting on a socket, its last call on it having found nothing to read
	 * or no room to write, where the socket is known: its request's own
	 * connection (the client to send more, or to take what was written),
	 * or one the process called out on (an answer). PARK_NET is what is
	 * left: any other socket, and a tokio task's where the socket is not
	 * known for sure.
	 */
	PARK_CLIENT,
	PARK_DOWN,
	PARK_MAX,
};
/* The first seven are request_event.parked_ns, the rest come after it. */
_Static_assert(PARK_MAX == 18,
	       "request_event.parked_ns, parked_task_ns, parked_blocking_ns, parked_waker_ns, "
	       "parked_busy_ns, parked_waker_gc_ns, parked_waker_disk_ns, parked_waker_down_ns, "
	       "parked_waker_sleep_ns, parked_waker_client_ns, parked_client_ns, parked_down_ns");

/*
 * What a thread or a unit waited for, kept over time so that what it wakes
 * can take it over (struct wait_tl below, request/path.h): the disk, an
 * answer on a connection the process called out on, a timer, the client to
 * send. In the order of PARK_WAKER_DISK and those after it.
 */
enum tl_kind { TL_DISK = 0, TL_DOWN, TL_SLEEP, TL_CLIENT, TL_KINDS };
_Static_assert(TL_KINDS == 4, "indexes are masked with 3");

/* What woke a sleeping thread. */
enum { WAKE_OTHER = 0, WAKE_CLIENT, WAKE_LISTEN, WAKE_DOWN };

/*
 * A connection as something that may outlive it remembers it (the goroutine
 * or task that read it, a library's object for it): where it is, and which
 * one it was. Without `id`, what is remembered of a closed connection names
 * the next one at its socket's address, whose stream ids start at 1 again.
 */
struct conn_ref {
	u64 sk;
	u64 id;
};

struct conn {
	u8 cls;
	/* Downstream socket: the call in progress mixes two requests. */
	u8 mixed;
	u8 proto;
	/* Followed from its first byte and never lost since: what it carried is all known. */
	u8 fresh;
	u32 tgid;
	u16 lport;
	u16 rport;
	/* Responses still to come for requests that could not be queued. */
	u32 skip;
	struct http_dir rx;
	struct http_dir tx;
	/* Requests queued and answered since the connection was first seen. */
	u32 pushed;
	u32 popped;
	/* Bit (n & 15): the n-th request is a HEAD. */
	u32 head_mask;
	/* Downstream socket: the call in progress was counted for owner_req (down_charge). */
	u8 charged;
	u8 _pad2;
	/* Bit (n & 15): the n-th request is a CONNECT. */
	u16 connect_mask;
	/* Ids of the requests awaiting a response, oldest at popped. */
	u64 queue[REQ_QUEUE];
	/* Client socket: readable since, with nothing read yet; 0 = not known. */
	u64 ready_ns;
	/*
	 * TLS: readable since, for the bytes the kernel has handed over as
	 * ciphertext and the library has not given out yet. The handshake's own
	 * arrival is not the first request's (ready_taken).
	 */
	u64 ready_last;
	u64 last_tx_ns;
	/* Downstream socket: the request the last call was made for. */
	u64 owner_req;
	/* The call's first write started at; 0 = no call seen. */
	u64 sent_ns;
	/* The first byte of its answer arrived at; 0 = not yet. */
	u64 answer_ns;
	/* The latest bytes of its answer arrived at. */
	u64 arrived_ns;
	/* Any socket: the latest bytes arrived at, whatever they were (0: none seen). */
	u64 rx_ns;
	/* Any socket: room to write came back at, for a writer that had found none (0: never seen). */
	u64 tx_room_ns;
	/* The request has been charged up to this read; 0 = nothing read yet. */
	u64 read_ns;
	/* ... and up to this arrival. */
	u64 read_arrived_ns;
	/* The answer's first byte as the first read took it (down_charge). */
	u64 read_answer_ns;
	/*
	 * HTTP/2: the two directions, the highest stream opened since they got
	 * in step (a loss starts it over), streams open now.
	 */
	struct h2_dir h2rx;
	struct h2_dir h2tx;
	u32 h2_max_sid;
	u32 h2_open;
	/*
	 * Client socket: TLS, its bytes taken from the TLS library's calls
	 * (tls/tls.h), not from the socket calls, which carry ciphertext.
	 */
	u8 tls;
	/* Its first bytes were looked at for a TLS handshake (TLS_UNREAD). */
	u8 tls_hello;
	/*
	 * Kernel TLS has the keys of these directions (KTLS_RX, KTLS_TX): on a
	 * connection left to a TLS library at its handshake (tls 2), their
	 * socket calls carry plaintext from then on.
	 */
	u8 ktls;
	/* HTTP/2: the agent was sent header blocks of it, and keeps what they said until told it is closed. */
	u8 h2_told;
	/* HTTP/2: the highest stream ever opened. */
	u32 h2_seen_sid;
	/*
	 * Downstream socket speaking HTTP/2: how often its frames could no
	 * longer be followed. The calls kept from before are of no stream
	 * seen since (DOWN_STREAMS).
	 */
	u32 h2d_gen;
	/*
	 * TLS taken apart by Go's crypto/tls (tls/go_tls.h): where the latest
	 * read of the socket ended, in memory (0: not known) and in the byte
	 * stream, and where in the byte stream the record last taken apart
	 * ends (rec_known: whether that is known).
	 */
	u32 raw_seq;
	u64 raw_end;
	u32 rec_seq;
	u8 rec_known;
	char rx_line[REQ_LINE_LEN];
	/*
	 * Which connection this is: where its socket is, by which it is found
	 * here, and a number no other one is given. The address is a later
	 * connection's as soon as this one is closed.
	 */
	struct conn_ref ref;
};

/* What a write of a response was of (request/core.h: resp_wrote). */
enum {
	RESP_PART = 0,
	RESP_BODY,
	RESP_HEAD,
};

struct req_state {
	/* The response as written so far: its first byte, the first of its body, the last (0: none yet). */
	u64 resp_ns;
	u64 resp_body_ns;
	u64 resp_last_ns;
	/* The longest time between two writes of it that follow one another, and when the first of the two was. */
	u64 resp_gap_ns;
	u64 resp_gap_at_ns;
	u64 start_ns;
	u64 ready_ns;
	u64 cgroup_id;
	struct unit_key first_unit;
	u32 tgid;
	u32 first_tid;
	u16 lport;
	u16 rport;
	u8 line_len;
	u8 flags;
	/* Over with its handler still waiting for its helpers (core.h: req_handler_settle). */
	u8 handler_waiting;
	/*
	 * A response that ends with the connection has been written to (http1.h:
	 * eof_body_written): what its units give it from here on is in `tail`,
	 * which is its own if it writes again, and no one's if it closes.
	 */
	u8 eof_tail;
	/* HTTP/2: the stream. */
	u32 stream_id;
	u32 _pad2;
	struct seg_acc acc;
	/* Given since its last write while eof_tail is set. */
	struct seg_acc tail;
	/* Time its unit spent off every thread, by why (enum park). */
	u64 park[PARK_MAX];
	/* And by where it was when it left (waits.h); what has no place there. */
	struct wait_at at[WAIT_PLACES];
	u64 at_other_ns;
	/* Of its waits, what came after the wake: at no place. */
	u64 at_run_ns;
	/* A wait still to be put there (core.h: req_handler_settle; waits.h: wait_settle). */
	u64 at_due_ns;
	/* Time of the units it spawned (SRC_SPAWN), kept apart. */
	struct seg_acc helper;
	u64 helpers;
	/*
	 * What the units it spawned waited for, by kind (enum tl_kind), their
	 * own waits and those taken over from what woke them: of a handler's
	 * wait for its helpers, what they were waiting for.
	 */
	u64 helper_wait[TL_KINDS];
	/* As of when its handler last left its thread (units.h: unit_off_note). */
	u64 helper_wait0[TL_KINDS];
	u64 observed_ns;
	u64 retro_ns;
	u64 down_wait_ns;
	u64 down_service_ns;
	u64 down_transfer_ns;
	u64 down_calls;
	/*
	 * Its latest call out: the downstream socket last written for it, and
	 * when that write began (0: none). A request with calls out on two
	 * sockets at once has only the later one here.
	 */
	u64 call_sk;
	u64 call_ns;
	char line[REQ_LINE_LEN];
	/* HTTP/2: the connection (conn.ref.id), as header events name it. */
	u64 conn;
	/*
	 * When the handler a runtime bound it to (SRC_RUNTIME) first ran for it;
	 * 0 = not yet, or not known exactly (no switch probes).
	 */
	u64 handler_on_ns;
	/*
	 * With handler_queued_known: of the time to handler_on_ns, what the
	 * handler waited for a thread: since it was spawned, if that was seen,
	 * every time it was runnable; otherwise from when it was made runnable
	 * (no sooner than the request's start) to that run of it.
	 */
	u64 handler_queued_ns;
	u64 handler_queued_known;
	/*
	 * When that handler was given another request while this one was in
	 * flight (a pooled handler moves on before the response is written): it
	 * left this one then. 0 = it did not.
	 */
	u64 handler_left_ns;
	/* HTTP/1, with REQ_F_TRACE: the trace id of its traceparent header. */
	u8 trace[16];
	/*
	 * How it ended, written by req_end() for req_end_of(): a global function
	 * is handed the request's id only (see there).
	 */
	u64 end_ns;
	struct unit_key end_unit;
	u32 end_tid;
	u16 end_status;
	u8 end_flags;
	u8 end_answered;
};

/* The bytes one socket call moved, as the protocol code is given them. */
struct call_data {
	u64 base[HTTP_SEGS];
	u64 len[HTTP_SEGS];
	u32 nseg;
	/* A vectored call had more segments than `base` holds. */
	u32 truncated;
	/* The vector itself, for a parser that walks all of it; 0 = one buffer. */
	u64 iov;
	u64 iovcnt;
	/* The vector is a copy in kernel memory (rs_tx_take), not the caller's. */
	u64 iov_kern;
	/* Bytes transferred. */
	u64 total;
};

/*
 * The user buffers of a vectored call, cut down to the bytes transferred. A
 * segment with no address stands for bytes that are counted but not seen.
 */
static __always_inline void call_iovecs(struct call_data *d, u64 iov, u64 count, u64 total)
{
	u64 left = total;

	for (int i = 0; i < HTTP_SEGS - 1; i++) {
		struct iovec v;

		if (i >= count || !left)
			break;
		if (bpf_probe_read_user(&v, sizeof(v), (void *)(iov + i * sizeof(v))))
			break;
		d->base[i] = (u64)v.iov_base;
		d->len[i] = v.iov_len < left ? v.iov_len : left;
		left -= d->len[i];
		d->nseg = i + 1;
	}
	d->iov = iov;
	d->iovcnt = count;
	if (left) {
		/* Present but not looked at: fine inside a body, a desync in headers. */
		d->truncated = 1;
		d->base[d->nseg & (HTTP_SEGS - 1)] = 0;
		d->len[d->nseg & (HTTP_SEGS - 1)] = left;
		d->nseg++;
	}
}

/*
 * Plaintext rustls took and no write has sent yet (tls/rustls.h): `n`
 * buffers of `total` bytes, each a pointer and a length as an iovec has
 * them. In the carrier of the thread that handed it over; by unit
 * (RS_PARKED) while the socket is full and its task may go on elsewhere.
 */
struct rs_parked {
	u64 vec[2 * RS_CHUNKS];
	u64 total;
	/* The socket that was full, which it is for; 0: not known, the unit's next write. */
	u64 sk;
	/* rustls's object of the connection, to tell two of a thread's apart. */
	u64 conn;
	u8 n;
	u8 _pad[7];
};

/*
 * Per-thread state, in task storage: it exists only for threads of traced
 * processes that made a socket call, costs no hash lookup to reach, and goes
 * away with the thread.
 */
struct carrier {
	/* Arguments of the call in flight; sc_nr 0 = none. */
	u64 sc_fd;
	u64 sc_a1;
	u64 sc_a2;
	u64 sc_a3;
	/* When a write was entered. */
	u64 sc_ns;
	u8 sc_nr;
	/* A wakeup has been recorded for the current sleep. */
	u8 woken;
	/* TCP state of the socket whose data woke it. */
	u8 wake_state;
	/* enum attr_source of the binding. */
	u8 source;
	/* What the kernel said the current sleep is for: a SEG_BLK_*, or 0. */
	u8 off_seg;
	/*
	 * The unit's last socket call found nothing to do, and it is about to
	 * park: WB_READ, nothing to read; WB_WRITE, no room to write (or a
	 * connection not made yet).
	 */
	u8 would_block;
	/*
	 * Depth of flush-to-disk calls (fsync and the like) on a filesystem
	 * backed by a block device the thread is inside: its sleeps there wait
	 * for the disk, though the kernel does not mark all of them so.
	 */
	u8 in_sync;
	/*
	 * Depth of waits for a file service the thread is inside: its sleeps
	 * there wait for a server or a process, not the disk (request/fsvc.h).
	 */
	u8 in_fsvc;
	/* The process's entry in REQ_PROCS, as of rt_gen. */
	u32 rt_gen;
	/*
	 * The functions of fsvc.h the thread is inside, as a stack: how deep,
	 * and at which depths one was a wait for a file service.
	 */
	u32 fsvc_levels;
	u8 fsvc_depth;
	/*
	 * Depth of flush calls (fsync and the like) on a file service the
	 * thread is inside: its sleeps there wait for the service, those for
	 * the file's lock while another thread writes or flushes it included.
	 */
	u8 in_sync_fsvc;
	/*
	 * Which of the two depths above the fsync or fdatasync call the thread
	 * is in raised (SYNC_*), to lower it on the way out, where the file is
	 * not known.
	 */
	u8 sync_sys;
	/* Depth of the lock slow paths of fsvc.h the thread is inside. */
	u8 in_lock;
	/*
	 * tokio, with PROC_F_PARK: the thread is in the I/O driver's turn
	 * (DRV_IO) or firing timers (DRV_TIME), or 0; it is polling a task of
	 * the blocking pool.
	 */
	u8 drv;
	u8 in_blocking;
	u8 _pad2[3];
	/* Go: where runtime.execute starts in this process, as its probe saw it (0: not yet). */
	u64 go_execute_pc;
	/* tokio, with --where: when the poll the thread is in began (request/waits.h: wait_from.poll). */
	u64 poll_ns;
	/*
	 * The time the round of firing timers this thread is in is for, in the
	 * time driver's ticks (runtime/tokio_tasks.h: up_tokio_timers).
	 */
	u64 timer_now;
	/*
	 * tokio, with --where: the task whose poll the thread last left: woken
	 * by it before it polls another, the task asked for that itself
	 * (runtime/tokio_tasks.h: up_tokio_wake).
	 */
	u64 left_task;
	/* tokio: the header of the task this thread polls (runtime/tokio_tasks.h: tokio_poll_leave). */
	u64 poll_hdr;
	/* tokio: the task this thread polls has left its waker with the runtime, to be woken once the poll is over (up_tokio_defer). */
	u64 deferred;
	/* tokio: the scheduler let go of the task this thread polls, inside the poll (up_tokio_release): it is over. */
	u64 poll_over;
	/*
	 * tokio: how many polls deep the thread is, and in the second, what of
	 * the first is to be had back when the second is over (a task polled
	 * inside another's poll: a runtime driven from a closure on the
	 * blocking pool, or from block_in_place). One level is kept: a poll
	 * deeper than that leaves the one it is in as the first does
	 * (runtime/tokio_tasks.h: tokio_poll_leave).
	 */
	struct unit_key outer_unit;
	u64 outer_hdr;
	u64 outer_deferred;
	u64 outer_over;
	u64 outer_poll_ns;
	u8 outer_blocking;
	u8 poll_depth;
	u8 _pad_poll[6];
	/*
	 * Go and tokio, with PROC_F_PARK: the unit this thread was put on at
	 * run_at (its id, run_unit) had been made runnable at run_woken (0:
	 * when, not seen) and, if it was seen spawned (at run_spawned; 0: not
	 * seen), had waited run_queued for a thread since, this wait included
	 * (request/path.h: path_run).
	 */
	u64 run_at;
	u64 run_woken;
	u64 run_unit;
	u64 run_queued;
	u64 run_spawned;
	/*
	 * Go: the runtime's m of this thread, once one was found that names
	 * the thread (runtime/go.h), and the thread's number as its process
	 * sees it, which is how an m names it (0: not looked up yet).
	 */
	u64 go_m;
	u32 go_tid;
	u32 _pad_go;
	/*
	 * When the latest wait on each of this thread's timelines ended
	 * (WAIT_TL; 0: it has none): whether a timeline is worth looking up
	 * for a wait that began at a given time. And the same for the unit it
	 * runs, the latest of its timelines, as of when it was put here.
	 */
	u64 tl_last[TL_KINDS];
	u64 utl_last;
	/* The thread's own number, as the agent numbers it (0: not said yet). */
	u32 self_tid;
	/* Its unit was taken by another thread while it waited for a CPU (units.h). */
	u8 taken;
	/* How many interrupts deep the thread's CPU is (req_irq_enter); 0: in none. */
	u8 irq_depth;
	/*
	 * Inside a memory stall section (req_mark_memstall): its time on a CPU
	 * is the kernel's reclaim for it (seg_acc.reclaim_ns). Kept across
	 * switches, as the kernel keeps the section open.
	 */
	u8 memstall;
	/* The slot of scratch this thread's program has claimed (scratch.h); 0: none, the first. */
	u8 scratch;
	/*
	 * Interrupt time (units.h): since when the stretch that is open has
	 * not been counted (0: none open, or not said yet), all that was
	 * counted while the thread was on its CPU, and how much of that has
	 * been charged. The programs on interrupts write the first two and
	 * nothing else of the thread's times; what charges CPU time
	 * (settle_cpu) writes the third.
	 */
	u64 irq_from;
	u64 irq_total;
	u64 irq_seen;
	struct proc_cfg rt;
	/*
	 * The unit last seen running on this thread: the thread itself, or what
	 * its runtime said at the last socket call or switch-out.
	 */
	struct unit_key unit;
	/* The request that unit is bound to; 0 = none. */
	u64 req_id;
	/* The client socket that request came in on. */
	u64 req_sk;
	/* On a CPU since; 0 = not running. */
	u64 on_ns;
	/* Asleep since; 0 = not asleep. */
	u64 off_ns;
	/* Runnable since, possibly with RUNQ_RACE; 0 = not waiting. */
	u64 runq_ns;
	u64 wake_sk;
	/* The request the waking thread was bound to. */
	u64 waker_req;
	/*
	 * Go: the request the unit was bound to when it entered newproc1, to be
	 * given to the goroutine newproc1 returns; 0 = none.
	 */
	u64 spawn_req;
	/* Time of the bound request not yet added to it. */
	struct seg_acc acc;
	/* Time while unbound, waiting to be claimed. */
	struct seg_acc pend;
	/*
	 * Not bound, and woken on purpose by a thread that worked for this
	 * request, itself bound to it or woken so in turn: the request the
	 * thread was handed work of, which it hands on to whom it wakes (a
	 * dispatcher between the thread that reads and the one that answers).
	 * 0: woken by something else since, or bound.
	 */
	u64 relay_req;
	/* Its last wait for a CPU: from when it was runnable to when it ran. */
	u64 rq_from;
	u64 rq_to;
	/* The socket of the last call that found nothing to do (would_block). */
	u64 wb_sk;
	/* The socket of the unit's last socket call that did something (0: none since it came on). */
	u64 last_sk;
	/*
	 * Its wait for a CPU now (request/proc_cpu.h): the CPU it is queued on,
	 * what threads of its own process had run there when it joined that
	 * queue, and what they ran on the queues it was on before.
	 */
	u64 rq_own0;
	u64 rq_own;
	/* The same for what that CPU was idle, and for its group's queue being throttled. */
	u64 rq_idle0;
	u64 rq_idle;
	u64 rq_limit0;
	u64 rq_limit;
	u32 rq_cpu;
	/* Those above are set: it is waiting, and was seen to start. */
	u8 rq_snap;
	u8 _pad4[3];
	/*
	 * The TLS library call in flight (tls/tls.h); tls_fn 0 = none: the
	 * session, the caller's buffer, where the _ex forms write the length,
	 * the socket a socket call made inside it went to, and the stack
	 * pointer at its entry.
	 */
	u64 tls_ssl;
	u64 tls_buf;
	u64 tls_outp;
	u64 tls_sk;
	/*
	 * When the socket call began that sent what a library's call is said
	 * to have written, where the library's return says so on another
	 * thread's time than the socket call's (tls/go_tls.h); 0: not known.
	 */
	u64 tls_began;
	u64 tls_sp;
	u8 tls_fn;
	/*
	 * rustls (tls/rustls.h): plaintext handed to the library to send whose
	 * socket is the next socket call's, if that is a write of the same unit:
	 * rs_tx buffers (0 = none) in rs_tx_p, of everything rustls took since
	 * the unit's last write; bytes past the buffers kept are counted, not
	 * seen. Copied when handed over: rustls's list of them is gone by the
	 * write. rs_tx_d: the same as the write's data will be given to the
	 * protocol code, made up once rustls has said how much it took of what
	 * it was offered (rs_tx_shape); until then rs_tx_n more buffers of
	 * rs_tx_want bytes are on offer behind them (want 0 = none), and how
	 * many of them it took is to be read at rs_tx_res where the call returns
	 * (0: from what it returns in a register), which the call was given as
	 * an argument (rs_tx_res_arg) or in the register for that.
	 */
	u8 rs_tx;
	u8 rs_tx_n;
	/* The socket was full: they wait for a write, whatever the thread's next socket call is. */
	u8 rs_tx_wait;
	u8 rs_tx_res_arg;
	/*
	 * tokio: the stream h2 last handed to the server in the poll the thread
	 * is in (runtime/rust_h2.h: up_rs_stream_out); 0: none. The task that
	 * poll spawns last before the next stream serves it: hyper calls the
	 * service first, which may spawn tasks of its own, then spawns the
	 * stream's (h2_out_child: the task id of the one bound so far; 0: none).
	 */
	u32 h2_out_sid;
	u64 h2_out_child;
	u64 rs_tx_want;
	u64 rs_tx_res;
	struct rs_parked rs_tx_p;
	struct call_data rs_tx_d;
	struct unit_key rs_tx_unit;
	/* The socket the thread last read from, and the unit that read it. */
	u64 rs_rd_sk;
	struct unit_key rs_rd_unit;
};

/*
 * BIND_TAKEN: another thread took the unit while the one it was on was off
 * its CPU, and counted that wait (unit_on). The two threads settle who
 * counts it by changing BIND_WAITING or BIND_ASLEEP, whichever does first.
 */
enum { BIND_OFF = 0, BIND_RUNNING, BIND_WAITING, BIND_ASLEEP, BIND_TAKEN };

/* What a unit that is not a thread is bound to, wherever it runs next. */
struct binding {
	u64 req_id;
	u64 req_sk;
	u8 source;
	/* Parked after a socket call that found nothing to do: it resumes by repeating the call. */
	u8 io_parked;
	/* Off every thread since off_ns (0 = on one), for that reason (enum park). */
	u8 off_why;
	/* A handler (SRC_RUNTIME) that has run since it was bound. */
	u8 ran;
	/* tokio: woken since it left its thread; off_ns is since then. */
	u8 woke;
	/* The wait up to the take was counted when the take was seen (unit_on). */
	u8 taken_paid;
	/* Its thread was inside a memory stall section since `since` (carrier.memstall). */
	u8 memstall;
	u8 _pad[1];
	/*
	 * A thread took the unit while the thread it was on (taken_from) had
	 * not said it had left it: since when. What that thread did and waited
	 * from then on was not the unit's.
	 */
	u64 taken_ns;
	u32 taken_from;
	/*
	 * What the thread it is on is doing with it, and since when, as that
	 * thread last said (BIND_*; 0 while it is on none): its request can end
	 * on another thread, which then counts the stretch still open.
	 */
	u32 doing;
	u64 since;
	u64 off_ns;
	/*
	 * The thread it was last seen put on (0: none yet). A thread learns late
	 * that it no longer runs a unit (at its next switch, or when it goes to
	 * sleep); by then another thread may run the unit, and it has not left.
	 */
	u32 on_tid;
	/*
	 * Of the time since `since`, what its thread's CPU spent handling
	 * interrupts while it ran the unit (ns; it stops counting at 4 s).
	 */
	u32 irq_open;
	/*
	 * All the time its request had been given when it left its thread
	 * (units.h: req_cov), with what its own thread still held for it. What
	 * the request is given beyond that until it is back was another of the
	 * request's units at work or waiting, and is not this one's wait again.
	 */
	u64 cov0;
	/*
	 * And all the time the units it spawned had been given: if they are
	 * given more while it is off its thread, it is waiting for them, not
	 * done (request/core.h: handler_times).
	 */
	u64 hcov0;
};

/* An HTTP/2 stream in flight: which request it is. */
struct stream_key {
	u64 sk;
	u32 sid;
	u32 _pad;
};

/* Connections, keyed by the address of their struct sock. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct conn);
} REQ_CONNS SEC(".maps");

u64 conn_next_id;

/*
 * A connection as it is first seen (conn_new), of class `cls`: followed from
 * its first byte, its parsers at a message start; otherwise they wait for one.
 */
static __always_inline void conn_begin(struct conn *c, u8 cls, bool followed)
{
	c->cls = cls;
	if (followed) {
		c->fresh = 1;
		c->rx.first = 1;
		c->rx.st = HS_START;
		c->tx.st = HS_START;
	} else {
		c->rx.st = HS_UNSYNC;
		c->tx.st = HS_UNSYNC;
	}
}

/* The connection `ref` was made of, if it is still there. */
static __always_inline struct conn *conn_of(const struct conn_ref *ref)
{
	struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &ref->sk);

	return c && c->ref.id == ref->id ? c : NULL;
}

/* The number of the connection at `sk`; 0 if it is not followed. */
static __always_inline u64 conn_id_at(u64 sk)
{
	struct conn *c = bpf_map_lookup_elem(&REQ_CONNS, &sk);

	return c ? c->ref.id : 0;
}

/* Requests in flight, keyed by request id. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct req_state);
} REQ_TABLE SEC(".maps");

/*
 * A call on a downstream connection that speaks HTTP/2: a stream this
 * process opened there, kept from the write of its HEADERS to the end of its
 * answer. Many are out on one connection at once, so they are not kept with
 * it. One whose connection closed or lost its frames first stays until the
 * map needs its place.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct down_stream_key);
	__type(value, struct down_stream);
} DOWN_STREAMS SEC(".maps");

/*
 * A task -> the downstream connection it last opened an HTTP/2 stream on:
 * the task that owns a connection writes the HEADERS of every call on it.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct unit_key);
	__type(value, struct conn_ref);
} DOWN_OPENER SEC(".maps");

/*
 * HTTP/2 streams in flight -> request id. One connection carries many, so
 * they are not kept with the connection.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct stream_key);
	__type(value, u64);
} REQ_STREAMS SEC(".maps");

/*
 * Without --pid: processes that accepted a connection and are not traced,
 * by tgid, for user space to look at (0), which takes up those it follows
 * by goroutine or task and leaves the rest here (1).
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u8);
} REQ_CANDIDATES SEC(".maps");

/* Traced processes, keyed by tgid. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, struct proc_cfg);
} REQ_PROCS SEC(".maps");

/*
 * Bindings of goroutines and tasks, which move between threads. An entry
 * goes when its unit leaves a thread with its request over (units.h), when
 * the unit ends (waits.h: unit_gone) and, for a request's own unit that is
 * off every thread when the request ends, with the request (core.h). Where
 * a runtime does not say that a unit ended, a unit that dies bound leaves
 * its entry behind; ids are not reused, so it is then only pushed out by
 * newer ones. Sized for spawned units: one request can leave several.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct unit_key);
	__type(value, struct binding);
} UNIT_BINDING SEC(".maps");

/*
 * The client-facing HTTP/2 connection a goroutine or task last read from
 * when the connection got in step or a stream was opened: the one that
 * owns the connection, as opposed to those that handle its streams.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct unit_key);
	__type(value, struct conn_ref);
} UNIT_READS SEC(".maps");

/*
 * A connection an HTTP/2 client of a probed library (grpc-go, net/http) reads
 * (request/h2c.h): when its latest arrivals came, by how far into the byte
 * stream they reached, and where its frames are, to tell when each
 * stream's data arrived.
 */
/*
 * Arrivals kept: a frame's is known while fewer than this many came after
 * it, which grows with the streams answered at once (128 in flight: up to
 * 195 by the time the reader handled a frame, in the acceptance test). A
 * power of two: the ring is searched by halving (h2c_arrival).
 */
#define H2C_ARR 256
#define H2C_ARR_STEPS 9
#define H2C_FRAMES 4096

struct h2c {
	/* Which connection (conn.ref.id; 0 if it is not followed): the next one at the address is not this. */
	u64 conn;
	u64 arr_t[H2C_ARR];
	u32 arr_seq[H2C_ARR];
	u32 arr_i;
	/* Bytes of the frame being read still to come in the next reads. */
	u32 skip;
	/* In step with its frames. */
	u8 synced;
	/* The walk's last DATA/HEADERS/CONTINUATION frame so far was of stream last_sid. */
	u8 last;
	/* The first part_n bytes of a frame header the last read ended in. */
	u8 part_n;
	u8 _pad;
	u8 part[8];
	u32 last_sid;
	/*
	 * How far into the byte stream arrivals are no longer known: those up
	 * to here came before the connection was followed, or were written
	 * over by later ones.
	 */
	u32 known_from;
	/*
	 * Bumped by every read whose frames were not all placed: a stream's
	 * place from before it may be older than its frame that read brought.
	 * Random to begin with (h2c_new).
	 */
	u32 gen;
	/* The first arrival since the last read (0: none). */
	u64 first_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	/* A client has few: each carries many streams. 3 KB each. */
	__uint(max_entries, 1024);
	__type(key, u64);
	__type(value, struct h2c);
} H2C_CONNS SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct carrier);
} REQ_CARRIER SEC(".maps");

u64 req_next_id;

/* The fd table holds this for every socket. */
extern const void socket_file_ops __ksym;

#endif
