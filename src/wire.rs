//! The wire format between the eBPF programs and user space.
//!
//! The kernel side defines the same types in C (`src/bpf/blame.h`).
//! Both sides assert the same sizes and offsets, so a change that is not
//! mirrored on the other side fails the build. Every type is `#[repr(C)]` with
//! explicitly sized fields and explicit padding. Any layout change must bump
//! [`EVENT_VERSION`].

/// Wire format version stamped into every [`EventHeader`].
///
/// The agent rejects records carrying a version it does not know rather than
/// reinterpreting their bytes. Bump this on any layout change.
pub const EVENT_VERSION: u16 = 10;

/// Bytes reserved for a cgroup path. Longer paths are truncated and counted in
/// [`Counter::CgroupPathTruncated`].
pub const CGROUP_PATH_LEN: usize = 512;

/// Bytes kept of a request line (`GET /path`). Longer ones are cut and
/// flagged with [`REQ_F_LINE_TRUNCATED`]; the query string is never kept.
pub const REQ_LINE_LEN: usize = 64;

/// Discriminant for the event body following an [`EventHeader`].
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    CgroupMkdir = 1,
    Request = 2,
    H2Headers = 3,
    H2Fields = 4,
    ConnClosed = 5,
}

impl EventKind {
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::CgroupMkdir),
            2 => Some(Self::Request),
            3 => Some(Self::H2Headers),
            4 => Some(Self::H2Fields),
            5 => Some(Self::ConnClosed),
            _ => None,
        }
    }
}

/// Common prefix of every event.
///
/// `netns_id` and `ifindex` are always zero on bare metal, but they are carried
/// from the start deliberately: they are what lets the agent deduplicate a
/// packet observed at several points along a container network path, and adding
/// fields to a wire struct after the fact is a compatibility problem.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventHeader {
    pub version: u16,
    pub kind: u16,
    pub cpu: u16,
    pub _pad: u16,
    /// `bpf_ktime_get_boot_ns`. Monotonic and inclusive of suspend, so it can be
    /// converted to wall clock with a single offset computed at startup.
    ///
    /// Never `bpf_ktime_get_ns`: that clock stops across suspend and cannot be
    /// aligned to wall clock.
    pub ts_boot_ns: u64,
    pub cgroup_id: u64,
    /// Reserved for Kubernetes deduplication; zero on bare metal.
    pub netns_id: u32,
    /// Reserved for Kubernetes deduplication; zero on bare metal.
    pub ifindex: u32,
    pub pid: u32,
    pub tid: u32,
}

/// A cgroup was created (`cgroup:cgroup_mkdir`). Carries the path while the
/// cgroup still exists, so it can be named after it is gone.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CgroupMkdirEvent {
    pub hdr: EventHeader,
    /// The new cgroup's id, the same value `bpf_get_current_cgroup_id` returns
    /// for its tasks.
    pub id: u64,
    /// Hierarchy id: separates cgroup v2 from any v1 hierarchies, whose ids
    /// come from a different numbering.
    pub root: i32,
    pub _pad2: u32,
    /// Relative to the hierarchy root, e.g. `/system.slice/ssh.service`.
    pub path: [u8; CGROUP_PATH_LEN],
}

/// What a runtime schedules: the thing a request is bound to. The kinds
/// without an adapter yet are reserved in the kernel-side header.
pub const UNIT_THREAD: u8 = 1;
pub const UNIT_GOROUTINE: u8 = 3;
pub const UNIT_TOKIO_TASK: u8 = 5;

/// What schedules a process's units: the kernel (threads)...
pub const RT_NONE: u8 = 1;
/// ... or a runtime whose state the kernel side reads.
pub const RT_GO: u8 = 2;
pub const RT_TOKIO: u8 = 3;

/// A traced process (value of the `REQ_PROCS` map), and how to read the unit
/// running on one of its threads. All zero: not looked at yet.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcCfg {
    pub runtime: u8,
    /// `PROC_F_*`.
    pub flags: u8,
    /// Go: offsets of `g.m`, `g.goid`, `m.g0`, `m.curg` and `m.gsignal`.
    pub go_g_m: u16,
    pub go_g_goid: u16,
    pub go_m_g0: u16,
    pub go_m_curg: u16,
    pub go_m_gsignal: u16,
    /// tokio: where the current task id is, relative to the thread pointer.
    pub tokio_task_id: i32,
    /// grpc-go: how the HTTP/2 stream id is read behind the stream pointer
    /// the server hands to a handler (`GRPC_ID_*`), and the offset in bytes.
    pub grpc_id_how: u8,
    /// grpc-go: the argument register that holds the decoded header frame in
    /// `operateHeaders` (0-based). 0: the decoded headers cannot be read.
    pub grpc_frame_arg: u8,
    pub grpc_id_off: u16,
    /// Rust (h2): where a `http::HeaderMap`'s entries keep their pointer and
    /// length, in the map. 0: not readable.
    pub rs_entries_ptr: u16,
    pub rs_entries_len: u16,
    /// Go: the number the agent gave the process's binary. What is read
    /// from a binary and looked up by its probes (which goroutine starts
    /// and semaphore waits are the runtime's own, what each wait reason is)
    /// is kept once for the binary, under this number, for however many
    /// processes run it. 0: none.
    pub go_bin: u32,
}

/// The key of a table that is looked up by a link-time address in a Go
/// binary (the kernel side's `struct go_addr_key`).
pub fn go_addr_key(addr: u64, bin: u32) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&addr.to_ne_bytes());
    key[8..12].copy_from_slice(&bin.to_ne_bytes());
    key
}

/// The key of the table of a Go binary's wait reasons (`struct go_wait_key`).
pub fn go_wait_key(bin: u32, reason: u32) -> [u8; 8] {
    let mut key = [0u8; 8];
    key[..4].copy_from_slice(&bin.to_ne_bytes());
    key[4..].copy_from_slice(&reason.to_ne_bytes());
    key
}

/// Probes in the process report every unit switch on its threads, so the
/// runtime is not asked which unit is running.
pub const PROC_F_UNIT_PROBES: u8 = 1;
/// Go: a probe where the scheduler puts a goroutine on a thread
/// (`runtime.execute`) reports every switch to one; switches away are seen
/// at the next of those or the next kernel event.
pub const PROC_F_GO_EXECUTE: u8 = 8;
/// Goroutines and tasks spawned by a unit bound to a request work for that
/// request. Go needs probes on goroutine creation for it.
pub const PROC_F_SPAWN: u8 = 2;
/// Go: probes say when a goroutine parks and why, and when it runs again
/// ([`RequestEvent::parked_ns`]).
pub const PROC_F_PARK: u8 = 4;
/// tokio, with [`PROC_F_PARK`]: the blocking pool's tasks are told by being
/// seen spawned there, not by the poll function they go through. Set when
/// the poll functions cannot be told apart by name (the legacy mangling
/// leaves their type arguments out).
pub const PROC_F_TOKIO_BLOCKING: u8 = 16;
/// The process's TLS library is read (`--tls`): a connection that begins
/// with a TLS handshake is not counted as unread ([`Counter::TlsUnread`]).
pub const PROC_F_TLS_READ: u8 = 32;
/// Go's `crypto/tls` is read: its calls in flight are kept by goroutine, and
/// a socket call made inside one shows its connection.
pub const PROC_F_GO_TLS: u8 = 64;
/// Go's HTTP/2 clients are probed where they handle a stream's frame: a
/// client connection is followed from its preface on.
pub const PROC_F_H2C: u8 = 128;

/// [`RequestEvent::parked`], by index: why the request's goroutine or task
/// was on no thread. `task` and `blocking` are tokio's: woken by another
/// task, and by the blocking pool. `waker_cpu`, Go's and tokio's: what was
/// waited for was there, and what had to wake the unit waited to be run or
/// for a CPU. `late`, Go's and tokio's: the data was there, and the runtime
/// had not looked for it yet. `waker_disk`, `waker_down`, `waker_sleep`, Go's
/// and tokio's: what had to wake the unit waited meanwhile for the disk, for
/// an answer on a connection the process called out on, for a timer, for
/// the client to send. `client` and `downstream`, Go's and tokio's: waiting
/// on a socket that is known, the request's own connection or one the
/// process called out on; `network` is any other.
pub const PARKED: [&str; 18] = [
    "runnable",
    "channel",
    "sync",
    "sleep",
    "network",
    "gc",
    "other",
    "task",
    "blocking",
    "waker_cpu",
    "late",
    "waker_gc",
    "waker_disk",
    "waker_down",
    "waker_sleep",
    "waker_client",
    "client",
    "downstream",
];

pub const GRPC_ID_NONE: u8 = 0;
/// A `u32` at the offset from the stream pointer.
pub const GRPC_ID_DIRECT: u8 = 1;
/// The stream starts with a pointer; a `u32` at the offset from that.
pub const GRPC_ID_BEHIND_PTR: u8 = 2;

impl ProcCfg {
    pub const fn threads() -> Self {
        Self {
            runtime: RT_NONE,
            flags: 0,
            go_g_m: 0,
            go_g_goid: 0,
            go_m_g0: 0,
            go_m_curg: 0,
            go_m_gsignal: 0,
            tokio_task_id: 0,
            grpc_id_how: GRPC_ID_NONE,
            grpc_frame_arg: 0,
            grpc_id_off: 0,
            rs_entries_ptr: 0,
            rs_entries_len: 0,
            go_bin: 0,
        }
    }

    /// The map value, in the kernel's layout.
    pub fn to_bytes(self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0] = self.runtime;
        out[1] = self.flags;
        out[16] = self.grpc_id_how;
        out[17] = self.grpc_frame_arg;
        out[18..20].copy_from_slice(&self.grpc_id_off.to_ne_bytes());
        out[20..22].copy_from_slice(&self.rs_entries_ptr.to_ne_bytes());
        out[22..24].copy_from_slice(&self.rs_entries_len.to_ne_bytes());
        out[2..4].copy_from_slice(&self.go_g_m.to_ne_bytes());
        out[4..6].copy_from_slice(&self.go_g_goid.to_ne_bytes());
        out[6..8].copy_from_slice(&self.go_m_g0.to_ne_bytes());
        out[8..10].copy_from_slice(&self.go_m_curg.to_ne_bytes());
        out[10..12].copy_from_slice(&self.go_m_gsignal.to_ne_bytes());
        out[12..16].copy_from_slice(&self.tokio_task_id.to_ne_bytes());
        out[24..28].copy_from_slice(&self.go_bin.to_ne_bytes());
        out
    }
}

/// An execution unit: `id` is the thread id for [`UNIT_THREAD`], the
/// goroutine id or the tokio task id for those kinds.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitKey {
    pub tgid: u32,
    pub kind: u8,
    pub _pad: [u8; 3],
    pub id: u64,
}

/// An HTTP/2 stream that was reset instead of answered: by the client (a call
/// cancelled, or past its deadline) ...
pub const REQ_F_RESET_CLIENT: u8 = 8;
/// ... or by the server (refused). Its end is the reset, and its times are
/// those up to then.
pub const REQ_F_RESET_SERVER: u8 = 16;
/// A runtime handed the request to a handler and probes reported its
/// switches: [`RequestEvent::before_handler_ns`] and
/// [`RequestEvent::after_handler_ns`] are known.
pub const REQ_F_HANDLER_TIMED: u8 = 32;
/// HTTP/1: the request had a `traceparent` header; its trace id is in
/// [`RequestEvent::trace`].
pub const REQ_F_TRACE: u8 = 64;
/// The request came over TLS: its bytes were taken from the TLS library's
/// calls (OpenSSL's `SSL_read` / `SSL_write`), not from the socket's.
pub const REQ_F_TLS: u8 = 128;

/// The request line did not fit in [`REQ_LINE_LEN`].
pub const REQ_F_LINE_TRUNCATED: u8 = 1;
/// The response had no length and ended when the connection closed.
pub const REQ_F_ENDED_BY_CLOSE: u8 = 2;
/// An HTTP/2 stream: there is no request line, and no time by thread.
pub const REQ_F_HTTP2: u8 = 4;

/// One finished request: from the first byte of the request read on a
/// client-facing socket to the last byte of the response written.
/// `hdr.ts_boot_ns` is the start; `hdr.pid`, `hdr.tid` and `hdr.cgroup_id`
/// are of the thread that read it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RequestEvent {
    pub hdr: EventHeader,
    pub req_id: u64,
    pub end_boot_ns: u64,
    /// When the socket became readable before the first read; 0 = not seen.
    pub ready_boot_ns: u64,
    /// The unit that read the request, and the one that wrote its last byte.
    pub first_unit: UnitKey,
    pub last_unit: UnitKey,
    /// Time of the units working for this request, by what they were doing.
    pub cpu_ns: u64,
    pub runq_ns: u64,
    /// Asleep until the request's own downstream socket had data.
    pub blocked_down_ns: u64,
    /// Asleep until the client sent more of the request.
    pub blocked_client_ns: u64,
    /// Asleep in the block layer: a disk read or write.
    pub blocked_io_ns: u64,
    /// Asleep because memory was short: reclaim, throttling, refault.
    pub blocked_mem_ns: u64,
    pub blocked_other_ns: u64,
    /// The same time split by how it was attributed: the unit read the
    /// request itself, or claimed the time when it wrote the response.
    pub observed_ns: u64,
    pub retro_ns: u64,
    /// Downstream calls made while a unit was bound to the request. A call
    /// runs from the start of the write on the downstream socket to the last
    /// read of its answer (wait). Of that: until the first byte of the answer
    /// arrived (service), and from then until the last byte arrived
    /// (transfer). The rest is the answer waiting to be read.
    pub down_wait_ns: u64,
    pub down_service_ns: u64,
    pub down_transfer_ns: u64,
    pub down_calls: u32,
    pub last_tid: u32,
    /// HTTP/2 ([`REQ_F_HTTP2`]): the stream the request was.
    pub stream_id: u32,
    /// With [`REQ_B_IN_FLIGHT`]: what the request's own goroutine or task
    /// is in the middle of ([`Open`]), and for [`Open::Off`] why: an index
    /// of [`PARKED`], or past it for a tokio task that has not been woken
    /// (what it waits for is known from what wakes it).
    pub open: u8,
    pub open_why: u8,
    pub _pad2: [u8; 2],
    pub lport: u16,
    pub rport: u16,
    pub status: u16,
    pub flags: u8,
    pub line_len: u8,
    pub line: [u8; REQ_LINE_LEN],
    /// The connection the request came in on: what [`H2Headers::conn`] names.
    pub conn: u64,
    /// Time of the units the request spawned, and of what they spawned, by
    /// what they were doing ([`PROC_F_SPAWN`]). They can run side by side,
    /// so this can add up to more than the latency.
    pub helper_cpu_ns: u64,
    pub helper_runq_ns: u64,
    pub helper_down_ns: u64,
    pub helper_client_ns: u64,
    pub helper_io_ns: u64,
    pub helper_mem_ns: u64,
    pub helper_other_ns: u64,
    /// Units spawned for the request.
    pub helpers: u32,
    /// `REQ_B_*`: what more is known of the fields.
    pub bits: u32,
    /// Asleep waiting for a file service (NFS, SMB, FUSE, virtiofs): the
    /// request's, and its spawned units'.
    pub blocked_fsvc_ns: u64,
    pub helper_fsvc_ns: u64,
    /// Go, with [`PROC_F_PARK`]: of the time the request's own goroutine
    /// was on no thread, by why ([`PARKED`]): waiting to be run again (it
    /// was preempted), parked on a channel, on a sync primitive, asleep,
    /// waiting for the network, for the garbage collector, for something
    /// else.
    pub parked_ns: [u64; 7],
    /// Of [`Self::blocked_fsvc_ns`] and [`Self::helper_fsvc_ns`]: asleep
    /// waiting for a lock (rwsem, mutex) while in a file service's call.
    pub blocked_fsvc_lock_ns: u64,
    pub helper_fsvc_lock_ns: u64,
    /// With [`REQ_F_HANDLER_TIMED`]: of the time no thread worked for the
    /// request, from its start to when the handler a runtime gave it to
    /// first ran, and from when that handler last left its thread to the
    /// end.
    pub before_handler_ns: u64,
    pub after_handler_ns: u64,
    /// With [`REQ_F_TRACE`] (HTTP/1): the trace id of the request's
    /// `traceparent` header.
    pub trace: [u8; 16],
    /// tokio, with [`PROC_F_PARK`]: of the time the request's own task was
    /// on no thread, until another task woke it, and until the blocking
    /// pool did.
    pub parked_task_ns: u64,
    pub parked_blocking_ns: u64,
    /// Go and tokio, with [`PROC_F_PARK`]: of the time the request's own
    /// unit was on no thread, after what it waited for was there, what the
    /// units and threads that had to wake it waited to be run or for a CPU.
    pub parked_waker_ns: u64,
    /// Of the same: the runtime's thread that would pass the data on (Go's
    /// netpoll, tokio's I/O driver) had not looked for it yet.
    pub parked_busy_ns: u64,
    /// Of the same: what had to wake it was itself stopped for the garbage
    /// collector (Go).
    pub parked_waker_gc_ns: u64,
    /// Of the same: what had to wake it waited for the disk while the unit
    /// waited. The sleeps of the thread that passed the wake on which the
    /// kernel marked as waits for the disk (an fsync's included), and those
    /// of what had woken that thread or its unit in turn: the disk shows
    /// through a lock, a blocking pool, a helper task, a worker's channel.
    pub parked_waker_disk_ns: u64,
    /// The same for an answer on a connection the process called out on (a
    /// downstream call, a peer): what had to wake the unit waited for that.
    pub parked_waker_down_ns: u64,
    /// The same for a timer: what had to wake the unit slept until one fired.
    pub parked_waker_sleep_ns: u64,
    /// The same for the client: what had to wake the unit waited for the
    /// client to send.
    pub parked_waker_client_ns: u64,
    /// On a CPU that was handling an interrupt meanwhile (a device's or a
    /// timer's handler, the work those leave for right after): the kernel
    /// counts it as the interrupted thread's time on the CPU, and it is not
    /// in [`Self::cpu_ns`]. The request's, and its spawned units'.
    pub irq_ns: u64,
    pub helper_irq_ns: u64,
    /// Of [`Self::cpu_ns`] (and [`Self::helper_cpu_ns`]): inside a memory
    /// stall section, the kernel reclaiming or compacting memory for the
    /// thread, which could not go on until it had.
    pub reclaim_ns: u64,
    pub helper_reclaim_ns: u64,
    /// With `--where`, where the kernel side follows why units wait
    /// ([`PROC_F_PARK`]): where in the program the request's own goroutine
    /// or task was when it left its thread to wait, and how long it was off
    /// for that; the places of the time in [`Self::parked_ns`] and the
    /// fields after it. An entry whose `stack` is 0 is unused.
    pub waited_at: [WaitAt; WAIT_PLACES],
    /// Waits at more places than are kept, or whose stack could not be.
    pub waited_elsewhere_ns: u64,
    /// Of the same waits, what came after the unit was woken, until it was
    /// run again: at no place, and in neither of the two above.
    pub waited_to_run_ns: u64,
    /// With [`REQ_B_HANDLER_RUNNABLE`]: of [`Self::before_handler_ns`], from
    /// when the handler was made runnable (spawned to run, or woken) to its
    /// first run for the request: it waited for a thread. The rest of it the
    /// request was not the handler's yet (the runtime's own units had not
    /// read it or handed it over).
    pub before_handler_runnable_ns: u64,
    /// With [`REQ_B_IN_FLIGHT`]: how long [`Self::open`] has lasted (`ns`),
    /// and with `--where`, for [`Open::Off`], the place it waits at.
    pub open_at: WaitAt,
    /// Off every thread waiting on a socket the unit's last call found
    /// nothing to read on, or no room to write: the request's own
    /// connection (its client).
    pub parked_client_ns: u64,
    /// The same on a connection the process called out on (an answer).
    pub parked_down_ns: u64,
    /// The response as the server wrote it (boot time): its first byte.
    /// 0: not yet, or not seen.
    pub resp_ns: u64,
    /// The first byte of its body.
    pub resp_body_ns: u64,
    /// The last written so far.
    pub resp_last_ns: u64,
    /// The longest time between two writes of the response that follow one
    /// another (ns; 0: fewer than two writes).
    pub resp_gap_ns: u64,
    /// When the first of those two writes was (boot time).
    pub resp_gap_at_ns: u64,
}

/// [`RequestEvent::bits`]: [`RequestEvent::before_handler_runnable_ns`] is known.
pub const REQ_B_HANDLER_RUNNABLE: u32 = 1;
/// [`RequestEvent::bits`]: the request has not ended. The record is what it
/// has come to up to [`RequestEvent::end_boot_ns`], when it was looked at.
pub const REQ_B_IN_FLIGHT: u32 = 2;

/// What the own unit of a request in flight is in the middle of
/// ([`RequestEvent::open`]). Running or waiting for a CPU, that time is in
/// the record's parts as well (on a CPU and in interrupts; the run queue). A
/// wait is in none of them, since what it is for is settled when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    Running,
    Runq,
    Asleep,
    /// On no thread.
    Off,
    /// Handed to a handler that has not run yet: since the request began.
    NotStarted,
}

impl Open {
    pub fn name(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Runq => "runq",
            Self::Asleep => "asleep",
            Self::Off => "off_thread",
            Self::NotStarted => "handler_not_started",
        }
    }
}

/// The places a request's unit waited at that are kept.
pub const WAIT_PLACES: usize = 8;
/// The other stacks kept of a wait that has several.
pub const WAIT_ALSO: usize = 3;

/// One place a request's goroutine or task waited at
/// ([`RequestEvent::waited_at`]).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct WaitAt {
    /// The id of its stack in the kernel side's table, plus one; 0: unused.
    pub stack: u32,
    /// tokio: the stacks of what else the task had its waker copied for in
    /// the same poll (the branches of a `select!`, a `join!`); 0: none.
    pub also: [u32; WAIT_ALSO],
    /// Where the function the stack was taken at the entry of returns to:
    /// the caller, which the stack lacks.
    pub caller: u64,
    pub ns: u64,
    /// tokio: the longest of its waits there, and what woke it from that
    /// one ([`Woken`]; 0: not seen), with the waking thread's stack (an id
    /// as `stack`) where another task or thread did.
    pub by_ns: u64,
    pub by_stack: u32,
    pub by: u8,
    pub _pad: [u8; 3],
}

/// What woke a tokio task from a wait ([`WaitAt::by`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    /// The time driver fired a timer.
    Timer,
    /// The I/O driver found a socket or another event source ready.
    Network,
    /// Another task, in the middle of what this one waited for.
    Task,
    /// A task of the blocking pool.
    Blocking,
    /// A thread that polls no task.
    Other,
    /// The thread that had just polled it, for the task itself: it asked
    /// to be run again (`yield_now`).
    Itself,
}

impl Woken {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Timer),
            2 => Some(Self::Network),
            3 => Some(Self::Task),
            4 => Some(Self::Blocking),
            5 => Some(Self::Other),
            6 => Some(Self::Itself),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Timer => "timer",
            Self::Network => "network",
            Self::Task => "task",
            Self::Blocking => "blocking",
            Self::Other => "other",
            Self::Itself => "itself",
        }
    }
}

/// [`H2Headers::bits`]: the first bytes of the frame's payload.
pub const H2H_FRAME_START: u8 = 1;
/// [`H2Headers::bits`]: the direction was followed from its first byte, so
/// its header blocks can be decoded.
pub const H2H_FROM_START: u8 = 2;
/// [`H2Headers::bits`]: of the call that got the direction in step by what
/// its bytes look like (frames from first to last, or ending a run of
/// them), not from its first byte. Such bytes may be a payload's (a body
/// that is frames itself): no header block of them is to be believed.
pub const H2H_PICKED_UP: u8 = 4;
/// [`H2Headers::bits`]: the first part since the direction got in step
/// (anew, after it was lost): the header compression state before it is not
/// this part's. `seq` goes on from the stretch before.
pub const H2H_IN_STEP: u8 = 8;

/// What precedes the bytes in an HTTP/2 header event: part of the payload of
/// a HEADERS or CONTINUATION frame on a client-facing connection, in the
/// order the bytes went by. `seq` counts the parts of one direction of one
/// connection, also those that could not be sent: a gap means the header
/// compression state of that direction is lost. A direction starts again at
/// 0 when it gets in step with a new connection.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H2Headers {
    pub hdr: EventHeader,
    /// Which connection: a number the kernel side gives each one when it is
    /// first seen, and never to another (not its socket's address, which the
    /// next connection has). The same in every event that names a connection.
    pub conn: u64,
    pub seq: u32,
    pub sid: u32,
    /// 0: from the client; 1: from the server.
    pub tx: u8,
    pub frame_type: u8,
    pub frame_flags: u8,
    pub bits: u8,
    pub len: u16,
    /// Bytes of the frame's payload still to come after these (capped).
    pub left: u16,
}

/// [`H2Fields::what`]: the request's headers.
pub const H2F_REQUEST: u8 = 1;
/// [`H2Fields::what`]: the response's status.
pub const H2F_RESPONSE: u8 = 2;
/// Bytes of the request's `:path` an [`H2Fields`] carries.
pub const H2F_PATH_LEN: usize = 112;

/// What a server process has decoded of one stream's headers, read in the
/// process itself, for a connection whose header blocks the agent cannot
/// decode (it was not followed from its first byte). The values are as the
/// process holds them: the reader checks their form.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct H2Fields {
    pub hdr: EventHeader,
    pub conn: u64,
    pub sid: u32,
    /// `H2F_*`.
    pub what: u8,
    /// `trace` holds the 32 hex digits of a traceparent's trace id.
    pub has_trace: u8,
    pub has_status: u8,
    /// Bytes of `path`; 0: no `:path`.
    pub path_len: u8,
    pub status: u32,
    pub _pad: u32,
    pub trace: [u8; 32],
    pub path: [u8; H2F_PATH_LEN],
}

/// A client-facing HTTP/2 connection the agent was sent [`H2Headers`] of is
/// closed: nothing more comes of it. After every other event of the
/// connection.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnClosedEvent {
    pub hdr: EventHeader,
    pub conn: u64,
}

/// Index into the per-CPU counter array shared by all programs.
///
/// Counters are the agent's own accounting of what it produced and what it
/// dropped. A silently lossy observability system is worse than none, so every
/// discard path must land in one of these.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    /// Events successfully committed to the ring buffer.
    EventsProduced = 0,
    /// Ring buffer reservations that failed because the buffer was full. This is
    /// the authoritative kernel-side drop count.
    RingbufFull = 1,
    /// A field could not be read out of a tracepoint record. The event is still
    /// emitted, with the unreadable field zeroed, so this counter is the only
    /// way to tell that part of it was fabricated rather than observed.
    FieldReadFailed = 2,
    /// cgroup paths that did not fit in [`CGROUP_PATH_LEN`].
    CgroupPathTruncated = 3,
    /// Requests whose first byte was read. Started = finished + aborted +
    /// those still in flight.
    ReqStarted = 4,
    ReqFinished = 5,
    /// The connection closed, or its parser lost track, before the response
    /// ended.
    ReqAborted = 6,
    /// The connection table is full; the connection is not tracked.
    ReqConnInsertFailed = 7,
    /// The request table is full; the request is not tracked.
    ReqInsertFailed = 8,
    /// The table of traced processes is full; the process is not traced.
    ReqProcInsertFailed = 9,
    /// More requests outstanding on one connection than its queue holds.
    ReqQueueFull = 10,
    /// A parser met bytes it cannot follow (not HTTP/1.x, headers longer
    /// than it scans per call, or data it cannot read) and waits for the next
    /// message start.
    ReqParseDesync = 11,
    /// A parser found a message start again.
    ReqParseResync = 12,
    /// A response ended with no request outstanding.
    ReqResponseUnmatched = 13,
    /// Time reported for a request that had already finished.
    ReqLateTime = 14,
    /// A vectored call had segments that could not be read (TLS records
    /// beyond those kept, an iovec that could not be fetched); they count
    /// as body bytes.
    ReqIovTruncated = 15,
    /// Per-thread state could not be allocated; the thread is not followed.
    ReqCarrierFailed = 16,
    /// The per-cgroup latency table is full; the request is not counted there.
    ReqGroupInsertFailed = 17,
    /// A connection switched protocols (101, e.g. to WebSocket); it is no
    /// longer parsed.
    ReqUpgraded = 18,
    /// A request wrote on a downstream connection while another request's
    /// answer was still outstanding there (pipelined or multiplexed); the
    /// calls involved are not timed.
    ReqDownMixed = 19,
    /// Times a runtime was asked which unit is running on a thread ...
    UnitRead = 20,
    /// ... and the answer did not hold together: the offsets are wrong for
    /// this build, or foreign code (cgo) was running.
    UnitReadInconsistent = 21,
    /// CPU time, in ns, during which a thread went from one unit to another
    /// with no kernel event in between; it is charged to no request.
    UnitCpuUnseenNs = 22,
    /// An HTTP/2 connection's frames could no longer be followed; its open
    /// streams are dropped (counted as aborted), and on a connection the
    /// process called out on, the calls in flight are not timed.
    ReqH2Lost = 23,
    /// The stream table is full; the stream is not tracked.
    ReqStreamInsertFailed = 24,
    /// A gRPC server handed a stream to a handler and the stream id read
    /// there cannot be one of the connection's: it was not read from where
    /// the stream id is. The handler's time is not attributed.
    GrpcHandoffUnmatched = 25,
    /// HTTP/2 streams that were reset instead of answered. They are reported
    /// like finished requests: started = finished + reset + aborted + those
    /// still in flight.
    ReqReset = 26,
    /// Goroutines and tasks bound to the request of the unit that spawned
    /// them ([`PROC_F_SPAWN`]).
    SpawnFollowed = 27,
    /// Time, in ns, of spawned units after their request had finished (work
    /// left running in the background), up to the unit's next switch:
    /// charged to no request. From then on the unit is not followed, and
    /// what it does is not counted here either.
    HelperLateNs = 28,
    /// A traced process's figures on a CPU had no room in the table of
    /// what each process ran and waited on each CPU: its threads' waits
    /// there, and what they ran there, are not counted.
    ProcCpuInsertFailed = 29,
    /// A probe in a server process was given a request's headers or its
    /// status, on a connection whose header blocks cannot be decoded here,
    /// and what it read there did not hold together: the request's method
    /// and trace id, or its status, are not known from the process.
    H2ProcessUnread = 30,
    /// Client connections whose bytes are taken from a TLS library's calls.
    TlsFollowed = 31,
    /// Calls of a TLS library whose socket is not known (its session was set
    /// up before the probes were there, and no socket call has shown it
    /// since): their bytes are not looked at.
    TlsNoSocket = 32,
    /// Client connections that began with a TLS handshake, in a process
    /// whose TLS library is not read (no `--tls`, or a library blame does not
    /// know): their requests are not seen. Those kernel TLS took up after
    /// the handshake ([`Counter::TlsKernel`]) are taken off when read.
    TlsUnread = 33,
    /// Client connections that began with a TLS handshake and that kernel TLS
    /// then took up: their plaintext goes through the socket calls.
    TlsKernel = 34,
    /// Reads of an HTTP/2 client connection followed by stream whose frames
    /// were not all placed (out of step: a frame header cut between reads,
    /// more frames than are walked, attached in the middle). Until in step
    /// again, its streams' waits are cut at the read's latest arrival.
    H2cUnsynced = 35,
    /// Frames such a client handled whose arrival was not known: the wait
    /// they end is cut at the read's latest arrival, short of their own.
    H2cUnplaced = 36,
    /// HTTP/2 client connections followed by stream.
    H2cFollowed = 37,
    /// With `--where`: waits of a request's unit whose stack could not be
    /// kept (the table of stacks was full, or two stacks fell on one
    /// entry); their time is in [`RequestEvent::waited_elsewhere_ns`].
    WaitStackFailed = 38,
    /// With `--where`: stacks walked by a binary's unwind rules.
    WaitUnwound = 39,
    /// Those of them that stopped before they were out of the binary's code
    /// (no rule for an address, memory that could not be read, deeper than
    /// is kept): kept as far as they go.
    WaitUnwindCut = 40,
    /// With `--where`, tokio: timers a request's task waited for that fired
    /// after they were due.
    TimerLate = 41,
    /// By how much, in all.
    TimerLateNs = 42,
    /// Responses written by a thread that had not read the request, whose
    /// time since it last had nothing to do was more than the request had
    /// lasted: what could only be from before the request was left out, the
    /// waits first, and what the request is given may not be what was its.
    ReqRetroClipped = 43,
    /// Calls of a TLS library's function whose plaintext, or how much of it
    /// the library took, was not at any place it is known to be given at:
    /// their bytes are not looked at, and the requests and responses they
    /// carry are not seen.
    TlsCallUnread = 44,
}

/// Number of slots in the counter array.
pub const COUNTER_MAX: u32 = 45;

impl Counter {
    pub const ALL: [Self; COUNTER_MAX as usize] = [
        Self::EventsProduced,
        Self::RingbufFull,
        Self::FieldReadFailed,
        Self::CgroupPathTruncated,
        Self::ReqStarted,
        Self::ReqFinished,
        Self::ReqAborted,
        Self::ReqConnInsertFailed,
        Self::ReqInsertFailed,
        Self::ReqProcInsertFailed,
        Self::ReqQueueFull,
        Self::ReqParseDesync,
        Self::ReqParseResync,
        Self::ReqResponseUnmatched,
        Self::ReqLateTime,
        Self::ReqIovTruncated,
        Self::ReqCarrierFailed,
        Self::ReqGroupInsertFailed,
        Self::ReqUpgraded,
        Self::ReqDownMixed,
        Self::UnitRead,
        Self::UnitReadInconsistent,
        Self::UnitCpuUnseenNs,
        Self::ReqH2Lost,
        Self::ReqStreamInsertFailed,
        Self::GrpcHandoffUnmatched,
        Self::ReqReset,
        Self::SpawnFollowed,
        Self::HelperLateNs,
        Self::ProcCpuInsertFailed,
        Self::H2ProcessUnread,
        Self::TlsFollowed,
        Self::TlsNoSocket,
        Self::TlsUnread,
        Self::TlsKernel,
        Self::H2cUnsynced,
        Self::H2cUnplaced,
        Self::H2cFollowed,
        Self::WaitStackFailed,
        Self::WaitUnwound,
        Self::WaitUnwindCut,
        Self::TimerLate,
        Self::TimerLateNs,
        Self::ReqRetroClipped,
        Self::TlsCallUnread,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::EventsProduced => "events_produced",
            Self::RingbufFull => "ringbuf_full",
            Self::FieldReadFailed => "field_read_failed",
            Self::CgroupPathTruncated => "cgroup_path_truncated",
            Self::ReqStarted => "req_started",
            Self::ReqFinished => "req_finished",
            Self::ReqAborted => "req_aborted",
            Self::ReqConnInsertFailed => "req_conn_insert_failed",
            Self::ReqInsertFailed => "req_insert_failed",
            Self::ReqProcInsertFailed => "req_proc_insert_failed",
            Self::ReqQueueFull => "req_queue_full",
            Self::ReqParseDesync => "req_parse_desync",
            Self::ReqParseResync => "req_parse_resync",
            Self::ReqResponseUnmatched => "req_response_unmatched",
            Self::ReqLateTime => "req_late_time",
            Self::ReqIovTruncated => "req_iov_truncated",
            Self::ReqCarrierFailed => "req_carrier_failed",
            Self::ReqGroupInsertFailed => "req_group_insert_failed",
            Self::ReqUpgraded => "req_upgraded",
            Self::ReqDownMixed => "req_down_mixed",
            Self::UnitRead => "unit_read",
            Self::UnitReadInconsistent => "unit_read_inconsistent",
            Self::UnitCpuUnseenNs => "unit_cpu_unseen_ns",
            Self::ReqH2Lost => "req_h2_lost",
            Self::ReqStreamInsertFailed => "req_stream_insert_failed",
            Self::GrpcHandoffUnmatched => "grpc_handoff_unmatched",
            Self::ReqReset => "req_reset",
            Self::SpawnFollowed => "spawn_followed",
            Self::HelperLateNs => "helper_late_ns",
            Self::ProcCpuInsertFailed => "proc_cpu_insert_failed",
            Self::H2ProcessUnread => "h2_process_unread",
            Self::TlsFollowed => "tls_followed",
            Self::TlsNoSocket => "tls_no_socket",
            Self::TlsUnread => "tls_unread",
            Self::TlsKernel => "tls_kernel",
            Self::H2cUnsynced => "h2c_unsynced",
            Self::H2cUnplaced => "h2c_unplaced",
            Self::H2cFollowed => "h2c_followed",
            Self::WaitStackFailed => "wait_stack_failed",
            Self::WaitUnwound => "wait_unwound",
            Self::WaitUnwindCut => "wait_unwind_cut",
            Self::TimerLate => "timer_late",
            Self::TimerLateNs => "timer_late_ns",
            Self::ReqRetroClipped => "req_retro_clipped",
            Self::TlsCallUnread => "tls_call_unread",
        }
    }

    /// Whether a non-zero value means observational data was lost or degraded.
    pub const fn is_loss(self) -> bool {
        match self {
            // Resyncs and unmatched responses follow attaching to connections
            // that were already open; truncated vectors are harmless in bodies.
            Self::EventsProduced
            | Self::ReqStarted
            | Self::ReqFinished
            | Self::ReqReset
            | Self::ReqParseResync
            | Self::ReqResponseUnmatched
            | Self::ReqIovTruncated
            | Self::ReqUpgraded
            | Self::ReqDownMixed
            | Self::UnitRead
            | Self::UnitCpuUnseenNs
            | Self::SpawnFollowed
            | Self::TlsFollowed
            | Self::TlsKernel
            | Self::H2cFollowed
            | Self::HelperLateNs
            | Self::WaitUnwound
            | Self::WaitUnwindCut
            | Self::TimerLate
            | Self::TimerLateNs => false,
            Self::RingbufFull
            | Self::FieldReadFailed
            | Self::CgroupPathTruncated
            | Self::ReqAborted
            | Self::ReqConnInsertFailed
            | Self::ReqInsertFailed
            | Self::ReqProcInsertFailed
            | Self::ReqQueueFull
            | Self::ReqParseDesync
            | Self::ReqLateTime
            | Self::ReqCarrierFailed
            | Self::ReqGroupInsertFailed
            | Self::ProcCpuInsertFailed
            | Self::UnitReadInconsistent
            | Self::ReqH2Lost
            | Self::ReqStreamInsertFailed
            | Self::GrpcHandoffUnmatched
            | Self::H2ProcessUnread
            | Self::TlsNoSocket
            | Self::TlsUnread
            | Self::H2cUnsynced
            | Self::H2cUnplaced
            | Self::WaitStackFailed
            | Self::ReqRetroClipped
            | Self::TlsCallUnread => true,
        }
    }
}

/// Number of buckets in the latency histograms: 0-3 us one bucket
/// each, then four equal buckets per power of two up to [`RUNQ_OVERFLOW_US`],
/// then one overflow bucket.
pub const RUNQ_BUCKETS: u32 = 97;

/// Waits at least this long (~33.5 s) land in the overflow bucket.
pub const RUNQ_OVERFLOW_US: u64 = 1 << 25;

/// Bucket for a wait of `delta_ns`, as the kernel side computes it: what
/// the tests put into a histogram of the kernel side's.
#[cfg(test)]
pub const fn runq_bucket(delta_ns: u64) -> u32 {
    let us = delta_ns / 1000;
    if us >= RUNQ_OVERFLOW_US {
        return RUNQ_BUCKETS - 1;
    }
    if us < 4 {
        return us as u32;
    }
    let top = 63 - us.leading_zeros();
    ((top - 1) << 2) | ((us >> (top - 2)) & 3) as u32
}

/// `[lo, hi)` in microseconds of bucket `k`; `hi` is `None` for the overflow
/// bucket.
pub const fn runq_bucket_range_us(k: u32) -> (u64, Option<u64>) {
    if k >= RUNQ_BUCKETS - 1 {
        return (RUNQ_OVERFLOW_US, None);
    }
    if k < 4 {
        return (k as u64, Some(k as u64 + 1));
    }
    let top = (k >> 2) + 1;
    let width = 1u64 << (top - 2);
    let lo = (1u64 << top) + (k & 3) as u64 * width;
    (lo, Some(lo + width))
}

// Mirrors the assertions in blame.h.
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<EventHeader>() == 40);
    assert!(offset_of!(EventHeader, ts_boot_ns) == 8);
    assert!(offset_of!(EventHeader, cgroup_id) == 16);
    assert!(offset_of!(EventHeader, pid) == 32);
    assert!(size_of::<CgroupMkdirEvent>() == 568);
    assert!(offset_of!(CgroupMkdirEvent, id) == 40);
    assert!(offset_of!(CgroupMkdirEvent, root) == 48);
    assert!(offset_of!(CgroupMkdirEvent, path) == 56);
    assert!(size_of::<ProcCfg>() == 28);
    assert!(offset_of!(ProcCfg, grpc_id_off) == 18);
    assert!(offset_of!(ProcCfg, rs_entries_ptr) == 20);
    assert!(offset_of!(ProcCfg, rs_entries_len) == 22);
    assert!(offset_of!(ProcCfg, tokio_task_id) == 12);
    assert!(size_of::<UnitKey>() == 16);
    assert!(offset_of!(UnitKey, id) == 8);
    assert!(size_of::<RequestEvent>() == 1088);
    assert!(offset_of!(RequestEvent, resp_ns) == 1048);
    assert!(offset_of!(RequestEvent, parked_client_ns) == 1032);
    assert!(offset_of!(RequestEvent, open_at) == 984);
    assert!(offset_of!(RequestEvent, before_handler_runnable_ns) == 976);
    assert!(offset_of!(RequestEvent, waited_at) == 576);
    assert!(offset_of!(RequestEvent, waited_elsewhere_ns) == 960);
    assert!(offset_of!(RequestEvent, waited_to_run_ns) == 968);
    assert!(size_of::<WaitAt>() == 48);
    assert!(offset_of!(RequestEvent, irq_ns) == 544);
    assert!(offset_of!(RequestEvent, reclaim_ns) == 560);
    assert!(offset_of!(RequestEvent, parked_task_ns) == 472);
    assert!(offset_of!(RequestEvent, parked_waker_disk_ns) == 512);
    assert!(offset_of!(RequestEvent, parked_waker_sleep_ns) == 528);
    assert!(offset_of!(RequestEvent, trace) == 456);
    assert!(offset_of!(RequestEvent, before_handler_ns) == 440);
    assert!(offset_of!(RequestEvent, blocked_fsvc_lock_ns) == 424);
    assert!(offset_of!(RequestEvent, parked_ns) == 368);
    assert!(offset_of!(RequestEvent, blocked_fsvc_ns) == 352);
    assert!(offset_of!(RequestEvent, helper_cpu_ns) == 288);
    assert!(offset_of!(RequestEvent, helpers) == 344);
    assert!(offset_of!(RequestEvent, conn) == 280);
    assert!(size_of::<H2Headers>() == 64);
    assert!(size_of::<ConnClosedEvent>() == 48);
    assert!(offset_of!(ConnClosedEvent, conn) == 40);
    assert!(size_of::<H2Fields>() == 208);
    assert!(offset_of!(H2Fields, trace) == 64);
    assert!(offset_of!(H2Fields, path) == 96);
    assert!(offset_of!(RequestEvent, req_id) == 40);
    assert!(offset_of!(RequestEvent, first_unit) == 64);
    assert!(offset_of!(RequestEvent, cpu_ns) == 96);
    assert!(offset_of!(RequestEvent, blocked_other_ns) == 144);
    assert!(offset_of!(RequestEvent, down_calls) == 192);
    assert!(offset_of!(RequestEvent, lport) == 208);
    assert!(offset_of!(RequestEvent, line) == 216);
};

/// Trim a NUL-padded fixed-size field down to its content.
fn nul_trimmed(buf: &[u8]) -> &[u8] {
    let end = match buf.iter().position(|&b| b == 0) {
        Some(i) => i,
        None => buf.len(),
    };
    &buf[..end]
}

/// Reinterpret the head of a record as `T`.
///
/// Returns `None` when the record is too short or misaligned; callers must treat
/// that as a malformed record rather than trusting the bytes. Sound for the
/// types in this module because they are `repr(C)` aggregates of integers and
/// byte arrays, for which every bit pattern is a valid value.
fn parse_prefix<T>(buf: &[u8]) -> Option<&T> {
    if buf.len() < size_of::<T>() {
        return None;
    }
    let ptr = buf.as_ptr().cast::<T>();
    if !ptr.is_aligned() {
        return None;
    }
    // SAFETY: length and alignment checked above; see the doc comment for why
    // any bit pattern is a valid `T`.
    Some(unsafe { &*ptr })
}

impl EventHeader {
    pub fn parse(buf: &[u8]) -> Option<&Self> {
        parse_prefix(buf)
    }
}

impl CgroupMkdirEvent {
    pub fn parse(buf: &[u8]) -> Option<&Self> {
        parse_prefix(buf)
    }

    pub fn path_bytes(&self) -> &[u8] {
        nul_trimmed(&self.path)
    }

    /// A path that filled the buffer may have been cut short.
    pub fn path_truncated(&self) -> bool {
        self.path_bytes().len() >= CGROUP_PATH_LEN - 1
    }
}

impl RequestEvent {
    pub fn parse(buf: &[u8]) -> Option<&Self> {
        parse_prefix(buf)
    }

    /// Method and path, without the query string.
    pub fn line_bytes(&self) -> &[u8] {
        &self.line[..(self.line_len as usize).min(REQ_LINE_LEN)]
    }

    /// Whether the request had not ended when the record was made.
    pub fn in_flight(&self) -> bool {
        self.bits & REQ_B_IN_FLIGHT != 0
    }

    /// In flight: what its own unit is in the middle of, and for how long.
    pub fn open(&self) -> Option<(Open, u64)> {
        let open = match self.open {
            1 => Open::Running,
            2 => Open::Runq,
            3 => Open::Asleep,
            4 => Open::Off,
            5 => Open::NotStarted,
            _ => return None,
        };
        self.in_flight().then_some((open, self.open_at.ns))
    }

    /// In flight, off every thread: why, if that is known yet.
    pub fn open_why(&self) -> Option<&'static str> {
        matches!(self.open(), Some((Open::Off, _)))
            .then(|| PARKED.get(usize::from(self.open_why)).copied())
            .flatten()
    }

    /// In flight: the wait its own unit is in, which is in none of the
    /// record's parts yet.
    pub fn open_wait_ns(&self) -> u64 {
        match self.open() {
            Some((Open::Asleep | Open::Off | Open::NotStarted, ns)) => ns,
            _ => 0,
        }
    }

    /// Up to its end, or for one in flight to when it was looked at.
    pub fn latency_ns(&self) -> u64 {
        self.end_boot_ns.saturating_sub(self.hdr.ts_boot_ns)
    }

    /// Whether time was attributed to the request: by a unit bound to it
    /// while it ran, or claimed when the response was written. A request
    /// printed with its time is one counted in its method's means.
    pub fn timed(&self) -> bool {
        self.observed_ns + self.retro_ns > 0
    }

    /// Why the request's own goroutine or task was on no thread, by
    /// [`PARKED`].
    pub fn parked(&self) -> [u64; 18] {
        let p = self.parked_ns;
        [
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            p[6],
            self.parked_task_ns,
            self.parked_blocking_ns,
            self.parked_waker_ns,
            self.parked_busy_ns,
            self.parked_waker_gc_ns,
            self.parked_waker_disk_ns,
            self.parked_waker_down_ns,
            self.parked_waker_sleep_ns,
            self.parked_waker_client_ns,
            self.parked_client_ns,
            self.parked_down_ns,
        ]
    }

    /// The trace id an HTTP/1 request's `traceparent` header carried, as
    /// it spells it: 32 lowercase hex digits.
    pub fn http1_trace(&self) -> Option<[u8; 32]> {
        if self.flags & REQ_F_TRACE == 0 {
            return None;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 32];
        for (i, byte) in self.trace.iter().enumerate() {
            out[2 * i] = HEX[usize::from(byte >> 4)];
            out[2 * i + 1] = HEX[usize::from(byte & 15)];
        }
        Some(out)
    }
}

impl H2Headers {
    /// The event's fixed part and the header-block bytes after it.
    pub fn parse(buf: &[u8]) -> Option<(&Self, &[u8])> {
        let head: &Self = parse_prefix(buf)?;
        let data = buf.get(size_of::<Self>()..size_of::<Self>() + head.len as usize)?;
        Some((head, data))
    }
}

impl H2Fields {
    pub fn parse(buf: &[u8]) -> Option<&Self> {
        parse_prefix(buf)
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(H2F_PATH_LEN)]
    }
}

impl ConnClosedEvent {
    pub fn parse(buf: &[u8]) -> Option<&Self> {
        parse_prefix(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runq_bucket_edges() {
        assert_eq!(runq_bucket(0), 0);
        assert_eq!(runq_bucket(999), 0);
        assert_eq!(runq_bucket(1_000), 1);
        assert_eq!(runq_bucket(3_999), 3);
        assert_eq!(runq_bucket(4_000), 4);
        assert_eq!(runq_bucket(7_999), 7);
        assert_eq!(runq_bucket(8_000), 8);
        assert_eq!(runq_bucket(9_999), 8);
        assert_eq!(runq_bucket(10_000), 9);
        assert_eq!(runq_bucket(1_024_000), 36); // 1024 us starts a power of two
        assert_eq!(runq_bucket((RUNQ_OVERFLOW_US - 1) * 1000), RUNQ_BUCKETS - 2);
        assert_eq!(runq_bucket(RUNQ_OVERFLOW_US * 1000), RUNQ_BUCKETS - 1);
        assert_eq!(runq_bucket(u64::MAX), RUNQ_BUCKETS - 1);
    }

    #[test]
    fn runq_bucket_ranges_tile_the_axis_and_match_the_index() {
        assert_eq!(runq_bucket_range_us(0), (0, Some(1)));
        assert_eq!(runq_bucket_range_us(36), (1024, Some(1280)));
        assert_eq!(
            runq_bucket_range_us(RUNQ_BUCKETS - 1),
            (RUNQ_OVERFLOW_US, None)
        );
        for k in 1..RUNQ_BUCKETS {
            assert_eq!(
                runq_bucket_range_us(k - 1).1,
                Some(runq_bucket_range_us(k).0)
            );
        }
        for k in 0..RUNQ_BUCKETS - 1 {
            let (lo, hi) = runq_bucket_range_us(k);
            assert_eq!(runq_bucket(lo * 1000), k);
            assert_eq!(runq_bucket(hi.unwrap() * 1000 - 1), k);
        }
    }

    #[test]
    fn runq_buckets_are_within_a_quarter_of_their_value() {
        for k in 8..RUNQ_BUCKETS - 1 {
            let (lo, hi) = runq_bucket_range_us(k);
            assert!((hi.unwrap() - lo) * 4 <= lo, "bucket {k}");
        }
    }

    #[test]
    fn counters_are_dense_and_named() {
        for (i, c) in Counter::ALL.iter().enumerate() {
            assert_eq!(*c as usize, i);
            assert!(!c.name().is_empty());
        }
        assert_eq!(Counter::ALL.len(), COUNTER_MAX as usize);
    }
}
