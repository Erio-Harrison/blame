//! Runtime adapters, user side: what a process's binary says about the
//! runtime inside it, and where the kernel side (`bpf/runtime/`) has to look
//! to learn which goroutine or task a thread is running.
//!
//! Nothing is guessed. A runtime that is not recognised, a version that has
//! not been checked, or a build without the symbols needed leaves the process
//! at thread level, and the note says why.
//!
//! One file per runtime; each answers for a binary it recognises, in the
//! order tried in [`inspect_image`]. A runtime's file also holds what is
//! probed of the libraries that run on it (grpc-go in `go.rs`; hyper and h2
//! in `tokio.rs` and `tasks.rs`), as `bpf/runtime/` does on the kernel side.

pub(crate) mod elf;
pub(crate) mod go;
mod tokio;

use std::path::Path;

use crate::wire::ProcCfg;

use elf::Elf;

/// A point in a process's binary where the kernel side wants a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeAt {
    /// Go: `runtime.execute`, where a goroutine is put on a thread.
    GoExecute,
    /// Go's HTTP/2 server (net/http, x/net/http2): `(*Framer).ReadFrame`, in
    /// the goroutine that reads a connection, for every frame.
    GoH2Read,
    /// Go's HTTP/2 server: `(*serverConn).runHandler`, in the goroutine
    /// serving a request.
    GoH2Handle,
    /// grpc-go: `(*Server).addConn`, once per connection.
    GoGrpcConn,
    /// grpc-go: `(*http2Server).operateHeaders`, in the goroutine that reads
    /// a connection, for every HEADERS frame.
    GoGrpcHeaders,
    /// grpc-go: `(*Server).handleStream`, in the goroutine serving a stream.
    GoGrpcHandle,
    /// grpc-go: `(*http2Server).writeStatus`, where a handler ends its stream.
    GoGrpcEnd,
    /// tokio: a `task::raw::poll` function; probed at entry and at return.
    TokioPoll,
    /// tokio: the same, for a task of the blocking pool.
    TokioPollBlocking,
    /// tokio: the multi-thread scheduler's `Handle::schedule_task`, where a
    /// woken task is put back on a run queue.
    TokioWake,
    /// tokio: the I/O driver's `Driver::turn`; probed at entry and at return.
    TokioIoTurn,
    /// tokio: the time driver's `Handle::process_at_time`, which fires
    /// timers; probed at entry and at return.
    TokioTimers,
    /// tokio: the time driver's `Handle::reregister`, which puts a timer on
    /// the wheel (when it is due and its entry the third and fourth
    /// arguments). Only with `--where`.
    TokioTimerSet,
    /// tokio: the time driver's `Handle::clear_entry`, which takes a dropped
    /// timer off the wheel (its entry the second argument). Only with
    /// `--where`.
    TokioTimerClear,
    /// tokio: `runtime::task::waker::clone_waker`, where a copy of a task's
    /// waker is made for what will wake it. Only with `--where`.
    TokioWakerClone,
    /// tokio: `<Arc<Handle> as task::Schedule>::release` (one per scheduler
    /// flavour), where the scheduler lets go of a task that is over, however
    /// it ended (the task the second argument).
    TokioRelease,
    /// tokio: `scheduler::defer::Defer::defer`, where a task leaves its
    /// waker with the runtime to be run again (`yield_now`, a used-up budget).
    TokioDefer,
    /// tokio: `AtomicWaker::register`, where a task says where it is to be
    /// woken for what a channel gets.
    TokioListen,
    /// tokio: `AtomicWaker::wake`, where a task has put something into a
    /// channel, whether or not the listener is then woken.
    TokioHandOver,
    /// tokio: `OwnedTasks::bind_inner`, where a spawned task is registered.
    TokioSpawn,
    /// tokio: `blocking::pool::Spawner::spawn_task`, where a closure given
    /// to `spawn_blocking` (and so every `tokio::fs` call) becomes a task.
    TokioSpawnBlocking,
    /// Go: `runtime.newproc1`, where a goroutine is created; probed at entry
    /// and at return.
    GoSpawn,
    /// Go: `runtime.gopark`, where a goroutine parks, and why.
    GoPark,
    /// Go: `runtime.ready`, where a parked goroutine is made runnable by
    /// another (a channel, a lock) or a timer.
    GoReady,
    /// Go: `runtime.injectglist`, where the goroutines netpoll found ready
    /// are made runnable.
    GoInject,
    /// A Go HTTP/2 client (grpc-go, net/http) handles a stream's DATA frame.
    GoH2ClientData,
    /// A Go HTTP/2 client (grpc-go, net/http) handles a stream's headers.
    GoH2ClientHeaders,
    /// Go: net/http's HTTP/2 client writes a request, in the goroutine
    /// started for that call.
    GoH2ClientWrite,
    /// grpc-go's client handles a stream's DATA frame, its headers.
    GoGrpcClientData,
    GoGrpcClientHeaders,
    /// grpc-go's client writes a message of a call, in the goroutine that makes it.
    GoGrpcClientWrite,
    /// grpc-go's client closes a stream.
    GoGrpcClientClose,
    /// Go: `runtime.goexit0`, where a goroutine that has returned leaves its thread.
    GoExit,
    /// Rust h2: `server::Peer::convert_poll_message`, with a request's
    /// decoded headers.
    RsRequest,
    /// Rust h2: `Prioritize::queue_frame`, with every frame a stream sends,
    /// a response's headers and trailers among them.
    RsQueueFrame,
    /// Rust h2: `OpaqueStreamRef::new`, with each stream h2 hands to the
    /// server, right before the server spawns the stream's task.
    RsStreamOut,
    /// Rust h2: `Recv::clear_expired_reset_streams`, where a task polls a
    /// connection.
    RsConnPoll,
    /// Rust h2: the drop of a `RecvStream`, where a task lets go of the
    /// answer on a stream it was given.
    RsStreamDrop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub at: ProbeAt,
    /// Offset of the function in the binary's file.
    pub offset: u64,
}

/// How one process's requests will be attributed.
#[derive(Debug, PartialEq, Eq)]
pub struct Inspected {
    pub cfg: ProcCfg,
    /// For the user: what the process is attributed by, and why. `None`
    /// where the user asked for threads (`--threads-only`).
    pub note: Option<String>,
    /// Probes `cfg` relies on. If they cannot all be attached, the process
    /// is attributed as [`Inspected::without_probes`] says.
    pub probes: Vec<Probe>,
    /// What to fall back to, and what to tell the user then.
    pub fallback: Option<(ProcCfg, String)>,
    /// Go, following spawned goroutines: link-time addresses. The first is
    /// where `runtime.newproc1`'s probe is (past its stack check, not its
    /// entry), from which the kernel side works out where the binary is
    /// loaded; the others are functions of the runtime itself that
    /// a goroutine can start at (the garbage collector's workers, the
    /// finalizer and cleanup goroutines, ...). A request that happens to
    /// start one of those does not get it as a helper. Empty: none.
    pub spawn_skip: Vec<u64>,
    /// Go, following why goroutines park: what each wait reason of the
    /// binary's Go version is, by reason (`enum park` of the kernel side).
    /// Empty: none.
    pub go_wait_kinds: Vec<u8>,
    /// Go, following why goroutines park: the link-time address of the
    /// `runtime.gopark` probe, from which the kernel side works out where
    /// the binary is loaded. 0: none.
    pub go_park_base: u64,
    /// Go, following why goroutines park: the runtime's own calls of
    /// `runtime.semacquire1`, by where each returns to, and what such a
    /// wait is (`enum park`); any other is a sync primitive's. Empty: none.
    pub go_sema_callers: Vec<(u64, u8)>,
    /// Probes find the goroutine or task that serves each HTTP/2 stream
    /// (if they can be attached).
    pub http2_handlers: bool,
    /// Versions the process uses that blame does not know, each with what is
    /// not followed because of it: told the user as warnings. Empty: none.
    pub unsupported: Vec<String>,
}

impl Inspected {
    fn threads(note: Option<String>) -> Self {
        Self {
            cfg: ProcCfg::threads(),
            note,
            probes: Vec::new(),
            fallback: None,
            spawn_skip: Vec::new(),
            go_wait_kinds: Vec::new(),
            go_park_base: 0,
            go_sema_callers: Vec::new(),
            http2_handlers: false,
            unsupported: Vec::new(),
        }
    }

    /// A process followed by thread only, because of a version blame does
    /// not know: `note` as usual, and `warning` to say so.
    fn unsupported(note: String, warning: String) -> Self {
        let mut found = Self::threads(Some(note));
        found.unsupported.push(warning);
        found
    }

    /// The same process when its probes could not be attached.
    pub fn without_probes(self) -> Self {
        match self.fallback {
            Some((cfg, note)) => Self {
                cfg,
                note: Some(note),
                probes: Vec::new(),
                fallback: None,
                spawn_skip: Vec::new(),
                go_wait_kinds: Vec::new(),
                go_park_base: 0,
                go_sema_callers: Vec::new(),
                http2_handlers: false,
                unsupported: self.unsupported,
            },
            None => Self {
                probes: Vec::new(),
                spawn_skip: Vec::new(),
                go_wait_kinds: Vec::new(),
                go_park_base: 0,
                go_sema_callers: Vec::new(),
                http2_handlers: false,
                ..self
            },
        }
    }
}

/// Look at the binary `pid` runs. `/proc/<pid>/exe` reaches it in whatever
/// mount namespace it lives.
pub fn inspect(proc: &Path, pid: u32) -> Inspected {
    match std::fs::read(proc.join(pid.to_string()).join("exe")) {
        Ok(image) => inspect_image(&image),
        Err(err) => Inspected::threads(Some(format!(
            "its binary could not be read ({err}): thread-level, {THREADS_HOLD}"
        ))),
    }
}

/// Where attributing by thread is right, said of every process that is
/// attributed so without the user having asked for it.
const THREADS_HOLD: &str = "right only where a request stays on one thread";

fn inspect_image(image: &[u8]) -> Inspected {
    let Some(elf) = Elf::parse(image) else {
        return Inspected::threads(Some(format!(
            "not a 64-bit little-endian ELF binary: thread-level, {THREADS_HOLD}"
        )));
    };
    if let Some(found) = go::inspect(&elf) {
        return found;
    }
    if let Some(found) = tokio::inspect(&elf) {
        return found;
    }
    Inspected::threads(Some(format!(
        "neither Go nor tokio: thread-level, {THREADS_HOLD}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_attributed_by_thread_is_told_why() {
        let not_elf = "not a 64-bit little-endian ELF binary: thread-level, right only where a request stays on one thread";
        for image in [&b"#!/bin/sh\n"[..], b"\x7fELF"] {
            let found = inspect_image(image);
            assert_eq!(found.cfg, ProcCfg::threads());
            assert_eq!(found.note.as_deref(), Some(not_elf));
        }
        // An ELF header and nothing else: no Go build info, no sign of tokio.
        let mut image = [0u8; 64];
        image[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let found = inspect_image(&image);
        assert_eq!(found.cfg, ProcCfg::threads());
        assert_eq!(
            found.note.as_deref(),
            Some(
                "neither Go nor tokio: thread-level, right only where a request stays on one thread"
            )
        );
        let found = inspect(Path::new("/nowhere"), 1);
        assert_eq!(found.cfg, ProcCfg::threads());
        let note = found.note.unwrap();
        assert!(note.starts_with("its binary could not be read ("), "{note}");
        assert!(
            note.ends_with("): thread-level, right only where a request stays on one thread"),
            "{note}"
        );
    }
}
