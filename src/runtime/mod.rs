//! Runtime adapters, user side: what a process's binary says about the
//! runtime inside it, and where the kernel side (`bpf/runtime/`) has to look
//! to learn which goroutine or task a thread is running.
//!
//! Nothing is guessed. A runtime that is not recognised, a version that has
//! not been checked, or a build without the symbols needed leaves the process
//! at thread level, and the note says why.
//!
//! One directory per runtime. Its `mod.rs` reads a binary: it answers for
//! one it recognises, in the order tried in [`inspect_image`], and says
//! where the probes go. Its `kernel.rs` is what the kernel side is given for
//! such a process: the program each probe runs, and what those look things
//! up in. A runtime's directory also holds what is probed of the libraries
//! that run on it (grpc-go in `go/`; hyper and h2 in `tokio/`), as
//! `bpf/runtime/` does on the kernel side.

pub(crate) mod elf;
pub(crate) mod go;
mod tokio;

use std::path::Path;

use libbpf_rs::ProgramMut;

use crate::{bpf::Skel, unwind::Unwinds, wire::ProcCfg};

use elf::Elf;

/// A point in a process's binary where the kernel side wants a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeAt {
    Go(go::At),
    Tokio(tokio::At),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub at: ProbeAt,
    /// Offset of the function in the binary's file.
    pub offset: u64,
}

impl Probe {
    /// The programs of the kernel side that go on at the probe, each at the
    /// function's entry (`false`) or where it returns (`true`). With
    /// `wait_places` (`--where`), those of its probes too.
    pub fn programs<'a>(
        &self,
        skel: &'a Skel,
        wait_places: bool,
    ) -> Vec<(&'a ProgramMut<'a>, bool)> {
        match self.at {
            ProbeAt::Go(at) => go::kernel::programs(at, skel),
            ProbeAt::Tokio(at) => tokio::kernel::programs(at, skel, wait_places),
        }
    }
}

/// What the kernel side holds for the runtimes of traced processes, besides
/// their probes.
#[derive(Default)]
pub struct Runtimes {
    go: go::kernel::Tables,
    unwinds: Unwinds,
}

/// What [`Runtimes::prepare`] gave the kernel side for one process.
#[derive(Default)]
pub struct Prepared {
    go_bin: Option<go::kernel::FileId>,
}

impl Runtimes {
    /// Give the kernel side what the probes of `pid` look things up in.
    /// To be done before they are attached: a probe that fires before would
    /// take the runtime's own goroutines for a request's, or every park for
    /// one of another kind.
    pub fn prepare(
        &mut self,
        skel: &Skel,
        wait_places: bool,
        pid: u32,
        found: &mut Inspected,
    ) -> Prepared {
        let go_bin = self.go.give(skel, pid, found);
        tokio::kernel::stack_rules(&mut self.unwinds, skel, wait_places, pid, &found.probes);
        Prepared { go_bin }
    }

    /// The process `pid` is gone, or does without its probes: what was
    /// prepared for it is let go of.
    pub fn release(&mut self, skel: &Skel, pid: u32, prepared: Prepared) {
        self.unwinds.gone(skel, pid);
        if let Some(file) = prepared.go_bin {
            self.go.unused(skel, file);
        }
    }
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
    /// A process followed by thread: `note` says why, `None` where the
    /// user asked for it.
    pub fn threads(note: Option<String>) -> Self {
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
