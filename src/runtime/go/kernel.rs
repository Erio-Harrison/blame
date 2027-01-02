//! What the kernel side is given for a Go process: the programs its probes
//! run, and the tables those look things up in (which goroutine starts are
//! the runtime's own, what each wait reason is, and which `semacquire` waits
//! are the runtime's). The tables are written once for a binary, however
//! many processes run it, and deleted when the last of them is gone.

use std::{
    collections::{HashMap, hash_map::Entry},
    os::unix::fs::MetadataExt as _,
};

use anyhow::{Context as _, Result};
use libbpf_rs::{MapCore as _, MapFlags, ProgramMut};

use super::At;
use crate::{
    bpf::Skel,
    runtime::Inspected,
    wire::{go_addr_key, go_wait_key},
};

/// The programs that go on at a probe, each at the function's entry
/// (`false`) or where it returns (`true`).
pub fn programs(at: At, skel: &Skel) -> Vec<(&ProgramMut<'_>, bool)> {
    let progs = &skel.progs;
    match at {
        At::Execute => vec![(&progs.up_go_execute, false)],
        At::H2Read => vec![(&progs.up_go_h2s_read, false)],
        At::H2Handle => vec![(&progs.up_go_h2s_handle, false)],
        At::GrpcConn => vec![(&progs.up_go_grpc_conn, false)],
        At::GrpcHandle => vec![(&progs.up_go_grpc_handle, false)],
        At::GrpcEnd => vec![(&progs.up_go_grpc_end, false)],
        At::GrpcHeaders => vec![(&progs.up_go_grpc_headers, false)],
        At::Park => vec![(&progs.up_go_park, false)],
        At::Ready => vec![(&progs.up_go_ready, false)],
        At::Inject => vec![(&progs.up_go_inject, false)],
        At::H2ClientData => vec![(&progs.up_go_h2c_data, false)],
        At::H2ClientHeaders => vec![(&progs.up_go_h2c_hdr, false)],
        At::H2ClientWrite => vec![(&progs.up_go_h2c_write, false)],
        At::GrpcClientData => vec![(&progs.up_go_grpcc_data, false)],
        At::GrpcClientHeaders => vec![(&progs.up_go_grpcc_hdr, false)],
        At::GrpcClientWrite => vec![(&progs.up_go_grpcc_write, false)],
        At::GrpcClientClose => vec![(&progs.up_go_grpcc_close, false)],
        At::Exit => vec![(&progs.up_go_exit, false)],
        At::Spawn => vec![
            (&progs.up_go_newproc, false),
            (&progs.up_go_newproc_ret, true),
        ],
    }
}

/// A file: its device and its number there.
pub type FileId = (u64, u64);

/// What the kernel side was given for a Go binary.
struct GoBin {
    /// What `ProcCfg::go_bin` says. Never given twice.
    number: u32,
    /// The processes that run it.
    users: usize,
    /// The addresses in `SPAWN_SKIP` and `GO_SEMA_CALLER`, and how many
    /// wait reasons `GO_WAIT_KIND` has.
    spawn_skip: Vec<u64>,
    sema_callers: Vec<u64>,
    wait_kinds: usize,
    /// A table that could not be written, to tell of every process.
    failed: Option<String>,
}

/// The Go binaries the kernel side has tables of.
#[derive(Default)]
pub struct Tables {
    bins: HashMap<FileId, GoBin>,
    numbered: u32,
}

impl Tables {
    /// Give the kernel side the tables of the binary `pid` runs: written
    /// when the first process of the binary is seen, used by the others.
    /// The binary's number goes into `found.cfg`. Returns the binary, to be
    /// given back ([`Tables::unused`]) when the process does without it;
    /// `None` for a process that has no such tables. The tables are written
    /// each on its own: one being full does not leave the others unwritten
    /// (the parks of a process whose goroutine starts did not fit were then
    /// all of one kind).
    pub fn give(&mut self, skel: &Skel, pid: u32, found: &mut Inspected) -> Option<FileId> {
        if found.spawn_skip.is_empty() && found.go_wait_kinds.is_empty() {
            return None;
        }
        // The file the process runs: it cannot be another's while the
        // process is there, and a binary put in its place is another file.
        let meta = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
        let file = (meta.dev(), meta.ino());
        let bin = match self.bins.entry(file) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => {
                self.numbered += 1;
                let number = self.numbered;
                let written = [
                    write_spawn_skip(skel, number, &found.spawn_skip),
                    write_sema_callers(skel, number, found.go_park_base, &found.go_sema_callers),
                    write_wait_kinds(skel, number, &found.go_wait_kinds),
                ];
                let failed: Vec<String> = written
                    .into_iter()
                    .filter_map(Result::err)
                    .map(|err| format!("{err:#}"))
                    .collect();
                // Whatever of them got written: all of it is deleted with
                // the binary's last process.
                new.insert(GoBin {
                    number,
                    users: 0,
                    spawn_skip: found.spawn_skip.iter().skip(1).copied().collect(),
                    sema_callers: found.go_sema_callers.iter().map(|(ret, _)| *ret).collect(),
                    wait_kinds: found.go_wait_kinds.len(),
                    failed: (!failed.is_empty()).then(|| failed.join("; ")),
                })
            }
        };
        bin.users += 1;
        found.cfg.go_bin = bin.number;
        if let (Some(err), Some(note)) = (&bin.failed, &mut found.note) {
            note.push_str(&format!(" (tables not written, so not exact: {err})"));
        }
        Some(file)
    }

    /// A process that used a Go binary's tables is gone, or does without
    /// them: with the last one the tables go.
    pub fn unused(&mut self, skel: &Skel, file: FileId) {
        let Some(bin) = self.bins.get_mut(&file) else {
            return;
        };
        bin.users = bin.users.saturating_sub(1);
        if bin.users != 0 {
            return;
        }
        let Some(bin) = self.bins.remove(&file) else {
            return;
        };
        // Deleting what is not there fails, which is as good.
        let maps = &skel.maps;
        for addr in bin.spawn_skip {
            let _ = maps.SPAWN_SKIP.delete(&go_addr_key(addr, bin.number));
        }
        for addr in bin.sema_callers {
            let _ = maps.GO_SEMA_CALLER.delete(&go_addr_key(addr, bin.number));
        }
        for reason in 0..bin.wait_kinds {
            let _ = maps
                .GO_WAIT_KIND
                .delete(&go_wait_key(bin.number, reason as u32));
        }
        let _ = maps.SPAWN_BASE.delete(&bin.number.to_ne_bytes());
        let _ = maps.GO_PARK_BASE.delete(&bin.number.to_ne_bytes());
    }
}

/// Tell the kernel side what each wait reason of a Go binary is.
fn write_wait_kinds(skel: &Skel, bin: u32, kinds: &[u8]) -> Result<()> {
    for (reason, &kind) in kinds.iter().enumerate() {
        skel.maps
            .GO_WAIT_KIND
            .update(&go_wait_key(bin, reason as u32), &[kind], MapFlags::ANY)
            .context("the table of Go wait reasons is full")?;
    }
    Ok(())
}

/// Tell the kernel side which `semacquire` waits of a Go binary are the
/// runtime's own (see [`Inspected::go_sema_callers`]).
fn write_sema_callers(skel: &Skel, bin: u32, base: u64, callers: &[(u64, u8)]) -> Result<()> {
    if base == 0 || callers.is_empty() {
        return Ok(());
    }
    for &(ret, kind) in callers {
        skel.maps
            .GO_SEMA_CALLER
            .update(&go_addr_key(ret, bin), &[kind], MapFlags::ANY)
            .context("the table of the Go runtime's semaphore waits is full")?;
    }
    skel.maps
        .GO_PARK_BASE
        .update(&bin.to_ne_bytes(), &base.to_ne_bytes(), MapFlags::ANY)
        .context("GO_PARK_BASE")
}

/// Tell the kernel side which goroutine starts of a Go binary are the
/// runtime's own (see [`Inspected::spawn_skip`]).
fn write_spawn_skip(skel: &Skel, bin: u32, skip: &[u64]) -> Result<()> {
    let Some((&newproc, starts)) = skip.split_first() else {
        return Ok(());
    };
    for &addr in starts {
        skel.maps
            .SPAWN_SKIP
            .update(&go_addr_key(addr, bin), &[1], MapFlags::ANY)
            .context("the table of the runtime's goroutines is full")?;
    }
    skel.maps
        .SPAWN_BASE
        .update(&bin.to_ne_bytes(), &newproc.to_ne_bytes(), MapFlags::ANY)
        .context("SPAWN_BASE")?;
    Ok(())
}
