//! Each traced process: what its runtime is, the probes its attribution
//! needs in its binary, the tables those probes read, OpenMP teams to
//! follow, and what to tell the user about it.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::mpsc,
};

use anyhow::{Context as _, Result};
use blame_common::{PROC_F_GO_TLS, PROC_F_TLS_READ, ProcCfg};
use libbpf_rs::{Link, MapCore as _, MapFlags};

use super::{
    SlowOpt,
    attach::{Attached, follow_sleepers},
    json,
};
use crate::{
    bpf::Skel,
    runtime::{self, Inspected, Probe, ProbeAt},
};

/// What was found out about one traced process, for the user.
pub(super) struct ProcessNote {
    pub(super) pid: u32,
    /// What its requests' time is attributed by.
    units: &'static str,
    /// Probes that find the handler of each HTTP/2 stream are attached.
    http2_handlers_followed: bool,
    note: Option<String>,
    /// Versions blame does not know (`Inspected::unsupported`).
    unsupported: Vec<String>,
}

impl ProcessNote {
    pub(super) fn of(pid: u32, found: &Inspected) -> Self {
        Self {
            pid,
            units: match found.cfg.runtime {
                blame_common::RT_GO => "goroutine",
                blame_common::RT_TOKIO => "task",
                _ => "thread",
            },
            http2_handlers_followed: found.http2_handlers,
            note: found.note.clone(),
            unsupported: found.unsupported.clone(),
        }
    }

    /// Tell the user: a line, or a record. Plain threaded processes with
    /// nothing to say are only mentioned as records.
    pub(super) fn print(&self, opt: &SlowOpt) {
        // On stderr in both modes: easy to miss among the records otherwise.
        for warning in &self.unsupported {
            eprintln!("blame: warning: pid {}: {warning}", self.pid);
        }
        if opt.json {
            println!(
                "{}",
                json::process(
                    self.pid,
                    self.units,
                    self.http2_handlers_followed,
                    self.note.as_deref(),
                    &self.unsupported
                )
            );
        } else if let Some(note) = &self.note {
            println!("blame: pid {}: {note}", self.pid);
        }
    }
}

/// Attach the probes a process's attribution relies on: all of them, or
/// none. The binary is reached through `/proc/<pid>/exe`, which works in
/// whatever mount namespace it lives.
fn attach_probes(skel: &Skel, pid: u32, probes: &[Probe]) -> Result<Vec<Link>> {
    let binary = format!("/proc/{pid}/exe");
    let mut links = Vec::new();
    for probe in probes {
        let offset = usize::try_from(probe.offset).context("probe offset")?;
        let mut at = |program: &libbpf_rs::ProgramMut<'_>, ret: bool| -> Result<()> {
            links.push(
                program
                    .attach_uprobe(ret, pid as i32, &binary, offset)
                    .with_context(|| format!("probe {:?} at {offset:#x}", probe.at))?,
            );
            Ok(())
        };
        let progs = &skel.progs;
        match probe.at {
            ProbeAt::GoExecute => at(&progs.up_go_execute, false)?,
            ProbeAt::GoGrpcConn => at(&progs.up_go_grpc_conn, false)?,
            ProbeAt::GoGrpcHandle => at(&progs.up_go_grpc_handle, false)?,
            ProbeAt::GoGrpcEnd => at(&progs.up_go_grpc_end, false)?,
            ProbeAt::GoGrpcHeaders => at(&progs.up_go_grpc_headers, false)?,
            ProbeAt::TokioSpawn => at(&progs.up_tokio_spawn, false)?,
            ProbeAt::TokioSpawnBlocking => at(&progs.up_tokio_spawn_blocking, false)?,
            ProbeAt::GoPark => at(&progs.up_go_park, false)?,
            ProbeAt::GoReady => at(&progs.up_go_ready, false)?,
            ProbeAt::GoInject => at(&progs.up_go_inject, false)?,
            ProbeAt::GoH2ClientData => at(&progs.up_go_h2c_data, false)?,
            ProbeAt::GoH2ClientHeaders => at(&progs.up_go_h2c_hdr, false)?,
            ProbeAt::GoExit => at(&progs.up_go_exit, false)?,
            ProbeAt::GoSpawn => {
                at(&progs.up_go_newproc, false)?;
                at(&progs.up_go_newproc_ret, true)?;
            }
            ProbeAt::RsRequest => at(&progs.up_rs_request, false)?,
            ProbeAt::RsQueueFrame => at(&progs.up_rs_queue_frame, false)?,
            ProbeAt::TokioPoll => {
                at(&progs.up_tokio_poll, false)?;
                at(&progs.up_tokio_poll_ret, true)?;
            }
            ProbeAt::TokioPollBlocking => {
                at(&progs.up_tokio_poll_blocking, false)?;
                at(&progs.up_tokio_poll_blocking_ret, true)?;
            }
            ProbeAt::TokioWake => at(&progs.up_tokio_wake, false)?,
            ProbeAt::TokioIoTurn => {
                at(&progs.up_tokio_io_turn, false)?;
                at(&progs.up_tokio_io_turn_ret, true)?;
            }
            ProbeAt::TokioTimers => {
                at(&progs.up_tokio_timers, false)?;
                at(&progs.up_tokio_timers_ret, true)?;
            }
        }
    }
    Ok(links)
}

/// The most open files the agent asks for. Every probe in a process is a
/// link that holds a file descriptor: tokio's `poll` has one instance per
/// task type, 278 of them in Qdrant, entry and return each, so the usual soft
/// limit of 1024 is not enough for a big binary.
const OPEN_FILES_WANTED: libc::rlim_t = 1 << 20;

/// Raise the soft limit on open files to what the hard limit allows (up to
/// `OPEN_FILES_WANTED`). Returns the limit in force afterwards.
pub(super) fn raise_open_files_limit() -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the calls to write and read.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 0;
        }
        let wanted = limit.rlim_max.min(OPEN_FILES_WANTED);
        if limit.rlim_cur < wanted {
            let raised = libc::rlimit {
                rlim_cur: wanted,
                rlim_max: limit.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit.rlim_cur = wanted;
            }
        }
    }
    limit.rlim_cur
}

/// What to add to a failure to attach: too many open files is the one a user
/// can do something about.
fn attach_hint(err: &str) -> &'static str {
    if err.contains("Too many open files") {
        " (the limit on open files is too low for this binary: raise it with `ulimit -n`, as root also the hard limit)"
    } else {
        ""
    }
}

/// With `--deep`, in a process attributed by thread that has loaded GNU's
/// OpenMP runtime: probes where it opens parallel regions, so that the
/// threads of a team that take up a request's work are followed
/// (`bpf/runtime/omp.h`). All of them, or none.
fn follow_openmp(skel: &Skel, opt: &SlowOpt, pid: u32, found: &mut Inspected) -> Vec<Link> {
    if !opt.deep || found.cfg != ProcCfg::threads() || found.note.is_some() {
        return Vec::new();
    }
    let proc = Path::new("/proc");
    let libs = runtime::omp::libgomps(proc, pid);
    if libs.is_empty() {
        return Vec::new();
    }
    let mut links = Vec::new();
    for lib in &libs {
        for offset in &lib.entries {
            let Ok(offset) = usize::try_from(*offset) else {
                return Vec::new();
            };
            let progs = &skel.progs;
            for (program, ret) in [
                (&progs.up_omp_parallel, false),
                (&progs.up_omp_parallel_ret, true),
            ] {
                match program.attach_uprobe(ret, pid as i32, &lib.file, offset) {
                    Ok(link) => links.push(link),
                    Err(err) => {
                        let text = format!("{err:#}");
                        eprintln!(
                            "blame: pid {pid}: OpenMP teams not followed: probe in {} at {offset:#x}: {text}{}",
                            lib.path,
                            attach_hint(&text)
                        );
                        return Vec::new();
                    }
                }
            }
        }
    }
    found.note = Some(
        "OpenMP (libgomp): the threads that take up a request's parallel work are followed"
            .to_owned(),
    );
    links
}

/// Functions of parallel regions the kernel side has seen run for a request
/// and that have no probes yet: put them there, and say so. A function is
/// known by its address in the process only.
pub(super) fn follow_openmp_functions(attached: &Attached) {
    let fns = &attached.skel.maps.OMP_FNS;
    let proc = Path::new("/proc");
    for key in fns.keys() {
        // OMP_FN_NEW.
        if !matches!(fns.lookup(&key, MapFlags::ANY), Ok(Some(value)) if value.first() == Some(&0))
        {
            continue;
        }
        let (Some(addr), Some(pid)) = (
            key.get(..8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_ne_bytes),
            key.get(8..12)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_ne_bytes),
        ) else {
            continue;
        };
        let progs = &attached.skel.progs;
        let attach = || -> Result<Vec<Link>> {
            let runtime::omp::Located { path, file, offset } =
                runtime::omp::locate(proc, pid, addr)
                    .with_context(|| format!("{addr:#x} is in no file the process maps"))?;
            let offset = usize::try_from(offset).context("probe offset")?;
            Ok(vec![
                progs
                    .up_omp_fn_ret
                    .attach_uprobe(true, pid as i32, &file, offset)
                    .with_context(|| format!("probe in {path} at {offset:#x}"))?,
                progs
                    .up_omp_fn
                    .attach_uprobe(false, pid as i32, &file, offset)
                    .with_context(|| format!("probe in {path} at {offset:#x}"))?,
            ])
        };
        // OMP_FN_PROBED, or OMP_FN_FAILED.
        let state = match attach() {
            Ok(links) => {
                attached.probes.borrow_mut().hold(pid, Held::links(links));
                1u8
            }
            Err(err) => {
                let text = format!("{err:#}");
                eprintln!(
                    "blame: pid {pid}: an OpenMP region's function is not followed: {text}{}",
                    attach_hint(&text)
                );
                2u8
            }
        };
        // The process may be gone: then there is nothing to tell.
        let _ = fns.update(&key, &[state], MapFlags::EXIST);
    }
}

/// With `--tls`: the TLS libraries `pid` reads its connections through
/// (`crate::tls`). What the kernel side is told about them goes into
/// `found.cfg` now, before the request programs are on: a connection that
/// begins with a handshake is then not counted as unread while their probes
/// are not on yet. What cannot be read is said with the process.
fn find_tls(opt: &SlowOpt, pid: u32, found: &mut Inspected) -> Option<crate::tls::Found> {
    if !opt.tls {
        return None;
    }
    let tls = crate::tls::find(Path::new("/proc"), pid);
    found.cfg.flags |= tls.flags();
    found.unsupported.extend(tls.unread.iter().cloned());
    Some(tls)
}

/// The probes where the TLS libraries `tls` of `pid` hand over the plaintext
/// of its connections, so that requests over TLS are read. All of them, or
/// none: then `found.cfg` says no TLS is read, and the caller writes it again.
///
/// These probes start requests, so they go on only once the request programs
/// are on: a request started before the scheduler hook was there would have
/// all its time taken for time on a CPU (at start, for the second or so the
/// request programs take to attach).
pub(super) fn follow_tls(
    skel: &Skel,
    pid: u32,
    tls: Option<crate::tls::Found>,
    found: &mut Inspected,
    probes: &mut Probes,
) {
    let Some(tls) = tls else {
        return;
    };
    match crate::tls::attach(skel, pid, &tls) {
        Ok(None) => {}
        Ok(Some(on)) => {
            let what = on.note;
            found.note = Some(match found.note.take() {
                Some(note) => format!("{note}; {what}"),
                None => what,
            });
            probes.files.extend(on.file_links);
            probes.hold(pid, Held::links(on.links));
        }
        Err(err) => {
            let text = format!("{err:#}");
            eprintln!(
                "blame: pid {pid}: TLS not read: {text}{}",
                attach_hint(&text)
            );
            found.cfg.flags &= !(PROC_F_TLS_READ | PROC_F_GO_TLS);
        }
    }
}

/// What [`inspect_and_attach`] found: how the process is attributed, the
/// probes it attached, and the TLS libraries to follow ([`follow_tls`]).
pub(super) type Looked = (Inspected, Held, Option<crate::tls::Found>);

/// What is held for one traced process: the probes in it.
#[derive(Default)]
pub(super) struct Held {
    links: Vec<Link>,
}

impl Held {
    fn links(links: Vec<Link>) -> Self {
        Self { links }
    }
}

/// The probes in traced processes. Those of a process are taken off when it
/// is gone: kept until the agent exited, every restart of a tokio server
/// left 60 probes (and their open files) behind.
#[derive(Default)]
pub(super) struct Probes {
    /// On a library's file, for every process that maps it (`crate::tls`):
    /// these stay.
    pub(super) files: Vec<Link>,
    of: HashMap<u32, Held>,
    /// Where probes go to be taken off (`take_off`).
    off: Option<mpsc::Sender<Vec<Link>>>,
}

impl Probes {
    pub(super) fn hold(&mut self, pid: u32, more: Held) {
        self.of.entry(pid).or_default().links.extend(more.links);
    }

    /// Let go of what is held for `pid`: its process is gone.
    fn release(&mut self, skel: &Skel, pid: u32) {
        let Some(held) = self.of.remove(&pid) else {
            return;
        };
        // The functions of its parallel regions. Deleting what is not there
        // fails, which is as good.
        let fns = &skel.maps.OMP_FNS;
        for key in fns.keys() {
            if key.get(8..12) == Some(&pid.to_ne_bytes()[..]) {
                let _ = fns.delete(&key);
            }
        }
        self.take_off(held.links);
    }

    /// Take probes off, on a thread of their own: taking one off takes the
    /// kernel some 16 ms, and those of 20 Go processes that ended together
    /// kept the main loop from the ring buffer for 4 s. One thread: the
    /// kernel takes them off one at a time however many ask (560 probes of
    /// 40 processes: 10.6 s by one thread, 8.5 s by 16). If the thread
    /// cannot be started they come off here.
    fn take_off(&mut self, links: Vec<Link>) {
        if links.is_empty() {
            return;
        }
        if self.off.is_none() {
            let (tx, rx) = mpsc::channel::<Vec<Link>>();
            let started = std::thread::Builder::new()
                .name("probes-off".to_owned())
                .spawn(move || rx.into_iter().for_each(drop));
            if started.is_ok() {
                self.off = Some(tx);
            }
        }
        if let Some(off) = &self.off {
            // Not taken: the thread is gone, and they come off here.
            let _ = off.send(links);
        }
    }

    /// Let go of every process that is no longer traced: the kernel side
    /// takes a process out of `REQ_PROCS` when it exits.
    fn release_gone(&mut self, skel: &Skel) {
        let gone: Vec<u32> = self
            .of
            .keys()
            .copied()
            .filter(|pid| {
                !matches!(
                    skel.maps
                        .REQ_PROCS
                        .lookup(&pid.to_ne_bytes(), MapFlags::ANY),
                    Ok(Some(_))
                )
            })
            .collect();
        for pid in gone {
            self.release(skel, pid);
        }
    }
}

/// Look at a process and attach what its attribution needs, but the TLS
/// probes ([`follow_tls`]). If the probes cannot be attached, the process is
/// attributed without them.
pub(super) fn inspect_and_attach(skel: &Skel, opt: &SlowOpt, pid: u32) -> Looked {
    let (mut found, held) = inspect_and_attach_runtime(skel, opt, pid);
    let tls = find_tls(opt, pid, &mut found);
    (found, held, tls)
}

fn inspect_and_attach_runtime(skel: &Skel, opt: &SlowOpt, pid: u32) -> (Inspected, Held) {
    let mut found = inspect(opt, pid);
    if found.probes.is_empty() {
        let links = follow_openmp(skel, opt, pid, &mut found);
        return (found, Held::links(links));
    }
    // The tables the probes look things up in go first: a probe that fires
    // before they are there would take the runtime's own goroutines for a
    // request's, or every park for one of another kind.
    if let Err(err) = write_spawn_skip(skel, pid, &found.spawn_skip)
        .and_then(|()| write_go_sema_callers(skel, pid, found.go_park_base, &found.go_sema_callers))
        .and_then(|()| write_go_wait_kinds(skel, pid, &found.go_wait_kinds))
        && let Some(note) = &mut found.note
    {
        note.push_str(&format!(" (tables not written, so not exact: {err:#})"));
    }
    match attach_probes(skel, pid, &found.probes) {
        Ok(links) => (found, Held::links(links)),
        Err(err) => {
            let text = format!("{err:#}");
            eprintln!("blame: pid {pid}: {text}{}", attach_hint(&text));
            (found.without_probes(), Held::default())
        }
    }
}

/// Tell the kernel side what each Go wait reason of `pid` is.
fn write_go_wait_kinds(skel: &Skel, pid: u32, kinds: &[u8]) -> Result<()> {
    for (reason, &kind) in kinds.iter().enumerate() {
        let mut key = [0u8; 8];
        key[..4].copy_from_slice(&pid.to_ne_bytes());
        key[4..].copy_from_slice(&(reason as u32).to_ne_bytes());
        skel.maps
            .GO_WAIT_KIND
            .update(&key, &[kind], MapFlags::ANY)
            .context("the table of Go wait reasons is full")?;
    }
    Ok(())
}

/// Tell the kernel side which `semacquire` waits of `pid` are the runtime's
/// own (see [`runtime::Inspected::go_sema_callers`]). Written before the
/// wait kinds: a `semacquire` park looked up before this is there is taken
/// for a sync wait.
fn write_go_sema_callers(skel: &Skel, pid: u32, base: u64, callers: &[(u64, u8)]) -> Result<()> {
    if base == 0 || callers.is_empty() {
        return Ok(());
    }
    for &(ret, kind) in callers {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&ret.to_ne_bytes());
        key[8..12].copy_from_slice(&pid.to_ne_bytes());
        skel.maps
            .GO_SEMA_CALLER
            .update(&key, &[kind], MapFlags::ANY)
            .context("the table of the Go runtime's semaphore waits is full")?;
    }
    skel.maps
        .GO_PARK_BASE
        .update(&pid.to_ne_bytes(), &base.to_ne_bytes(), MapFlags::ANY)
        .context("GO_PARK_BASE")
}

/// Tell the kernel side which goroutine starts of `pid` are the runtime's
/// own (see [`runtime::Inspected::spawn_skip`]).
fn write_spawn_skip(skel: &Skel, pid: u32, skip: &[u64]) -> Result<()> {
    let Some((&newproc, starts)) = skip.split_first() else {
        return Ok(());
    };
    for &addr in starts {
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&addr.to_ne_bytes());
        key[8..12].copy_from_slice(&pid.to_ne_bytes());
        skel.maps
            .SPAWN_SKIP
            .update(&key, &[1], MapFlags::ANY)
            .context("the table of the runtime's goroutines is full")?;
    }
    skel.maps
        .SPAWN_BASE
        .update(&pid.to_ne_bytes(), &newproc.to_ne_bytes(), MapFlags::ANY)
        .context("SPAWN_BASE")?;
    Ok(())
}

fn inspect(opt: &SlowOpt, pid: u32) -> Inspected {
    if opt.threads_only {
        Inspected {
            cfg: ProcCfg::threads(),
            note: None,
            probes: Vec::new(),
            fallback: None,
            spawn_skip: Vec::new(),
            go_wait_kinds: Vec::new(),
            go_park_base: 0,
            go_sema_callers: Vec::new(),
            http2_handlers: false,
            unsupported: Vec::new(),
        }
    } else {
        runtime::inspect(Path::new("/proc"), pid, opt.deep)
    }
}

/// Processes the kernel side started tracing on its own (they accepted a
/// connection) have not been looked at: do that, and tell the kernel side.
pub(super) fn inspect_new_processes(attached: &Attached, opt: &SlowOpt) {
    let procs = &attached.skel.maps.REQ_PROCS;
    let mut changed = false;
    let mut probes = attached.probes.borrow_mut();
    probes.release_gone(&attached.skel);
    for key in procs.keys() {
        let Ok(Some(value)) = procs.lookup(&key, MapFlags::ANY) else {
            continue;
        };
        // Byte 0 is the runtime; 0 = not looked at.
        if value.first() != Some(&0) {
            continue;
        }
        let Ok(pid) = key.as_slice().try_into().map(u32::from_ne_bytes) else {
            continue;
        };
        // The request programs are on by now: the TLS probes can go on with the rest.
        // A process before it that had this number went unnoticed.
        probes.release(&attached.skel, pid);
        let (mut found, held, tls) = inspect_and_attach(&attached.skel, opt, pid);
        probes.hold(pid, held);
        follow_tls(&attached.skel, pid, tls, &mut found, &mut probes);
        // Only if the process is still there: it may have exited meanwhile.
        if procs
            .update(&key, &found.cfg.to_bytes(), MapFlags::EXIST)
            .is_ok()
        {
            changed = true;
            ProcessNote::of(pid, &found).print(opt);
        }
    }
    if changed {
        // The threads such a process had already: as at the start.
        follow_sleepers(&attached.skel);
        // SAFETY: points into the object's mapped data, which lives as long
        // as the process; the kernel side only reads it.
        unsafe {
            attached
                .rt_gen
                .write_volatile(attached.rt_gen.read_volatile().wrapping_add(1))
        };
    }
}

/// The processes the threads of `pid` have started that are still there,
/// from what the kernel lists for each thread. Empty where it lists none
/// (a kernel without `CONFIG_PROC_CHILDREN`).
fn children(proc: &Path, pid: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(proc.join(pid.to_string()).join("task")) else {
        return Vec::new();
    };
    tasks
        .flatten()
        .filter_map(|task| std::fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|list| {
            list.split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

/// With `--pid`: a named process that has started others which are not
/// named. Those are not followed, and nothing else would say so: a server
/// that replaces its workers (nginx on reload, gunicorn, PHP-FPM) goes on
/// answering from processes that were not there to be named. Said once for
/// each named process.
pub(super) fn warn_of_children(proc: &Path, pids: &[u32], warned: &mut HashSet<u32>) {
    for &pid in pids {
        if warned.contains(&pid) {
            continue;
        }
        let mut unnamed: Vec<u32> = children(proc, pid)
            .into_iter()
            .filter(|child| !pids.contains(child))
            .collect();
        if unnamed.is_empty() {
            continue;
        }
        unnamed.sort_unstable();
        warned.insert(pid);
        let some: Vec<String> = unnamed.iter().take(4).map(u32::to_string).collect();
        eprintln!(
            "blame: pid {pid} has started {} that {} not followed ({}{}): --pid names processes \
             one by one, not the ones they start; name those too, or leave --pid out to follow \
             every server",
            if unnamed.len() == 1 {
                "a process"
            } else {
                "processes"
            },
            if unnamed.len() == 1 { "is" } else { "are" },
            some.join(", "),
            if unnamed.len() > some.len() {
                ", ..."
            } else {
                ""
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_open_files_limit_is_raised_as_far_as_it_may_be() {
        let now = raise_open_files_limit();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid rlimit to write.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        assert_eq!(limit.rlim_cur, now);
        assert_eq!(limit.rlim_cur, limit.rlim_max.min(OPEN_FILES_WANTED));
        // Asking again changes nothing.
        assert_eq!(raise_open_files_limit(), now);
    }

    #[test]
    fn a_failure_for_too_many_open_files_says_what_to_do() {
        assert!(
            attach_hint(
                "probe TokioPoll at 0x1: failed to attach uprobe: Too many open files (os error 24)"
            )
            .contains("ulimit -n")
        );
        assert_eq!(attach_hint("probe TokioPoll at 0x1: no such file"), "");
    }
}
