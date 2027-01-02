//! Each traced process, from when it is found to when it is gone: whether
//! it is followed, the probes its attribution needs in its binary and what
//! is held for them, and what to tell the user about it. What a runtime is
//! and needs is `crate::runtime`'s to say.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::mpsc,
};

use crate::wire::{PROC_F_GO_TLS, PROC_F_TLS_READ};
use anyhow::{Context as _, Result};
use libbpf_rs::{Link, MapCore as _, MapFlags};

use super::{
    Opt,
    attach::{Attached, follow_sleepers},
};
use crate::{
    bpf::Skel,
    runtime::{self, Inspected, Prepared, Probe, Runtimes},
};

/// What was found out about one traced process, for the user.
pub struct ProcessNote {
    pub pid: u32,
    /// What its requests' time is attributed by.
    pub units: &'static str,
    /// Probes that find the handler of each HTTP/2 stream are attached.
    pub http2_handlers_followed: bool,
    pub note: Option<String>,
    /// Versions blame does not know (`Inspected::unsupported`).
    pub unsupported: Vec<String>,
}

impl ProcessNote {
    pub(super) fn of(pid: u32, found: &Inspected) -> Self {
        Self {
            pid,
            units: match found.cfg.runtime {
                crate::wire::RT_GO => "goroutine",
                crate::wire::RT_TOKIO => "task",
                _ => "thread",
            },
            http2_handlers_followed: found.http2_handlers,
            note: found.note.clone(),
            unsupported: found.unsupported.clone(),
        }
    }

    /// Say what blame does not know of the process, on stderr whatever the
    /// output: easy to miss among the records otherwise.
    pub(super) fn warn(&self) {
        for warning in &self.unsupported {
            eprintln!("blame: warning: pid {}: {warning}", self.pid);
        }
    }
}

/// Attach the probes a process's attribution relies on: all of them, or
/// none. The binary is reached through `/proc/<pid>/exe`, which works in
/// whatever mount namespace it lives.
fn attach_probes(skel: &Skel, opt: &Opt, pid: u32, probes: &[Probe]) -> Result<Vec<Link>> {
    let binary = format!("/proc/{pid}/exe");
    let mut links = Vec::new();
    for probe in probes {
        let offset = usize::try_from(probe.offset).context("probe offset")?;
        for (program, ret) in probe.programs(skel, opt.wait_places) {
            links.push(
                program
                    .attach_uprobe(ret, pid as i32, &binary, offset)
                    .with_context(|| format!("probe {:?} at {offset:#x}", probe.at))?,
            );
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

/// With `--tls`: the TLS libraries `pid` reads its connections through
/// (`crate::tls`). What the kernel side is told about them goes into
/// `found.cfg` now, before the request programs are on: a connection that
/// begins with a handshake is then not counted as unread while their probes
/// are not on yet. What cannot be read is said with the process.
fn find_tls(opt: &Opt, pid: u32, found: &mut Inspected) -> Option<crate::tls::Found> {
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
            probes.hold(pid, on.links);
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

/// What [`inspect_and_attach`] found: how the process is attributed, and the
/// TLS libraries to follow ([`follow_tls`]).
pub(super) type Looked = (Inspected, Option<crate::tls::Found>);

/// What is held for one traced process: the probes in it, and what was
/// prepared for its runtime.
#[derive(Default)]
struct Held {
    links: Vec<Link>,
    prepared: Vec<Prepared>,
}

/// The probes in traced processes, and the tables they look things up in.
/// Those of a process are taken off when it is gone: kept until the agent
/// exited, every restart of a tokio server left 60 probes (and their open
/// files) behind.
#[derive(Default)]
pub(super) struct Probes {
    /// On a library's file, for every process that maps it (`crate::tls`):
    /// these stay.
    pub(super) files: Vec<Link>,
    of: HashMap<u32, Held>,
    /// Where probes go to be taken off (`take_off`).
    off: Option<mpsc::Sender<Vec<Link>>>,
    /// What the probes look things up in.
    runtimes: Runtimes,
}

impl Probes {
    /// Every probe held, given up.
    pub(super) fn take_all(&mut self) -> Vec<Link> {
        let mut links = std::mem::take(&mut self.files);
        for held in self.of.values_mut() {
            links.append(&mut held.links);
        }
        links
    }

    fn hold(&mut self, pid: u32, links: Vec<Link>) {
        self.of.entry(pid).or_default().links.extend(links);
    }

    /// Let go of what is held for `pid`: its process is gone.
    fn release(&mut self, skel: &Skel, pid: u32) {
        let Some(held) = self.of.remove(&pid) else {
            return;
        };
        self.take_off(held.links);
        for prepared in held.prepared {
            self.runtimes.release(skel, pid, prepared);
        }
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
/// attributed without them. What is attached is held in `probes`.
pub(super) fn inspect_and_attach(skel: &Skel, opt: &Opt, pid: u32, probes: &mut Probes) -> Looked {
    let mut found = inspect_and_attach_runtime(skel, opt, pid, probes);
    let tls = find_tls(opt, pid, &mut found);
    (found, tls)
}

fn inspect_and_attach_runtime(skel: &Skel, opt: &Opt, pid: u32, probes: &mut Probes) -> Inspected {
    let mut found = inspect(opt, pid);
    if found.probes.is_empty() {
        return found;
    }
    // What the probes look things up in goes first.
    let prepared = probes
        .runtimes
        .prepare(skel, opt.wait_places, pid, &mut found);
    match attach_probes(skel, opt, pid, &found.probes) {
        Ok(links) => {
            probes.hold(pid, links);
            probes.of.entry(pid).or_default().prepared.push(prepared);
            found
        }
        Err(err) => {
            let text = format!("{err:#}");
            eprintln!("blame: pid {pid}: {text}{}", attach_hint(&text));
            probes.runtimes.release(skel, pid, prepared);
            found.without_probes()
        }
    }
}

fn inspect(opt: &Opt, pid: u32) -> Inspected {
    if opt.threads_only {
        Inspected::threads(None)
    } else {
        runtime::inspect(Path::new("/proc"), pid)
    }
}

/// Without `--pid`, whether a server that was found is followed: one whose
/// requests are attributed by goroutine or task, or any with
/// `--threads-only`. With `--pid`, the named ones whatever they are.
pub(super) fn taken_up(opt: &Opt, pid: u32) -> bool {
    !opt.pids.is_empty()
        || opt.threads_only
        || matches!(
            runtime::inspect(Path::new("/proc"), pid).cfg.runtime,
            crate::wire::RT_GO | crate::wire::RT_TOKIO
        )
}

/// Say which servers were found and are not followed, and how to have them.
pub(super) fn say_passed_over(pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let list: Vec<String> = pids.iter().map(u32::to_string).collect();
    eprintln!(
        "blame: not followed, neither Go nor tokio: pid {} (named with --pid, one is followed \
         by thread)",
        list.join(", ")
    );
}

/// Processes the kernel side saw accept a connection and that are not
/// traced have not been looked at: do that, take up those that are
/// followed ([`taken_up`]) and tell the kernel side. What was found out
/// about each of those, for the user.
pub(super) fn inspect_new_processes(attached: &Attached, opt: &Opt) -> Vec<ProcessNote> {
    let procs = &attached.skel.maps.REQ_PROCS;
    let seen = &attached.skel.maps.REQ_CANDIDATES;
    let mut notes = Vec::new();
    let mut changed = false;
    let mut passed_over = Vec::new();
    let mut probes = attached.probes.borrow_mut();
    probes.release_gone(&attached.skel);
    for key in seen.keys() {
        // 0 = not looked at.
        if !matches!(seen.lookup(&key, MapFlags::ANY), Ok(Some(value)) if value.first() == Some(&0))
        {
            continue;
        }
        let Ok(pid) = key.as_slice().try_into().map(u32::from_ne_bytes) else {
            continue;
        };
        if !taken_up(opt, pid) {
            // Only if the process is still there: it may have exited meanwhile.
            if seen.update(&key, &[1], MapFlags::EXIST).is_ok() {
                passed_over.push(pid);
            }
            continue;
        }
        // Connections it took before it is traced are its clients' where
        // their port listens, as at the start: known before its first bytes
        // are looked at.
        for (netns, port) in &crate::procfs::listeners(Path::new("/proc")).ports {
            let mut key = [0u8; 8];
            key[..4].copy_from_slice(&netns.to_ne_bytes());
            key[4..6].copy_from_slice(&port.to_ne_bytes());
            let _ = attached
                .skel
                .maps
                .REQ_LISTEN
                .update(&key, &[1], MapFlags::ANY);
        }
        // The request programs are on by now: the TLS probes can go on with the rest.
        // A process before it that had this number went unnoticed.
        probes.release(&attached.skel, pid);
        let (mut found, tls) = inspect_and_attach(&attached.skel, opt, pid, &mut probes);
        follow_tls(&attached.skel, pid, tls, &mut found, &mut probes);
        // Only if the process is still there: it may have exited meanwhile.
        if seen.delete(&key).is_ok()
            && procs
                .update(&key, &found.cfg.to_bytes(), MapFlags::ANY)
                .is_ok()
        {
            attached.mark_process(pid);
            changed = true;
            notes.push(ProcessNote::of(pid, &found));
        }
    }
    say_passed_over(&passed_over);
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
    notes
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
                "probe Tokio(Poll) at 0x1: failed to attach uprobe: Too many open files (os error 24)"
            )
            .contains("ulimit -n")
        );
        assert_eq!(attach_hint("probe Tokio(Poll) at 0x1: no such file"), "");
    }
}
