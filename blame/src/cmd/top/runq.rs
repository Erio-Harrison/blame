//! How long runnable threads wait for a CPU: the run-queue programs of
//! `blame top`, and reading their histograms.

use std::{os::fd::OwnedFd, path::Path, time::Duration};

use anyhow::{Context as _, Result};
use blame_common::{Counter, RUNQ_BUCKETS, runq_bucket_range_us};
use libbpf_rs::{Link, MapCore, MapFlags, ProgramMut};

use crate::{
    bpf::{self, Skel},
    cgroupfs::CGROUP_ROOT,
    hist::{Hist, summary},
    procfs,
    stats::Counters,
};

/// The run-queue programs.
const PROGRAMS: [&str; 3] = ["runq_wakeup", "runq_wakeup_new", "runq_switch"];

fn programs(skel: &Skel) -> [(&'static str, &ProgramMut<'static>); 3] {
    [
        (PROGRAMS[0], &skel.progs.runq_wakeup),
        (PROGRAMS[1], &skel.progs.runq_wakeup_new),
        (PROGRAMS[2], &skel.progs.runq_switch),
    ]
}

/// The loaded and attached programs. Dropping this detaches them and ends the
/// kernel-side run time accounting.
pub struct Attached {
    /// Declared first so the programs are detached before the object closes.
    _links: Vec<Link>,
    pub skel: Skel,
    /// Held open to keep the kernel's run time accounting on.
    _stats_fd: OwnedFd,
    /// Threads whose cgroup was recorded before the programs were attached.
    pub seeded: usize,
}

/// Load the run-queue programs and attach them. `thread_entries` sizes the
/// per-thread tables (default: `pid_max`); `group_entries` sizes the
/// per-cgroup table (default: the object's own). With `seed`, the cgroup of
/// every running thread is recorded first, so threads asleep now are attributed
/// on their first wake-up, and every new cgroup is reported on the `EVENTS`
/// ring with its path.
pub fn attach(
    thread_entries: Option<u32>,
    group_entries: Option<u32>,
    seed: bool,
) -> Result<Attached> {
    let mut open = bpf::open()?;
    let mut wanted = PROGRAMS.to_vec();
    if seed {
        wanted.push("cgroup_mkdir");
    }
    bpf::autoload_only(&mut open, &wanted);
    let thread_entries = match thread_entries {
        Some(entries) => entries,
        None => read_pid_max()?,
    };
    open.maps.RUNQ_START.set_max_entries(thread_entries)?;
    open.maps.RUNQ_CGROUP.set_max_entries(thread_entries)?;
    if let Some(entries) = group_entries {
        open.maps.RUNQ_GROUP_HIST.set_max_entries(entries)?;
    }
    let skel = bpf::load(open)?;
    let stats_fd = bpf::enable_run_time_stats()?;

    // Seed before attaching so that threads already running are attributed
    // from the first event, and once more after: a thread created in between
    // has no creation event and was not in the first pass.
    let seeded = if seed { seed_threads(&skel)? } else { 0 };
    let mut links = Vec::new();
    for (name, program) in programs(&skel) {
        links.push(
            program
                .attach()
                .with_context(|| format!("attaching {name}"))?,
        );
    }
    if seed {
        // Before the caller's first cgroupfs scan, so that no cgroup created
        // after it goes unseen.
        links.push(
            skel.progs
                .cgroup_mkdir
                .attach()
                .context("attaching cgroup_mkdir")?,
        );
        let late = seed_threads(&skel)?;
        log::debug!("seeded {late} threads after attaching");
    }
    Ok(Attached {
        _links: links,
        skel,
        _stats_fd: stats_fd,
        seeded,
    })
}

/// Whether the agent is in the kernel's initial PID namespace; yes if that
/// cannot be told, as before it was asked.
fn in_initial_pid_ns() -> bool {
    procfs::pid_ns(Path::new("/proc")).is_none_or(|ns| ns.is_initial())
}

/// Record the cgroup of every thread that exists now. Idempotent: it only
/// writes the thread -> cgroup table, never a count.
///
/// The table is indexed by tid as the kernel's initial PID namespace numbers
/// threads (the scheduler hooks read it off the task). Outside that
/// namespace procfs numbers them otherwise, and nothing here can tell the
/// initial numbers: nothing is seeded, and the kernel side reads the cgroup
/// of a thread it has none for off the thread itself (`runq_switch`).
fn seed_threads(skel: &Skel) -> Result<usize> {
    if !in_initial_pid_ns() {
        return Ok(0);
    }
    let table = &skel.maps.RUNQ_CGROUP;
    let mut seeded = 0;
    for (tid, id) in procfs::thread_cgroups(Path::new(CGROUP_ROOT), Path::new("/proc")) {
        // A tid beyond the table is counted by the kernel side when it runs.
        if table
            .update(&tid.to_ne_bytes(), &id.to_ne_bytes(), MapFlags::ANY)
            .is_ok()
        {
            seeded += 1;
        }
    }
    Ok(seeded)
}

/// The distribution of waits, bucket by bucket (`bucket lo_us=.. hi_us=..
/// count=..`, the last bucket's upper bound `inf`), then its summary.
pub fn render_histogram(hist: &Hist) -> String {
    let mut out = String::new();
    for (k, &count) in hist.iter().enumerate() {
        if count > 0 {
            let (lo, hi) = runq_bucket_range_us(k as u32);
            let hi = hi.map_or_else(|| "inf".to_string(), |v| v.to_string());
            out += &format!("  bucket lo_us={lo} hi_us={hi} count={count}\n");
        }
    }
    out += &format!("  {}\n", summary(hist).render());
    out
}

/// Thread ids are below `pid_max`, so the table needs that many entries.
fn read_pid_max() -> Result<u32> {
    let text = std::fs::read_to_string("/proc/sys/kernel/pid_max").context("reading pid_max")?;
    parse_pid_max(&text)
}

fn parse_pid_max(text: &str) -> Result<u32> {
    let value: u32 = text.trim().parse().context("pid_max is not a number")?;
    anyhow::ensure!(value > 0, "pid_max is 0");
    Ok(value)
}

pub fn read_hist(skel: &Skel) -> Result<Hist> {
    let mut hist = [0u64; RUNQ_BUCKETS as usize];
    for (k, slot) in hist.iter_mut().enumerate() {
        *slot = bpf::percpu_u64_sum(&skel.maps.RUNQ_HIST, k as u32)
            .with_context(|| format!("reading histogram bucket {k}"))?;
    }
    Ok(hist)
}

pub fn kernel_line(counters: &Counters) -> String {
    let render = |counter: Counter| {
        let value = counters.get(counter);
        let flag = if counter.is_loss() && value > 0 {
            " (!)"
        } else {
            ""
        };
        format!("{}={value}{flag}", counter.name())
    };
    format!(
        "kernel  {}  {}  {}  {}  {}  {}",
        render(Counter::RunqStartInsertFailed),
        render(Counter::RunqNegativeDelta),
        render(Counter::RunqGroupInsertFailed),
        render(Counter::FieldReadFailed),
        render(Counter::RingbufFull),
        render(Counter::CgroupPathTruncated),
    )
}

/// Kernel-side cost of the programs, from the kernel's own BPF run time
/// statistics. The agent's CPU cannot show this: the probes run in whichever
/// thread is being switched.
pub fn print_bpf_cost(skel: &Skel, elapsed: Duration) -> Result<()> {
    let mut total_ns = 0u128;
    let mut switch_calls = 0u64;
    let mut lines = Vec::new();
    for (name, program) in programs(skel) {
        let (calls, ns) =
            bpf::run_stats(program).with_context(|| format!("reading info of {name}"))?;
        let ns = u128::from(ns);
        total_ns += ns;
        if name == "runq_switch" {
            switch_calls = calls;
        }
        lines.push(format!(
            "  bpf     prog={name} calls={calls} avg_ns={}",
            ns / u128::from(calls.max(1))
        ));
    }
    for line in lines {
        println!("{line}");
    }
    // Per switch, with the wakeup programs' time charged to the switches: that
    // is the budgeted figure.
    let ns_per_switch = total_ns / u128::from(switch_calls.max(1));
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(1) as f64;
    let share_pct = total_ns as f64 / (elapsed.as_secs_f64() * cpus * 1e9) * 100.0;
    println!(
        "  bpf     switch_calls={switch_calls} ns_per_switch={ns_per_switch} share_pct={share_pct:.3}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_max_parsing() {
        assert_eq!(parse_pid_max("4194304\n").unwrap(), 4_194_304);
        assert!(parse_pid_max("0").is_err());
        assert!(parse_pid_max("abc").is_err());
    }
}
