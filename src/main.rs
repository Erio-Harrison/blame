//! blame: where the time of a service's requests went, from eBPF, without
//! changing or restarting the service.
//!
//! Each HTTP/1.1 request and HTTP/2 or gRPC call the traced processes serve,
//! split into time on a CPU, waiting for one, and blocked on the disk, a
//! downstream call, a file service and the like, by thread, goroutine or
//! tokio task. Requests that took longer than a threshold are listed, every
//! request is summed up.

// The description of the JSON fields (`--json-fields`) is one `json!`
// of more entries than the default limit lets the macro expand.
#![recursion_limit = "256"]

mod arch;
mod attach;
mod bpf;
mod clock;
mod fsvc;
mod hist;
mod identity;
mod inbox;
mod json;
mod methods;
mod proc_cpu;
mod process;
mod procfs;
mod proto;
mod render;
mod runtime;
mod stats;
mod summary;
mod tls;
mod wire;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use crate::wire::{Counter, REQ_F_HTTP2, RUNQ_BUCKETS, RequestEvent};
use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    bpf::{Events, Skel},
    clock::boot_to_wall_offset_ns,
    hist::{Hist, delta},
    identity::{Resolver, UNATTRIBUTED},
    proto::h2meta::Meta,
    stats::{Counters, UsageTracker, human_bytes},
};

use attach::attach;
use inbox::{Inbox, Slowest, place_stream_ids, receive};
use process::{follow_openmp_functions, inspect_new_processes, raise_open_files_limit};
use render::{fmt_ns, render_raw, render_request};
use summary::{aggregate, kernel_line, print_bpf_cost, read_groups, render_services, request_line};

#[derive(Debug, Parser)]
#[clap(about = "Where the time of a service's requests went, from eBPF")]
pub struct Opt {
    /// Show requests that took at least this many milliseconds.
    #[clap(long, default_value_t = 100.0, value_name = "MS")]
    above: f64,

    /// Trace only this process; may be given more than once. Default: every
    /// process that listens for or accepts TCP connections.
    #[clap(long = "pid", value_name = "PID")]
    pids: Vec<u32>,

    /// Stop after this many seconds. Default: run until interrupted.
    #[clap(long, value_name = "SECS")]
    duration: Option<u64>,

    /// Seconds between per-service summaries. 0 prints one only on exit.
    #[clap(long, default_value_t = 10, value_name = "SECS")]
    interval: u64,

    /// Services to show per summary; the rest are left out.
    #[clap(long, default_value_t = 20, value_name = "N")]
    rows: usize,

    /// One `key=value` line per request, with raw timestamps, for scripts.
    #[clap(long)]
    raw: bool,

    /// Everything as JSON, one object per line: slow requests, summaries by
    /// service and by method, what was found out about each process, and
    /// what was lost. `--json-fields` says what the fields mean.
    #[clap(long, conflicts_with = "raw")]
    json: bool,

    /// Print what every field of the `--json` records means, and exit.
    #[clap(long)]
    json_fields: bool,

    /// List only the N slowest of the slow requests, at the end of the run,
    /// instead of each one as it ends; the others are only counted (they
    /// are still in the summaries). 0: every one, as it ends. Default: 0,
    /// or 50 with `--json`, whose reader may not have room for more.
    #[clap(long, value_name = "N")]
    list: Option<u64>,

    /// Connections that can be followed at once. Shrink it to exercise the
    /// loss accounting.
    #[clap(long, value_name = "N")]
    max_connections: Option<u32>,

    /// Requests that can be in flight at once.
    #[clap(long, value_name = "N")]
    max_requests: Option<u32>,

    /// Attribute by thread in every process, also where a Go or tokio
    /// runtime was recognised.
    #[clap(long)]
    threads_only: bool,

    /// Follow the runtime more closely, for the time of an investigation:
    /// the goroutines and tokio tasks a request spawns (their time is shown
    /// as the request's helpers'), and, for Go, why the request's goroutine
    /// was on no thread (parked on a channel, a lock, a timer, the network,
    /// the garbage collector, or waiting to be run). Go needs probes on
    /// goroutine creation, parking and scheduling for it, which cost some
    /// 10-13% of throughput on light requests (the default mode some 6-8%).
    /// In a process attributed by thread that computes in parallel with
    /// GNU's OpenMP runtime (libgomp, as PyTorch's wheels do): the threads
    /// of a team that take up a request's work, shown the same way.
    #[clap(long, conflicts_with = "threads_only")]
    deep: bool,
    /// Read the requests of TLS connections (HTTPS, gRPC over TLS) from the
    /// TLS library where it hands the plaintext over, in each traced process:
    /// OpenSSL's libssl when it is loaded (`SSL_read`, `SSL_write` and their
    /// `_ex` forms, `SSL_sendfile`), Go's crypto/tls (`(*Conn).Read` and
    /// `Write`, on arm64), rustls 0.23. Each of those calls then costs a trap
    /// into the kernel, two for Go's: on light requests over TLS that is a
    /// large share of throughput (measured with one CPU saturated, on top of
    /// what blame costs without it: some 10-17% for gRPC calls, 25-30%
    /// for HTTP/1.1 requests of 100 bytes, 40-50% with OpenSSL at 60k
    /// requests/s), so it is off unless asked for. Without `--pid`, libssl's
    /// probes are on the file: other programs that use the same libssl pay
    /// that trap as well. Without it, client
    /// connections that begin with a TLS handshake are counted as
    /// `tls_unread`.
    #[clap(long)]
    tls: bool,

    /// BTF file to relocate the programs against instead of the running
    /// kernel's, for kernels built without BTF (e.g. one from BTFHub).
    #[clap(long, value_name = "PATH")]
    btf: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Rust has SIGPIPE ignored, and `println!` panics when what reads the
    // output has gone (`blame --json | head -1`): end as other tools
    // do. Nothing else written to can close on it.
    // SAFETY: sets a signal's disposition back to the default.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let opt = Opt::parse();
    env_logger::init();
    bpf::init_logging();
    if let Some(path) = &opt.btf {
        bpf::set_target_btf(path.clone());
    }
    run(opt).await
}

/// How often processes the kernel side found by itself are looked at. Until
/// then such a process is attributed by thread.
const INSPECT_EVERY: Duration = Duration::from_secs(1);

/// How often the ring buffer is emptied. The kernel side wakes the agent only
/// when the buffer is filling up, so this bounds how late a slow request is
/// shown.
const DRAIN_EVERY: Duration = Duration::from_millis(200);

async fn run(opt: Opt) -> Result<()> {
    if opt.json_fields {
        println!("{:#}", json::fields());
        return Ok(());
    }
    raise_open_files_limit();
    let attached = attach(&opt)?;
    let skel = &attached.skel;
    let inbox: Rc<RefCell<Inbox>> = Rc::default();
    let sink = Rc::clone(&inbox);
    let events = Events::new(&skel.maps.EVENTS, move |record| {
        receive(&mut sink.borrow_mut(), record);
    })?;
    let mut resolver = Resolver::new();
    resolver.refresh();
    let wall_offset = boot_to_wall_offset_ns()?;

    let started = Instant::now();
    let mut usage = UsageTracker::new()?;
    let slow_ns = (opt.above.max(0.0) * 1e6) as u64;
    if opt.json {
        println!(
            "{}",
            json::start(
                slow_ns,
                opt.interval,
                list_max(&opt),
                attached.traced_at_start
            )
        );
    } else {
        println!(
            "blame: attached (requests >= {}, {} traced at start, tables {})",
            fmt_ns(slow_ns),
            if opt.pids.is_empty() {
                format!("{} listening processes", attached.traced_at_start)
            } else {
                format!("{} listed processes", attached.traced_at_start)
            },
            human_bytes(attached.table_bytes),
        );
    }
    for note in &attached.notes {
        note.print(&opt);
    }

    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    // Created once: a fresh listener per loop pass misses a Ctrl-C that
    // arrives while a branch body runs.
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let timer = tokio::time::sleep(
        opt.duration
            .map_or(Duration::from_secs(10 * 365 * 86_400), Duration::from_secs),
    );
    tokio::pin!(timer);
    let mut ticker = tokio::time::interval(Duration::from_secs(opt.interval.max(1)));
    ticker.tick().await; // completes immediately
    let mut drain = tokio::time::interval(DRAIN_EVERY);
    let mut look = tokio::time::interval(INSPECT_EVERY);

    // The named processes whose own processes were said not to be followed.
    let mut children_warned = HashSet::new();
    let mut previous: HashMap<u64, Hist> = HashMap::new();
    // The first read is where steal and cgroup throttling are counted from.
    let mut cpu_tracker = proc_cpu::Tracker::default();
    let mut previous_cpu = cpu_tracker.read(skel)?;
    let mut window_started = Instant::now();
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = &mut timer => break,
            _ = look.tick() => {
                inspect_new_processes(&attached, &opt);
                process::warn_of_children(Path::new("/proc"), &opt.pids, &mut children_warned);
            }
            _ = drain.tick() => {
                follow_openmp_functions(&attached);
                events.drain()?;
                print_requests(&inbox, &mut resolver, &opt, wall_offset, skel);
            }
            // The kernel side asks for this when the buffer is filling up.
            consumed = events.wait() => {
                consumed.context("ring buffer consumer failed")?;
                print_requests(&inbox, &mut resolver, &opt, wall_offset, skel);
            }
            _ = ticker.tick(), if opt.interval > 0 => {
                let current = read_groups(skel)?;
                let window = current
                    .iter()
                    .map(|(id, hist)| {
                        let zero = [0u64; RUNQ_BUCKETS as usize];
                        (*id, delta(hist, previous.get(id).unwrap_or(&zero)))
                    })
                    .collect();
                previous = current;
                let services = aggregate(&window, &mut resolver);
                let by_method = inbox.borrow_mut().methods.take_window();
                let counters = Counters::read(skel)?;
                let cpu_now = cpu_tracker.read(skel)?;
                let cpu = proc_cpu::window(&cpu_now, &previous_cpu);
                previous_cpu = cpu_now;
                let over_ns = elapsed_ns(window_started);
                window_started = Instant::now();
                let (slow, listed) = (inbox.borrow().slow, inbox.borrow().listed);
                let summary = Summary {
                    window_s: Some(opt.interval),
                    services: &services,
                    by_method: &by_method,
                    cpu: &cpu,
                    over_ns,
                    counters: &counters,
                    slow,
                    listed,
                };
                print_summaries(&summary, None, &mut resolver, &opt, skel)?;
            }
        }
    }

    let elapsed = started.elapsed();
    events.drain()?;
    print_requests(&inbox, &mut resolver, &opt, wall_offset, skel);
    print_slowest(&inbox, &mut resolver, &opt, wall_offset);
    let (slow, shown) = (inbox.borrow().slow, inbox.borrow().listed);
    let counters = Counters::read(skel)?;
    let cpu = cpu_tracker.read(skel)?;
    let over_ns = elapsed_ns(started);
    let services = aggregate(&read_groups(skel)?, &mut resolver);
    let usage = usage.sample()?;
    let inbox = inbox.borrow();
    let summary = Summary {
        window_s: None,
        services: &services,
        by_method: inbox.methods.total(),
        cpu: &cpu,
        over_ns,
        counters: &counters,
        slow,
        listed: shown,
    };
    let end = RunEnd {
        elapsed,
        cpu_percent: usage.cpu_percent,
        rss_bytes: usage.rss_bytes,
        rejected: inbox.rejected,
    };
    print_summaries(&summary, Some(&end), &mut resolver, &opt, skel)
}

/// What the summaries of a window or of the whole run cover.
struct Summary<'a> {
    /// The window's length; `None`: the whole run.
    window_s: Option<u64>,
    services: &'a [(String, Hist)],
    by_method: &'a methods::Sums,
    cpu: &'a std::collections::BTreeMap<u32, proc_cpu::ProcCpu>,
    /// The time `cpu` covers.
    over_ns: u64,
    counters: &'a Counters,
    /// Slow requests so far, and how many of them were written.
    slow: u64,
    listed: u64,
}

/// What only the summary of the whole run says: how long it ran, and what
/// the agent itself used and rejected.
struct RunEnd {
    elapsed: Duration,
    cpu_percent: f64,
    rss_bytes: u64,
    rejected: u64,
}

/// The summaries of a window, or (with `end`) of the whole run, in the
/// format asked for. The one place both are written, so that what one of
/// them shows the other does too.
fn print_summaries(
    summary: &Summary<'_>,
    end: Option<&RunEnd>,
    resolver: &mut Resolver,
    opt: &Opt,
    skel: &Skel,
) -> Result<()> {
    let Summary {
        window_s,
        services,
        by_method,
        cpu,
        over_ns,
        counters,
        slow,
        listed,
    } = *summary;
    if opt.json {
        let agent = end.map(|end| (end.cpu_percent, end.rss_bytes));
        print_json_summaries(
            window_s,
            services,
            by_method,
            resolver,
            (cpu, over_ns),
            json::health(window_s, counters, slow, listed, agent),
        );
        return Ok(());
    }
    match window_s {
        Some(secs) => println!("--- slow (window {secs}s) ---"),
        None => println!("\n--- slow (final) ---"),
    }
    print!("{}", render_services(services, opt.rows));
    print!("{}", render_methods(by_method, resolver, opt));
    print!("{}", render_cpu(cpu, over_ns, opt));
    if end.is_some() {
        println!("  {}", request_line(counters, listed));
        if slow > listed {
            println!("  listed  the {listed} slowest of {slow} slow requests (--list)");
        }
    }
    println!("  {}", kernel_line(counters));
    if let Some(end) = end {
        if end.rejected > 0 {
            println!("  agent   rejected_records={} (!)", end.rejected);
        }
        print_bpf_cost(skel, end.elapsed, counters.get(Counter::ReqFinished))?;
        println!(
            "  self    cpu={:.2}%  rss={}",
            end.cpu_percent,
            human_bytes(end.rss_bytes)
        );
    }
    Ok(())
}

/// What each process's threads waited for a CPU, as a table or as raw lines.
fn render_cpu(
    cpu: &std::collections::BTreeMap<u32, proc_cpu::ProcCpu>,
    over_ns: u64,
    opt: &Opt,
) -> String {
    if opt.raw {
        proc_cpu::render_raw(cpu, over_ns)
    } else {
        proc_cpu::render(cpu, over_ns, opt.rows)
    }
}

fn elapsed_ns(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// How many slow requests are listed at most; `None`: all, as they end.
fn list_max(opt: &Opt) -> Option<u64> {
    match opt.list {
        Some(0) => None,
        Some(max) => Some(max),
        None => opt.json.then_some(50),
    }
}

/// Where the requests of one batch are written: one write to the standard
/// output for the batch, not one for each. Line by line, a server answering
/// tens of thousands of calls a second fills the ring buffer faster than the
/// agent empties it when every call is listed (`--list 0`): 60-80% of the
/// records were lost so at 50,000 calls a second.
fn batch_out() -> std::io::BufWriter<std::io::StdoutLock<'static>> {
    std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock())
}

/// Write one slow request in the format asked for.
fn print_request(
    out: &mut impl Write,
    event: &RequestEvent,
    what: Option<&Meta>,
    resolver: &mut Resolver,
    opt: &Opt,
    wall_offset: i128,
) {
    let label = resolver.label(event.hdr.cgroup_id);
    if opt.json {
        let service = (label != UNATTRIBUTED).then_some(label.as_str());
        let _ = writeln!(out, "{}", json::call(event, what, service, wall_offset));
    } else if opt.raw {
        let _ = writeln!(out, "{}", render_raw(event, what));
    } else {
        let _ = write!(out, "{}", render_request(event, what, &label, wall_offset));
    }
}

/// With `--list N`: write the N slowest requests of the run, slowest first.
fn print_slowest(inbox: &RefCell<Inbox>, resolver: &mut Resolver, opt: &Opt, wall_offset: i128) {
    let mut inbox = inbox.borrow_mut();
    let kept = std::mem::take(&mut inbox.slowest).into_sorted_vec();
    inbox.listed += kept.len() as u64;
    let mut out = batch_out();
    for one in &kept {
        print_request(
            &mut out,
            &one.event,
            one.what.as_ref(),
            resolver,
            opt,
            wall_offset,
        );
    }
    let _ = out.flush();
}

/// The summaries of a window, or of the whole run, as records: services,
/// methods, then how complete they are.
fn print_json_summaries(
    window_s: Option<u64>,
    services: &[(String, Hist)],
    by_method: &methods::Sums,
    resolver: &mut Resolver,
    (cpu, over_ns): (&std::collections::BTreeMap<u32, proc_cpu::ProcCpu>, u64),
    health: serde_json::Value,
) {
    let known = |name: &str| (name != UNATTRIBUTED).then(|| name.to_string());
    for (name, hist) in services {
        if hist.iter().sum::<u64>() > 0 {
            println!("{}", json::service(window_s, known(name).as_deref(), hist));
        }
    }
    let rows = methods::rows(by_method, |cgroup| resolver.label(cgroup));
    for row in &rows {
        println!(
            "{}",
            json::method(window_s, known(&row.service).as_deref(), row)
        );
    }
    for (pid, cpu) in cpu {
        if cpu.any() {
            println!("{}", json::process_cpu(window_s, *pid, over_ns, cpu));
        }
    }
    println!("{health}");
}

/// HTTP/2 requests by service and method, as a table or as raw lines.
fn render_methods(sums: &methods::Sums, resolver: &mut Resolver, opt: &Opt) -> String {
    let rows = methods::rows(sums, |cgroup| {
        let label = resolver.label(cgroup);
        if label == UNATTRIBUTED {
            "-".to_string()
        } else {
            label
        }
    });
    if opt.raw {
        methods::render_raw(&rows)
    } else {
        methods::render(&rows, opt.rows)
    }
}

/// Take in the requests that arrived since the last call: sum them up, and
/// list the slow ones (or keep the slowest for the end).
fn print_requests(
    inbox: &RefCell<Inbox>,
    resolver: &mut Resolver,
    opt: &Opt,
    wall_offset: i128,
    skel: &Skel,
) {
    let mut inbox = inbox.borrow_mut();
    place_stream_ids(&mut inbox, skel, opt.json);
    let Inbox {
        cgroups,
        requests,
        meta,
        methods,
        slow,
        listed,
        slowest,
        ..
    } = &mut *inbox;
    let list_max = list_max(opt);
    for event in cgroups.drain(..) {
        resolver.learn(&event);
    }
    let slow_ns = (opt.above.max(0.0) * 1e6) as u64;
    let mut out = batch_out();
    for event in requests.drain(..) {
        let http2 = event.flags & REQ_F_HTTP2 != 0;
        let what = http2
            .then(|| meta.take_at(event.conn, event.stream_id, event.end_boot_ns))
            .flatten();
        // The kernel side reports every request, to be summed up here;
        // only the slow ones are listed.
        methods.add(&event, what.as_ref());
        if event.latency_ns() < slow_ns {
            continue;
        }
        *slow += 1;
        if let Some(max) = list_max {
            slowest.push(Slowest {
                latency_ns: event.latency_ns(),
                order: *slow,
                event,
                what,
            });
            if slowest.len() as u64 > max {
                slowest.pop();
            }
            continue;
        }
        *listed += 1;
        print_request(&mut out, &event, what.as_ref(), resolver, opt, wall_offset);
    }
    let _ = out.flush();
    meta.forget_closed();
}

#[cfg(test)]
mod test_event {
    use crate::wire::{
        EVENT_VERSION, EventHeader, EventKind, REQ_LINE_LEN, RequestEvent, UNIT_THREAD, UnitKey,
    };

    /// A request event to render and parse in tests.
    pub(crate) fn event(line: &str) -> RequestEvent {
        let unit = UnitKey {
            tgid: 812,
            kind: UNIT_THREAD,
            _pad: [0; 3],
            id: 815,
        };
        let mut bytes = [0u8; REQ_LINE_LEN];
        bytes[..line.len()].copy_from_slice(line.as_bytes());
        RequestEvent {
            hdr: EventHeader {
                version: EVENT_VERSION,
                kind: EventKind::Request as u16,
                cpu: 0,
                _pad: 0,
                ts_boot_ns: 1_000_000_000,
                cgroup_id: 7,
                netns_id: 0,
                ifindex: 0,
                pid: 812,
                tid: 815,
            },
            req_id: 42,
            end_boot_ns: 1_500_000_000,
            ready_boot_ns: 999_985_000,
            first_unit: unit,
            last_unit: unit,
            cpu_ns: 3_000_000,
            runq_ns: 1_000_000,
            blocked_down_ns: 380_000_000,
            blocked_client_ns: 0,
            blocked_io_ns: 4_000_000,
            blocked_mem_ns: 2_000_000,
            blocked_other_ns: 10_000_000,
            observed_ns: 300_000_000,
            retro_ns: 100_000_000,
            down_wait_ns: 381_000_000,
            down_service_ns: 380_500_000,
            down_transfer_ns: 300_000,
            down_calls: 2,
            last_tid: 815,
            stream_id: 0,
            _pad2: 0,
            conn: 0,
            helper_cpu_ns: 0,
            helper_runq_ns: 0,
            helper_down_ns: 0,
            helper_client_ns: 0,
            helper_io_ns: 0,
            helper_mem_ns: 0,
            helper_other_ns: 0,
            helpers: 0,
            _pad3: 0,
            blocked_fsvc_ns: 0,
            helper_fsvc_ns: 0,
            parked_ns: [0; 7],
            blocked_fsvc_lock_ns: 0,
            helper_fsvc_lock_ns: 0,
            before_handler_ns: 0,
            after_handler_ns: 0,
            trace: [0; 16],
            parked_task_ns: 0,
            parked_blocking_ns: 0,
            parked_waker_ns: 0,
            parked_busy_ns: 0,
            parked_waker_gc_ns: 0,
            parked_waker_disk_ns: 0,
            parked_waker_down_ns: 0,
            parked_waker_sleep_ns: 0,
            parked_waker_client_ns: 0,
            irq_ns: 0,
            helper_irq_ns: 0,
            lport: 8080,
            rport: 51234,
            status: 200,
            flags: 0,
            line_len: line.len() as u8,
            line: bytes,
        }
    }
}
