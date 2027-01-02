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
#[cfg(test)]
mod bpf_stack;
mod clock;
mod flight;
mod fsvc;
mod hist;
mod identity;
mod inbox;
mod methods;
mod needs;
mod output;
mod places;
mod proc_cpu;
mod process;
mod procfs;
mod proto;
mod runtime;
mod stats;
mod summary;
mod tls;
mod unwind;
mod wire;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use crate::wire::{Counter, REQ_F_HTTP2, RUNQ_BUCKETS};
use anyhow::{Context as _, Result};
use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};

use crate::{
    bpf::{Events, Skel},
    clock::boot_to_wall_offset_ns,
    hist::{Hist, delta},
    identity::Resolver,
    stats::{Counters, UsageTracker},
};

use attach::attach;
use inbox::{Inbox, receive};
use output::{Output, Request, RunEnd, Start, Summary};
use process::{ProcessNote, inspect_new_processes, raise_open_files_limit};
use summary::{aggregate, bpf_cost, read_groups};

#[derive(Debug, Parser)]
#[clap(about = "Where the time of a service's requests went, from eBPF")]
pub struct Opt {
    /// Show requests that took at least this many milliseconds.
    #[clap(long, default_value_t = 100.0, value_name = "MS")]
    above: f64,

    /// Trace only this process, whatever its runtime; may be given more
    /// than once. Default: the Go and tokio processes that listen for or
    /// accept TCP connections.
    #[clap(long = "pid", value_name = "PID")]
    pids: Vec<u32>,

    /// Stop after this many seconds. Default: run until interrupted.
    #[clap(long, value_name = "SECS")]
    duration: Option<u64>,

    /// Seconds between per-service summaries. 0 prints one only on exit.
    /// Default: 10, or 2 with `--tui`.
    #[clap(long, value_name = "SECS")]
    interval: Option<u64>,

    /// Services to show per summary; the rest are left out.
    #[clap(long, default_value_t = 20, value_name = "N")]
    rows: usize,

    /// Everything as JSON, one object per line: slow requests, summaries by
    /// service and by method, what was found out about each process, and
    /// what was lost. `--json-fields` says what the fields mean.
    #[clap(long)]
    json: bool,

    /// A screen kept up to date instead of lines: the methods and where
    /// their time went, the slow requests as they end, and one of them in
    /// full. Needs a terminal; the summary of the run is printed when it
    /// ends (`q`).
    #[clap(long, conflicts_with = "json")]
    tui: bool,

    /// Print what every field of the `--json` records means, and exit.
    #[clap(long)]
    json_fields: bool,

    /// Connections that can be followed at once. Shrink it to exercise the
    /// loss accounting.
    #[clap(long, value_name = "N")]
    max_connections: Option<u32>,

    /// Requests that can be in flight at once.
    #[clap(long, value_name = "N")]
    max_requests: Option<u32>,

    /// Attribute by thread in every process, also where a Go or tokio
    /// runtime was recognised: no probes in the processes' own code.
    /// Without `--pid`, every server is followed so, not only the Go and
    /// tokio ones. By
    /// default blame follows goroutines and tokio
    /// tasks, the ones a request spawns too, and why they wait.
    #[clap(long)]
    threads_only: bool,

    /// Read the requests of TLS connections (HTTPS, gRPC over TLS) from the
    /// TLS library where it hands the plaintext over, in each traced process:
    /// OpenSSL's libssl when it is loaded (`SSL_read`, `SSL_write` and their
    /// `_ex` forms, `SSL_sendfile`), Go's crypto/tls (`(*Conn).Read` and
    /// `Write`), rustls 0.23. Each of those calls then costs a trap
    /// into the kernel, two for Go's: on light requests over TLS that is a
    /// large share of throughput, so it is off unless asked for. Without `--pid`, libssl's
    /// probes are on the file: other programs that use the same libssl pay
    /// that trap as well. Without it, client
    /// connections that begin with a TLS handshake are counted as
    /// `tls_unread`.
    #[clap(long)]
    tls: bool,

    /// Say where in its code a request's goroutine or tokio task waited: the
    /// function and line it was at when it left its thread, the library
    /// call it waited in, and for how long (`waited at` in a listed request,
    /// `time.waited_at` with `--json`). The stack is taken where the
    /// goroutine parks (Go), or where the task's waker is copied for what
    /// will wake it (tokio: one more probe, on every such copy in the
    /// process). Go's stack is walked by frame pointers; a Rust program's on
    /// x86-64, which keeps none unless built to, by the unwind rules in its
    /// binary (`.eh_frame`).
    /// Names come from the binary's symbols, lines from its debug
    /// information if it has any.
    #[clap(long = "where")]
    wait_places: bool,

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
    run(opt).await?;
    // The output was cut short (output::out_failed said why): not a run that went well.
    if output::failed() {
        std::process::exit(1);
    }
    Ok(())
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
        println!("{:#}", output::json::fields());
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
    let mut places = places::Places::new();
    resolver.refresh();

    let started = Instant::now();
    // The windows and the end of the run are counted from one moment, the run's start, so
    // that a run of a whole number of windows ends on the last one's tick
    // and not a moment before or after it.
    let begun = tokio::time::Instant::now();
    let mut usage = UsageTracker::new()?;
    let interval = opt.interval.unwrap_or(if opt.tui { 2 } else { 10 });
    let mode = match (opt.json, opt.tui) {
        (true, _) => output::Mode::Json,
        (_, true) => output::Mode::Tui,
        _ => output::Mode::Text,
    };
    let mut out = output::new(
        mode,
        output::Config {
            wall_offset: boot_to_wall_offset_ns()?,
            rows: opt.rows,
            wait_places: opt.wait_places,
        },
    )?;
    let out = out.as_mut();
    out.start(&Start {
        slow_ns: slow_ns(&opt),
        window_s: interval,
        traced: attached.traced_at_start,
        traced_by_pid: !opt.pids.is_empty(),
        table_bytes: attached.table_bytes,
    });
    tell(out, &attached.notes);

    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    // Created once: a fresh listener per loop pass misses a Ctrl-C that
    // arrives while a branch body runs.
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let timer = tokio::time::sleep_until(
        begun
            + opt
                .duration
                .map_or(Duration::from_secs(10 * 365 * 86_400), Duration::from_secs),
    );
    tokio::pin!(timer);
    let every = Duration::from_secs(interval.max(1));
    let mut ticker = tokio::time::interval_at(begun + every, every);
    // A window that comes late (the agent was held up, or kept from a CPU)
    // is followed by the next a full interval later, not by the windows
    // that were missed, each of no length.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut drain = tokio::time::interval(DRAIN_EVERY);
    let mut look = tokio::time::interval(INSPECT_EVERY);

    // The named processes whose own processes were said not to be followed.
    let mut children_warned = HashSet::new();
    let mut previous: HashMap<u64, Hist> = HashMap::new();
    // The first read is where steal and cgroup throttling are counted from.
    let mut cpu_tracker = proc_cpu::Tracker::default();
    let mut previous_cpu = cpu_tracker.read(skel)?;
    // The first window is from where the run is: what the total is over.
    let mut window_started = started;
    // A window is closed: at every tick, and once more when the run ends,
    // for what came since the last tick (`$last`), so that the windows add
    // up to the run.
    macro_rules! close_window {
        ($last:expr) => {{
            // The requests that ended so far are taken in first: the
            // kernel side has them in its histograms already, and a
            // window is to say the same requests by service and by
            // method.
            events.drain()?;
            take_requests(&inbox, &mut resolver, &opt, skel, &mut places, out);
            // At the end they were looked at before the requests stopped.
            if !$last {
                tell_in_flight(&inbox, &mut resolver, &opt, skel, &mut places, out);
            }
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
            // Not read again after the last window.
            #[allow(unused_assignments)]
            {
                window_started = Instant::now();
            }
            let slow = inbox.borrow().slow;
            // The last one is left out if it is no window at all: the run
            // ended on a tick.
            let empty = services.is_empty()
                && by_method.is_empty()
                && over_ns * 20 < interval * 1_000_000_000;
            if !($last && empty) {
                out.summary(
                    &Summary {
                        window_s: Some(interval),
                        services: &services,
                        methods: &methods::rows(&by_method, |cgroup| resolver.label(cgroup)),
                        cpu: &cpu,
                        over_ns,
                        counters: &counters,
                        slow,
                    },
                    None,
                );
            }
            if !$last && out.wants_so_far() {
                let services = aggregate(&previous, &mut resolver);
                let rows = methods::rows(inbox.borrow().methods.total(), |cgroup| {
                    resolver.label(cgroup)
                });
                out.so_far(&Summary {
                    window_s: None,
                    services: &services,
                    methods: &rows,
                    cpu: &previous_cpu,
                    over_ns: elapsed_ns(started),
                    counters: &counters,
                    slow,
                });
            }
        }};
    }
    loop {
        tokio::select! {
            // In this order: where the run ends on a tick, it ends, and the
            // window that was due is the last one, in full.
            biased;
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = &mut timer => break,
            _ = look.tick() => {
                tell(out, &inspect_new_processes(&attached, &opt));
                process::warn_of_children(Path::new("/proc"), &opt.pids, &mut children_warned);
            }
            _ = drain.tick() => {
                events.drain()?;
                take_requests(&inbox, &mut resolver, &opt, skel, &mut places, out);
            }
            // The kernel side asks for this when the buffer is filling up.
            consumed = events.wait() => {
                consumed.context("ring buffer consumer failed")?;
                take_requests(&inbox, &mut resolver, &opt, skel, &mut places, out);
            }
            _ = ticker.tick(), if interval > 0 => {
                close_window!(false);
            }
        }
    }

    let elapsed = started.elapsed();
    events.drain()?;
    take_requests(&inbox, &mut resolver, &opt, skel, &mut places, out);
    tell_in_flight(&inbox, &mut resolver, &opt, skel, &mut places, out);
    attached.stop_requests();
    if interval > 0 {
        close_window!(true);
    } else {
        events.drain()?;
        take_requests(&inbox, &mut resolver, &opt, skel, &mut places, out);
    }
    let slow = inbox.borrow().slow;
    let counters = Counters::read(skel)?;
    let cpu = cpu_tracker.read(skel)?;
    let over_ns = elapsed_ns(started);
    let services = aggregate(&read_groups(skel)?, &mut resolver);
    let usage = usage.sample()?;
    let inbox = inbox.borrow();
    let end = RunEnd {
        cpu_percent: usage.cpu_percent,
        rss_bytes: usage.rss_bytes,
        rejected: inbox.rejected,
        bpf_cost: bpf_cost(skel, elapsed, counters.get(Counter::ReqFinished))?,
    };
    out.summary(
        &Summary {
            window_s: None,
            services: &services,
            methods: &methods::rows(inbox.methods.total(), |cgroup| resolver.label(cgroup)),
            cpu: &cpu,
            over_ns,
            counters: &counters,
            slow,
        },
        Some(&end),
    );
    Ok(())
}

/// Say what was found out about processes: what blame does not know of
/// them as warnings, the rest as the output has it.
fn tell(out: &mut dyn Output, notes: &[ProcessNote]) {
    for note in notes {
        note.warn();
        out.process(note);
    }
}

fn elapsed_ns(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Requests that took at least this long are slow (`--above`).
fn slow_ns(opt: &Opt) -> u64 {
    (opt.above.max(0.0) * 1e6) as u64
}

/// Take in the requests that arrived since the last call: sum them up, and
/// list the slow ones.
fn take_requests(
    inbox: &RefCell<Inbox>,
    resolver: &mut Resolver,
    opt: &Opt,
    skel: &Skel,
    places: &mut places::Places,
    out: &mut dyn Output,
) {
    let mut inbox = inbox.borrow_mut();
    let Inbox {
        cgroups,
        requests,
        meta,
        methods,
        slow,
        ..
    } = &mut *inbox;
    for event in cgroups.drain(..) {
        resolver.learn(&event);
    }
    let slow_ns = slow_ns(opt);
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
        // Named now: by the end of the run the process may be gone.
        let waited = if opt.wait_places {
            places.of(skel, &event)
        } else {
            Vec::new()
        };
        out.request(&Request {
            event: &event,
            what: what.as_ref(),
            waited: &waited,
            open: None,
            service: &resolver.label(event.hdr.cgroup_id),
        });
    }
    out.flush();
    meta.forget_closed();
}

/// The requests that have not ended and began at least `--above` ago, as
/// they are now, oldest first. One that goes on
/// is told again at the next look, and once more when it ends.
fn tell_in_flight(
    inbox: &RefCell<Inbox>,
    resolver: &mut Resolver,
    opt: &Opt,
    skel: &Skel,
    places: &mut places::Places,
    out: &mut dyn Output,
) {
    let slow_ns = slow_ns(opt);
    let mut events = flight::read(skel);
    events.retain(|event| event.latency_ns() >= slow_ns);
    events.sort_by_key(|event| event.hdr.ts_boot_ns);
    let inbox = inbox.borrow();
    for event in &events {
        let what = (event.flags & REQ_F_HTTP2 != 0)
            .then(|| inbox.meta.so_far(event.conn, event.stream_id))
            .flatten();
        let (waited, open) = if opt.wait_places {
            (places.of(skel, event), places.of_open(skel, event))
        } else {
            (Vec::new(), None)
        };
        out.request(&Request {
            event,
            what: what.as_ref(),
            waited: &waited,
            open: open.as_ref(),
            service: &resolver.label(event.hdr.cgroup_id),
        });
    }
    out.flush();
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
            open: 0,
            open_why: 0,
            _pad2: [0; 2],
            conn: 0,
            helper_cpu_ns: 0,
            helper_runq_ns: 0,
            helper_down_ns: 0,
            helper_client_ns: 0,
            helper_io_ns: 0,
            helper_mem_ns: 0,
            helper_other_ns: 0,
            helpers: 0,
            bits: 0,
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
            reclaim_ns: 0,
            helper_reclaim_ns: 0,
            lport: 8080,
            rport: 51234,
            status: 200,
            flags: 0,
            line_len: line.len() as u8,
            line: bytes,
            waited_at: Default::default(),
            waited_elsewhere_ns: 0,
            waited_to_run_ns: 0,
            before_handler_runnable_ns: 0,
            open_at: Default::default(),
            parked_client_ns: 0,
            parked_down_ns: 0,
            resp_ns: 0,
            resp_body_ns: 0,
            resp_last_ns: 0,
            resp_gap_ns: 0,
            resp_gap_at_ns: 0,
        }
    }
}
