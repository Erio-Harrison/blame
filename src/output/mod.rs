//! What blame found, shown: as lines for a person ([`text`]), as JSON
//! records for a program ([`json`]), or as a screen that is kept up to date
//! ([`tui`]).
//!
//! The main loop says what happened, in the order it did, as the calls of
//! [`Output`]; a way of showing it is one implementation of that. None of
//! them reads the kernel side's tables or decides what is slow: what they
//! are given is all there is to show, so that what one of them shows the
//! others can too.

pub mod json;
pub mod text;
pub mod tui;

use std::collections::BTreeMap;

use crate::{
    hist::Hist, methods::Row, places::Waited, proc_cpu::ProcCpu, process::ProcessNote,
    proto::h2meta::Meta, stats::Counters, wire::RequestEvent,
};

/// The run begins: the programs are attached.
pub struct Start {
    /// Requests that took at least this long are slow.
    pub slow_ns: u64,
    /// Seconds between the summaries of a window; 0: only the final one.
    pub window_s: u64,
    /// Processes traced from the start, and whether they were named
    /// (`--pid`) or are the ones found listening.
    pub traced: usize,
    pub traced_by_pid: bool,
    /// Memory of the kernel side's tables.
    pub table_bytes: u64,
}

/// One slow request that is listed: one that ended, or one in flight as it
/// was when looked at (`RequestEvent::in_flight`).
pub struct Request<'a> {
    pub event: &'a RequestEvent,
    /// HTTP/2: what its headers said.
    pub what: Option<&'a Meta>,
    /// With `--where`: where it waited.
    pub waited: &'a [Waited],
    /// With `--where`, in flight: where its own unit waits now.
    pub open: Option<&'a Waited>,
    /// The service it belongs to, [`crate::identity::UNATTRIBUTED`] if none
    /// is known.
    pub service: &'a str,
}

/// What a window, or the whole run, summed up to.
pub struct Summary<'a> {
    /// The window's length; `None`: the whole run.
    pub window_s: Option<u64>,
    /// Latency by service, named as in [`Request::service`].
    pub services: &'a [(String, Hist)],
    /// Requests by service and method, slowest first (`methods::rows`).
    pub methods: &'a [Row],
    pub cpu: &'a BTreeMap<u32, ProcCpu>,
    /// The time `cpu` covers.
    pub over_ns: u64,
    pub counters: &'a Counters,
    /// Slow requests so far: each was listed.
    pub slow: u64,
}

/// What only the summary of the whole run says: what the agent itself used
/// and rejected.
pub struct RunEnd {
    pub cpu_percent: f64,
    pub rss_bytes: u64,
    pub rejected: u64,
    /// What the kernel side's programs cost (`summary::bpf_cost`).
    pub bpf_cost: String,
}

/// The latency of a service's requests, the answered ones, as well as it
/// is known. The kernel side's histogram has every one but is coarse; the
/// requests the agent was told of, summed by method (`stats`: those of the
/// service's methods), are read finer and with the longest known exactly.
/// `complete`: no record was lost on the way to the agent (`ringbuf_full`),
/// and the service is what the agent was told, to the request: the same
/// requests its methods have. Otherwise the number of requests is the
/// kernel side's, and so is the rest when many were lost, as what is left
/// may not be like the others. None: nothing to say of the service yet.
pub fn service_latency<'a>(
    hist: &Hist,
    stats: impl Iterator<Item = &'a crate::methods::Stats>,
    complete: bool,
) -> Option<crate::hist::Summary> {
    let coarse = crate::hist::summary(hist);
    let mut fine = crate::hist::Fine::default();
    let mut max_ns = 0;
    for stats in stats {
        fine.merge(&stats.answered);
        max_ns = max_ns.max(stats.answered_max_ns);
    }
    let told = fine.samples();
    if complete {
        // What ended after the agent last emptied the buffer is in the
        // kernel side's histogram already: it is said with the next window.
        return (told > 0).then(|| fine.summary(max_ns));
    }
    if coarse.samples == 0 {
        return None;
    }
    if told == 0 || told * 10 < coarse.samples * 9 {
        return Some(coarse);
    }
    Some(crate::hist::Summary {
        samples: coarse.samples,
        ..fine.summary(max_ns)
    })
}

/// The services of a summary that had requests answered, each with its latency.
pub fn services(summary: &Summary<'_>) -> Vec<(String, crate::hist::Summary)> {
    let complete = summary.counters.get(crate::wire::Counter::RingbufFull) == 0;
    summary
        .services
        .iter()
        .filter_map(|(name, hist)| {
            let of_it = summary
                .methods
                .iter()
                .filter(|row| row.service == *name)
                .map(|row| &row.stats);
            Some((name.clone(), service_latency(hist, of_it, complete)?))
        })
        .collect()
}

/// A way of showing what blame found. Called in the order things happen:
/// `start` once, then processes, requests and the summaries of windows as
/// they come, and the summary of the whole run (with its `RunEnd`) last.
pub trait Output {
    fn start(&mut self, start: &Start);

    /// Something was found out about a traced process.
    fn process(&mut self, note: &ProcessNote);

    /// A slow request to list. Several may follow each other; they need to
    /// be out only by the next `flush`.
    fn request(&mut self, request: &Request<'_>);

    /// The requests that had arrived are all given.
    fn flush(&mut self);

    fn summary(&mut self, summary: &Summary<'_>, end: Option<&RunEnd>);

    /// Whether `so_far` is to be told: summing the run up after every
    /// window is work only an output that shows it is worth.
    fn wants_so_far(&self) -> bool {
        false
    }

    /// After the summary of a window: what the run summed up to so far.
    fn so_far(&mut self, _summary: &Summary<'_>) {}
}

/// What an output is told once, of the options.
#[derive(Clone, Copy)]
pub struct Config {
    /// Boot time to wall-clock time, in nanoseconds.
    pub wall_offset: i128,
    /// Rows of a summary table (`--rows`).
    pub rows: usize,
    /// `--where`: requests say where they waited.
    pub wait_places: bool,
}

/// The ways there are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Text,
    Json,
    Tui,
}

/// The output asked for.
pub fn new(mode: Mode, config: Config) -> anyhow::Result<Box<dyn Output>> {
    Ok(match mode {
        Mode::Text => Box::new(text::Text::new(config)),
        Mode::Json => Box::new(json::Json::new(config)),
        Mode::Tui => Box::new(tui::Tui::new(config)?),
    })
}

/// Where an output writes: the standard output, a batch in one write. Line
/// by line, a server answering tens of thousands of calls a second fills
/// the ring buffer faster than the agent empties it when every call is
/// listed (`--above 0`).
type Out = std::io::BufWriter<std::io::Stdout>;

fn out() -> Out {
    std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout())
}
