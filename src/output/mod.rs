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

/// Where an output writes: the standard output, a batch in one write, by a
/// thread of its own. Line by line, a server answering tens of thousands of
/// calls a second fills the ring buffer faster than the agent empties it when
/// every call is listed (`--above 0`); and a write that waits (a file on a
/// busy disk, a pipe whose reader is behind) would keep the agent from
/// emptying it at all. What is written waits in memory instead, up to
/// [`OUT_WAITING`]; past that, the writer is waited for.
pub struct Out {
    batch: Vec<u8>,
    queue: std::sync::Arc<OutQueue>,
    writer: Option<std::thread::JoinHandle<()>>,
}

/// The most that waits in memory for the standard output to take it.
const OUT_WAITING: usize = 64 << 20;
const OUT_BATCH: usize = 256 * 1024;

#[derive(Default)]
struct OutQueue {
    state: std::sync::Mutex<OutState>,
    /// There is something to write, or nothing more will come.
    some: std::sync::Condvar,
    /// There is room for more.
    room: std::sync::Condvar,
}

#[derive(Default)]
struct OutState {
    batches: std::collections::VecDeque<Vec<u8>>,
    bytes: usize,
    /// Nothing more will come (the output is dropped).
    closed: bool,
    /// The standard output takes no more (its reader is gone).
    broken: bool,
}

impl OutQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, OutState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hand `batch` to the writer, waiting while more than [`OUT_WAITING`]
    /// waits already.
    fn push(&self, batch: Vec<u8>) {
        let mut state = self.lock();
        while state.bytes >= OUT_WAITING && !state.broken {
            state = self.room.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        if state.broken {
            return;
        }
        state.bytes += batch.len();
        state.batches.push_back(batch);
        self.some.notify_one();
    }

    /// Write the batches to `to` as they come, until no more will, or
    /// until it takes one no more: with why.
    fn drain(&self, mut to: impl std::io::Write) -> std::io::Result<()> {
        loop {
            let mut state = self.lock();
            while state.batches.is_empty() && !state.closed {
                state = self.some.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            let Some(batch) = state.batches.pop_front() else {
                return Ok(());
            };
            drop(state);
            let written = to.write_all(&batch).and_then(|()| to.flush());
            let mut state = self.lock();
            state.bytes -= batch.len();
            if written.is_err() {
                state.broken = true;
                state.batches.clear();
                state.bytes = 0;
            }
            self.room.notify_all();
            written?;
        }
    }
}

impl std::io::Write for Out {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.batch.extend_from_slice(bytes);
        if self.batch.len() >= OUT_BATCH {
            self.flush()?;
        }
        Ok(bytes.len())
    }

    /// Hands what was written to the writer; it is out once the writer has
    /// written it, at the latest when the output is dropped.
    fn flush(&mut self) -> std::io::Result<()> {
        if !self.batch.is_empty() {
            self.queue.push(std::mem::replace(
                &mut self.batch,
                Vec::with_capacity(OUT_BATCH),
            ));
        }
        Ok(())
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        let _ = std::io::Write::flush(self);
        self.queue.lock().closed = true;
        self.queue.some.notify_one();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

/// The standard output took no more, and what was to be written after
/// that was not: the run has not said what it saw.
static OUT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the output was cut short by an error writing it (a full disk, a
/// quota, a device gone). The run ends then, and is to end as failed.
pub fn failed() -> bool {
    OUT_FAILED.load(std::sync::atomic::Ordering::Relaxed)
}

/// The standard output failed with `error`: say so where it can still be
/// said, and end the run as a signal would, its probes taken off. Once,
/// nothing was said, every record after it was dropped, and the run went on
/// to end as if all was well.
fn out_failed(error: &std::io::Error) {
    OUT_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
    eprintln!("blame: writing the output failed: {error}; what came after is lost, stopping");
    // SAFETY: sends this process a signal its run waits for.
    unsafe {
        libc::raise(libc::SIGTERM);
    }
}

fn out() -> Out {
    out_to(std::io::stdout(), out_failed)
}

fn out_to(to: impl std::io::Write + Send + 'static, failed: fn(&std::io::Error)) -> Out {
    let queue = std::sync::Arc::new(OutQueue::default());
    let theirs = queue.clone();
    Out {
        batch: Vec::with_capacity(OUT_BATCH),
        queue,
        writer: Some(std::thread::spawn(move || {
            if let Err(error) = theirs.drain(to) {
                failed(&error);
            }
        })),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// Takes nothing while `held`, then everything.
    struct Slow {
        held: Arc<Mutex<()>>,
        got: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _wait = self.held.lock().unwrap();
            self.got.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn what_is_written_does_not_wait_for_a_slow_reader_and_all_of_it_comes_out() {
        let held = Arc::new(Mutex::new(()));
        let got = Arc::new(Mutex::new(Vec::new()));
        let mut out = super::out_to(
            Slow {
                held: held.clone(),
                got: got.clone(),
            },
            |_| panic!("the writer did not fail"),
        );
        let stall = held.lock().unwrap();
        // Returns with the reader taking nothing.
        for i in 0..1000u32 {
            writeln!(out, "line {i}").unwrap();
            out.flush().unwrap();
        }
        assert!(got.lock().unwrap().is_empty());
        drop(stall);
        drop(out);
        let text = String::from_utf8(got.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1000);
        assert_eq!(text.lines().last(), Some("line 999"));
    }

    struct Gone;

    impl Write for Gone {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    static TOLD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    #[test]
    fn a_reader_that_is_gone_holds_nothing_up_and_is_told_of_once() {
        let mut out = super::out_to(Gone, |error| {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            TOLD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        let big = vec![b'x'; 1 << 20];
        // Far more than may wait in memory: none of it waits for a writer that gave up.
        for _ in 0..200 {
            out.write_all(&big).unwrap();
            out.flush().unwrap();
        }
        drop(out);
        assert_eq!(TOLD.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
