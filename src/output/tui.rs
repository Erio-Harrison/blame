//! `--tui`: a screen kept up to date, in three pages, each of which says
//! in its first line what it has found and shows the figures for it below.
//! The overview: the method most of the time goes to, in red when enough
//! requests are slow, the methods with where a request spent its time, and
//! the selected one in full. The requests: the slow ones as they end, which
//! method held them up, and the selected one hop by hop. The processes:
//! whether one is short of CPU, and what each waited for one. The tables
//! are of the last window or of the run so far (`w`). What was found and
//! the summary of the whole run are left as lines once it ends.
//!
//! Text is in the terminal's own colour, with grey for what matters less
//! and red for the one thing that is to blame; nothing else is coloured.
//!
//! The screen is drawn when something to show arrives and when a key is
//! pressed. Keys are read on a thread of their own; `q` ends the run the
//! way Ctrl-C does elsewhere, with SIGINT to the agent itself.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::File,
    io::{IsTerminal as _, Read as _, Seek as _, SeekFrom},
    os::fd::FromRawFd as _,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use ratatui::{
    DefaultTerminal, Frame,
    buffer::Buffer,
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Paragraph, Widget as _, Wrap},
};

use super::{
    Config, Output, Request, RunEnd, Start, Summary,
    text::{Text, fmt_ns, line_text, stream_name},
};
use crate::{
    clock::format_wall_clock,
    hist::{self, Hist, fmt_opt, fmt_us},
    identity::{self, UNATTRIBUTED},
    methods::{OffThread, Stats, method_of},
    places,
    proc_cpu::ProcCpu,
    process::ProcessNote,
    proto::h2meta::Meta,
    summary::kernel_line,
    wire::{
        PARKED, REQ_F_ENDED_BY_CLOSE, REQ_F_HANDLER_TIMED, REQ_F_HTTP2, REQ_F_RESET_CLIENT,
        REQ_F_RESET_SERVER, RUNQ_BUCKETS, RequestEvent, UNIT_GOROUTINE, UNIT_TOKIO_TASK,
    },
};

/// What a request's time is shown as having gone to: the kinds of the
/// breakdown, put together until they are few enough to read as a list.
const KINDS: [&str; 9] = [
    "cpu",
    "wait cpu",
    "lock/chan",
    "disk",
    "memory",
    "network",
    "client",
    "sleep",
    "other",
];
const CPU: usize = 0;
const WAIT_CPU: usize = 1;
const DISK: usize = 3;
const MEMORY: usize = 4;
const NETWORK: usize = 5;
const CLIENT: usize = 6;
const OTHER: usize = 8;

/// The kind each reason a goroutine or task was off its thread
/// (`wire::PARKED`) is shown as.
const PARKED_KIND: [usize; 18] = [
    WAIT_CPU, // runnable
    2,        // channel
    2,        // sync
    7,        // sleep
    NETWORK,  // network
    OTHER,    // gc
    OTHER,    // other
    OTHER,    // task
    OTHER,    // blocking
    WAIT_CPU, // waker_cpu
    WAIT_CPU, // late
    OTHER,    // waker_gc
    DISK,     // waker_disk
    NETWORK,  // waker_down
    7,        // waker_sleep
    CLIENT,   // waker_client
    CLIENT,   // client
    NETWORK,  // downstream
];

/// Time by kind.
type Parts = [u64; KINDS.len()];

/// Nothing for a request no time was attributed to (its handler was not
/// followed): as the other outputs, which give it no breakdown.
fn parts_of_request(event: &RequestEvent) -> Parts {
    let mut parts = Parts::default();
    if !event.timed() {
        return parts;
    }
    parts[CPU] = event.cpu_ns + event.irq_ns;
    parts[WAIT_CPU] = event.runq_ns;
    parts[DISK] = event.blocked_io_ns + event.blocked_fsvc_ns;
    parts[MEMORY] = event.blocked_mem_ns;
    parts[NETWORK] = event.blocked_down_ns;
    parts[CLIENT] = event.blocked_client_ns;
    parts[OTHER] = event.blocked_other_ns;
    let on_thread: u64 = parts.iter().sum();
    let off = OffThread::of(event, event.latency_ns().saturating_sub(on_thread));
    parts[OTHER] += off.before_handler_ns + off.after_handler_ns + off.not_seen_ns;
    for (kind, ns) in PARKED_KIND.iter().zip(event.parked()) {
        parts[*kind] += ns;
    }
    parts
}

fn parts_of_method(stats: &Stats) -> Parts {
    let mut parts = Parts::default();
    parts[CPU] = stats.cpu_ns + stats.irq_ns;
    parts[WAIT_CPU] = stats.runq_ns;
    parts[DISK] = stats.disk_ns + stats.file_service_ns;
    parts[MEMORY] = stats.memory_ns;
    parts[NETWORK] = stats.downstream_ns;
    parts[CLIENT] = stats.client_ns;
    parts[OTHER] = stats.blocked_other_ns
        + stats.before_handler_ns
        + stats.after_handler_ns
        + stats.not_seen_ns;
    for (kind, ns) in PARKED_KIND.iter().zip(stats.parked_ns) {
        parts[*kind] += ns;
    }
    parts
}

/// The kind most of the time went to (the first of them, if none did).
fn top_kind(parts: &Parts) -> usize {
    let mut top = 0;
    for (kind, ns) in parts.iter().enumerate() {
        if *ns > parts[top] {
            top = kind;
        }
    }
    top
}

/// Waiting for another service, for the client, or what nothing says is
/// not what a method does itself: it is not blamed for it.
const fn own(kind: usize) -> bool {
    !matches!(kind, NETWORK | CLIENT | OTHER)
}

/// The time that is the request's own (see `own`), and the kind most of it
/// went to.
fn own_time(parts: &Parts) -> (u64, usize) {
    let mut of_own = Parts::default();
    for (kind, ns) in parts.iter().enumerate() {
        if own(kind) {
            of_own[kind] = *ns;
        }
    }
    (of_own.iter().sum(), top_kind(&of_own))
}

/// A method's requests, of a window or of the run.
struct MethodRow {
    service: String,
    method: String,
    stats: Stats,
    parts: Parts,
}

/// What the tables show: of the last window, or of the run so far.
struct View {
    secs: f64,
    over_ns: u64,
    /// All requests, whatever the service.
    latency: hist::Summary,
    /// The longest request of those the methods were told of.
    slowest_ns: u64,
    services: Vec<(String, hist::Summary)>,
    /// Slowest first.
    methods: Vec<MethodRow>,
    cpu: BTreeMap<u32, ProcCpu>,
}

impl View {
    fn empty() -> Self {
        Self::of(&[], Vec::new(), BTreeMap::new(), 0, true)
    }

    fn from(summary: &Summary<'_>) -> Self {
        Self::of(
            summary.services,
            summary
                .methods
                .iter()
                .map(|row| {
                    (
                        row.service.clone(),
                        plain(row.method.text()),
                        row.stats.clone(),
                    )
                })
                .collect(),
            summary.cpu.clone(),
            summary.over_ns,
            summary.counters.get(crate::wire::Counter::RingbufFull) == 0,
        )
    }

    fn of(
        services: &[(String, Hist)],
        rows: Vec<(String, String, Stats)>,
        cpu: BTreeMap<u32, ProcCpu>,
        over_ns: u64,
        complete: bool,
    ) -> Self {
        let mut all: Hist = [0; RUNQ_BUCKETS as usize];
        for (_, hist) in services {
            for (sum, count) in all.iter_mut().zip(hist) {
                *sum += count;
            }
        }
        Self {
            secs: (over_ns as f64 / 1e9).max(1e-3),
            over_ns,
            latency: super::service_latency(&all, rows.iter().map(|(_, _, stats)| stats), complete)
                .unwrap_or_else(|| crate::hist::summary(&[0; RUNQ_BUCKETS as usize])),
            slowest_ns: rows
                .iter()
                .map(|(_, _, stats)| stats.max_ns)
                .max()
                .unwrap_or(0),
            services: services
                .iter()
                .filter_map(|(name, hist)| {
                    let of_it = rows
                        .iter()
                        .filter(|(service, _, _)| service == name)
                        .map(|(_, _, stats)| stats);
                    Some((
                        shown_service(name),
                        super::service_latency(hist, of_it, complete)?,
                    ))
                })
                .collect(),
            methods: rows
                .into_iter()
                .map(|(service, method, stats)| MethodRow {
                    service: shown_service(&service),
                    method,
                    parts: parts_of_method(&stats),
                    stats,
                })
                .collect(),
            cpu,
        }
    }

    fn per_s(&self) -> f64 {
        self.latency.samples as f64 / self.secs
    }
}

/// A service as the screen names it: without what systemd adds to a
/// unit's name, which says nothing here.
fn shown_service(name: &str) -> String {
    if name == UNATTRIBUTED {
        return "-".to_string();
    }
    let short = name
        .strip_suffix(".service")
        .or_else(|| name.strip_suffix(".scope"))
        .unwrap_or(name);
    short.to_string()
}

/// What was found out about a process.
#[derive(Default)]
struct Process {
    units: &'static str,
    /// The name it runs under (`/proc/<pid>/comm`), if it could be read.
    comm: Option<String>,
    notes: Vec<String>,
}

/// A slow request that ended.
struct Ended {
    time: String,
    latency_ns: u64,
    status: String,
    failed: bool,
    what: String,
    service: String,
    /// The row of the methods it is summed in.
    method: Option<String>,
    trace: Option<String>,
    parts: Parts,
    /// With `--where`: the place it waited at longest, in a few words:
    /// where the kind most of its time went to was spent.
    place: Option<String>,
    /// The process and the unit that served it, as the text output has them.
    ids: String,
    /// Every figure of it, as the text output has them on its lines.
    figures: Vec<Group>,
    /// With `--where`: each place it waited at, the time and the place.
    waits: Vec<(String, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Requests,
    Processes,
}

const TABS: [(Tab, &str); 3] = [
    (Tab::Overview, "overview"),
    (Tab::Requests, "requests"),
    (Tab::Processes, "processes"),
];

/// Requests kept to look at; older ones go.
const KEPT: usize = 500;
/// Windows the graphs go back.
const HISTORY: usize = 240;
/// Something is slow, and the screen says who, when this many in a hundred
/// of the requests summed up took the slow threshold or more.
const SLOW_SHARE: u64 = 8;
/// A process is short of CPU when its threads waited this long a second for
/// a limit to let them run, or for other programs.
const SHORT_OF_CPU_MS: f64 = 400.0;
/// The latest slow requests the requests tab sums up in its first line.
const LATEST: usize = 20;

/// The colours, beside the terminal's own for text: for what matters less,
/// for bars, for what is only there to be passed over, for the selected
/// row, and for the one thing that is to blame. One set for a dark terminal
/// and one for a light one.
#[derive(Clone, Copy)]
struct Palette {
    dim: Color,
    mid: Color,
    faint: Color,
    sel: Color,
    hot: Color,
}

const DARK: Palette = Palette {
    dim: Color::Indexed(245),
    mid: Color::Indexed(241),
    faint: Color::Indexed(238),
    sel: Color::Indexed(236),
    hot: Color::Indexed(209),
};

const LIGHT: Palette = Palette {
    dim: Color::Indexed(242),
    mid: Color::Indexed(248),
    faint: Color::Indexed(252),
    sel: Color::Indexed(254),
    hot: Color::Indexed(166),
};

/// What the first lines of the overview say: the method that most of the
/// time that is a method's own goes to, and what kind of time.
struct Verdict {
    row: usize,
    kind: usize,
    who: String,
    /// Per request, that kind and all of it.
    kind_ns: u64,
    total_ns: u64,
}

struct State {
    config: Config,
    palette: Palette,
    began: Instant,
    slow_ns: u64,
    window_s: u64,
    processes: BTreeMap<u32, Process>,
    /// The service the requests of a process were seen to belong to.
    names: BTreeMap<u32, String>,
    /// The last window, and the run so far.
    window: View,
    run: View,
    /// The tables are of the run so far, not of the last window.
    whole_run: bool,
    /// Whether a window has been summed up yet.
    summed: bool,
    history_per_s: VecDeque<u64>,
    history_p50_us: VecDeque<u64>,
    history_slowest_us: VecDeque<u64>,
    kernel: Vec<(String, bool)>,
    /// Slow requests so far, and in the last window.
    slow: u64,
    slow_window: u64,
    /// Newest first.
    ended: VecDeque<Ended>,
    /// Those that ended while another than the newest was selected, or one
    /// was read in full: the list stays as it is under the selection (it
    /// would be gone from it in seconds, and the hops of its trace with
    /// it), and these join it when the newest is selected again.
    held: VecDeque<Ended>,
    tab: Tab,
    /// The selected method is the one the first line names, until another
    /// is selected by hand.
    follow: bool,
    method_at: usize,
    ended_at: usize,
    process_at: usize,
    /// The selected method or request is shown in full, and on the requests
    /// tab the keys scroll it.
    open: bool,
    scroll: u16,
    /// What is shown stays as it is; requests that end meanwhile are only
    /// counted.
    paused: bool,
    passed: u64,
    dirty: bool,
}

impl State {
    fn new(config: Config) -> Self {
        Self {
            config,
            palette: DARK,
            began: Instant::now(),
            slow_ns: 0,
            window_s: 0,
            processes: BTreeMap::new(),
            names: BTreeMap::new(),
            window: View::empty(),
            run: View::empty(),
            whole_run: false,
            summed: false,
            history_per_s: VecDeque::new(),
            history_p50_us: VecDeque::new(),
            history_slowest_us: VecDeque::new(),
            kernel: Vec::new(),
            slow: 0,
            slow_window: 0,
            ended: VecDeque::new(),
            held: VecDeque::new(),
            tab: Tab::Overview,
            follow: true,
            method_at: 0,
            ended_at: 0,
            process_at: 0,
            open: false,
            scroll: 0,
            paused: false,
            passed: 0,
            dirty: true,
        }
    }

    fn add(&mut self, request: &Request<'_>) {
        let event = request.event;
        let service = shown_service(request.service);
        if request.service != UNATTRIBUTED {
            self.names
                .entry(event.hdr.pid)
                .or_insert_with(|| service.clone());
        }
        if self.paused {
            self.passed += 1;
            return;
        }
        let http2 = event.flags & REQ_F_HTTP2 != 0;
        let grpc_status = request.what.and_then(|meta| meta.grpc_status);
        let (status, failed) = if event.flags & REQ_F_RESET_CLIENT != 0 {
            ("rst-c".to_string(), true)
        } else if event.flags & REQ_F_RESET_SERVER != 0 {
            ("rst-s".to_string(), true)
        } else if http2 {
            // As HTTP/1 below where there is no gRPC status to show.
            match (grpc_status, request.what.and_then(|meta| meta.http_status)) {
                (Some(code), _) => (code.to_string(), code != 0),
                (None, Some(code)) => (code.to_string(), code >= 500),
                (None, None) => ("-".to_string(), false),
            }
        } else {
            match event.status {
                0 => ("-".to_string(), false),
                code => (code.to_string(), code >= 500),
            }
        };
        let what = if http2 {
            match request.what.and_then(stream_name) {
                Some(name) => name,
                None => format!("HTTP/2 stream {} on :{}", event.stream_id, event.lport),
            }
        } else {
            line_text(event)
        };
        let trace = if http2 {
            request.what.and_then(Meta::trace).map(str::to_string)
        } else {
            event
                .http1_trace()
                .map(|id| String::from_utf8_lossy(&id).into_owned())
        };
        let waits = places::render(
            request.waited,
            event.waited_elsewhere_ns,
            event.waited_to_run_ns,
        )
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let line = line.strip_prefix("waited at:").unwrap_or(line).trim_start();
            let (time, place) = line.split_once(' ')?;
            Some((time.to_string(), plain(place)))
        })
        .collect();
        let mut ids = format!("pid {}", event.hdr.pid);
        match event.first_unit.kind {
            UNIT_GOROUTINE => ids += &format!("   goroutine {}", event.first_unit.id),
            UNIT_TOKIO_TASK => ids += &format!("   task {}", event.first_unit.id),
            _ => {}
        }
        if event.flags & REQ_F_ENDED_BY_CLOSE != 0 {
            ids += "   ended by close";
        }
        let one = Ended {
            time: format_wall_clock(event.hdr.ts_boot_ns, self.config.wall_offset),
            latency_ns: event.latency_ns(),
            status,
            failed,
            what,
            service,
            method: method_of(event, request.what).map(|name| plain(&name)),
            trace,
            parts: parts_of_request(event),
            place: request
                .waited
                .iter()
                .max_by_key(|waited| waited.ns)
                .and_then(|waited| waited.place.short())
                .map(plain),
            ids,
            figures: request_figures(event),
            waits,
        };
        let list = if self.selecting() {
            &mut self.held
        } else {
            &mut self.ended
        };
        list.push_front(one);
        list.truncate(KEPT);
        self.dirty = true;
    }

    /// A request other than the newest is selected, or one is read in full.
    fn selecting(&self) -> bool {
        self.ended_at > 0 || (self.open && self.tab == Tab::Requests)
    }

    /// The newest is selected again: those held back join the list.
    fn release(&mut self) {
        if self.selecting() || self.held.is_empty() {
            return;
        }
        let mut list = std::mem::take(&mut self.held);
        list.append(&mut self.ended);
        list.truncate(KEPT);
        self.ended = list;
    }

    fn sum_up(&mut self, summary: &Summary<'_>) {
        self.kernel = losses(&kernel_line(summary.counters));
        let slow_window = summary.slow.saturating_sub(self.slow);
        self.slow = summary.slow;
        self.dirty = true;
        let window = View::from(summary);
        for (history, value) in [
            (&mut self.history_per_s, window.per_s().round() as u64),
            (&mut self.history_p50_us, window.latency.p50_us),
            (&mut self.history_slowest_us, window.slowest_ns / 1000),
        ] {
            history.push_back(value);
            if history.len() > HISTORY {
                history.pop_front();
            }
        }
        if self.paused {
            return;
        }
        self.slow_window = slow_window;
        self.window = window;
        self.summed = true;
        self.keep_in_range();
    }

    /// The run so far, told after each window.
    fn sum_up_run(&mut self, summary: &Summary<'_>) {
        if self.paused {
            return;
        }
        self.run = View::from(summary);
        self.keep_in_range();
        self.dirty = true;
    }

    /// The view the tables are of.
    fn view(&self) -> &View {
        if self.whole_run {
            &self.run
        } else {
            &self.window
        }
    }

    /// What the tables are of, in words.
    fn scope(&self) -> String {
        if self.whole_run {
            "whole run".to_string()
        } else {
            // As long as it was, when that is not what was asked for: the
            // agent was held up, and the figures are of all that time.
            let asked_ns = self.window_s * 1_000_000_000;
            if !self.summed || self.window.over_ns.abs_diff(asked_ns) * 20 <= asked_ns {
                format!("last {}s", self.window_s)
            } else {
                format!("last {:.1}s", self.window.over_ns as f64 / 1e9)
            }
        }
    }

    /// Whether enough of the requests the tables are of were slow for the
    /// screen to say who is to blame (`SLOW_SHARE`).
    fn slow_now(&self) -> bool {
        let slow = if self.whole_run {
            self.slow
        } else {
            self.slow_window
        };
        let requests = self.view().latency.samples;
        requests > 0 && slow * 100 >= requests * SLOW_SHARE
    }

    /// Where most of the time that is a method's own goes, per second:
    /// which method, and what kind of time.
    fn verdict(&self) -> Option<Verdict> {
        let view = self.view();
        let mut most: Option<(usize, usize, u64)> = None;
        for (row, method) in view.methods.iter().enumerate() {
            for (kind, ns) in method.parts.iter().enumerate() {
                if own(kind) && *ns > most.map_or(0, |(_, _, ns)| ns) {
                    most = Some((row, kind, *ns));
                }
            }
        }
        let (row, kind, ns) = most?;
        let method = &view.methods[row];
        let timed = method.stats.timed.max(1);
        Some(Verdict {
            row,
            kind,
            who: format!("{} {}", method.service, method.method),
            kind_ns: ns / timed,
            total_ns: method.parts.iter().sum::<u64>() / timed,
        })
    }

    /// With `--where`: the place the latest slow request of a method waited
    /// at longest, one most of whose time went to `kind`.
    fn place_of(&self, row: &MethodRow, kind: usize) -> Option<&str> {
        self.ended
            .iter()
            .filter(|one| one.service == row.service && one.method.as_deref() == Some(&row.method))
            .find(|one| top_kind(&one.parts) == kind)
            .and_then(|one| one.place.as_deref())
    }

    /// The processes to show: those something was found out about and those
    /// whose threads waited for a CPU, the ones that waited most first.
    fn pids(&self) -> Vec<u32> {
        let cpu = &self.view().cpu;
        let mut pids: Vec<u32> = self.processes.keys().copied().collect();
        pids.extend(cpu.iter().filter(|(_, p)| p.any()).map(|(pid, _)| *pid));
        pids.sort_unstable();
        pids.dedup();
        pids.sort_by_key(|pid| std::cmp::Reverse(cpu.get(pid).map_or(0, ProcCpu::total_ns)));
        pids
    }

    /// What a process is called: its service, else the name it runs under.
    fn name_of(&self, pid: u32) -> String {
        self.names
            .get(&pid)
            .or_else(|| self.processes.get(&pid).and_then(|p| p.comm.as_ref()))
            .cloned()
            .unwrap_or_else(|| format!("pid {pid}"))
    }

    fn keep_in_range(&mut self) {
        if self.follow
            && let Some(verdict) = self.verdict()
        {
            self.method_at = verdict.row;
        }
        self.method_at = self
            .method_at
            .min(self.view().methods.len().saturating_sub(1));
        self.process_at = self.process_at.min(self.pids().len().saturating_sub(1));
    }

    /// A key was pressed. False: the run is to end.
    fn key(&mut self, code: KeyCode, ctrl: bool) -> bool {
        self.dirty = true;
        match code {
            KeyCode::Char('q') => return false,
            KeyCode::Char('c') if ctrl => return false,
            KeyCode::Char('1') => self.show(Tab::Overview),
            KeyCode::Char('2') => self.show(Tab::Requests),
            KeyCode::Char('3') => self.show(Tab::Processes),
            KeyCode::Right | KeyCode::Left | KeyCode::Tab | KeyCode::BackTab => {
                let at = TABS
                    .iter()
                    .position(|(tab, _)| *tab == self.tab)
                    .unwrap_or(0);
                let step = if matches!(code, KeyCode::Right | KeyCode::Tab) {
                    1
                } else {
                    TABS.len() - 1
                };
                self.show(TABS[(at + step) % TABS.len()].0);
            }
            KeyCode::Char('w') => {
                self.whole_run = !self.whole_run;
                self.keep_in_range();
            }
            KeyCode::Enter if self.tab != Tab::Processes => {
                self.open = !self.open;
                self.scroll = 0;
            }
            KeyCode::Esc => self.open = false,
            KeyCode::Char('p' | ' ') => {
                self.paused = !self.paused;
                self.passed = 0;
            }
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::PageUp => self.step(-10),
            KeyCode::PageDown => self.step(10),
            KeyCode::Home | KeyCode::Char('g') => self.step(isize::MIN),
            _ => {}
        }
        self.release();
        true
    }

    fn show(&mut self, tab: Tab) {
        self.tab = tab;
        self.open = false;
        self.scroll = 0;
    }

    fn step(&mut self, by: isize) {
        let (methods, processes) = (self.view().methods.len(), self.pids().len());
        let (at, len) = match self.tab {
            // Read in full: the keys scroll it.
            Tab::Requests if self.open => {
                self.scroll = self
                    .scroll
                    .saturating_add_signed(by.clamp(-1000, 1000) as i16);
                return;
            }
            Tab::Overview => {
                self.follow = false;
                (&mut self.method_at, methods)
            }
            Tab::Requests => (&mut self.ended_at, self.ended.len()),
            Tab::Processes => (&mut self.process_at, processes),
        };
        *at = at.saturating_add_signed(by).min(len.saturating_sub(1));
    }
}

/// A text with nothing in it that would move the cursor.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The counters of the kernel side that are not zero, of the line the text
/// output has them in, each with whether it says something was lost. What
/// was lost comes first: the line may not fit.
fn losses(kernel_line: &str) -> Vec<(String, bool)> {
    let mut fields: Vec<(String, bool)> = Vec::new();
    for field in kernel_line.split_whitespace().skip(1) {
        if field == "(!)" {
            if let Some(last) = fields.last_mut() {
                last.1 = true;
            }
        } else if field.contains('=') {
            fields.push((field.to_string(), false));
        }
    }
    fields.retain(|(field, _)| !field.ends_with("=0"));
    fields.sort_by_key(|(_, lost)| !lost);
    fields
}

fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

fn ink(colour: Color) -> Style {
    Style::new().fg(colour)
}

/// As wide as it is on the screen.
fn width_of(text: &str) -> u16 {
    Line::from(text).width().min(usize::from(u16::MAX)) as u16
}

/// The text, or as much of it as fits `width` cells, then `…`.
fn cut(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_string()
    } else {
        let mut cut: String = text.chars().take(width.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

/// The end of a trace id: enough to find it by, and where ids that are
/// counted up differ.
fn short_trace(trace: &str) -> &str {
    &trace[trace.len().saturating_sub(8)..]
}

fn clock(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// The screen as rows and columns to write at: every line of it is laid
/// out by hand, so that what a line says first is where the eye starts.
struct Pen<'a> {
    buf: &'a mut Buffer,
    area: Rect,
}

impl Pen<'_> {
    fn w(&self) -> u16 {
        self.area.width
    }

    fn h(&self) -> u16 {
        self.area.height
    }

    /// Write at a column and a row; the column after it.
    fn put(&mut self, x: u16, y: u16, text: &str, style: Style) -> u16 {
        if x >= self.w() || y >= self.h() {
            return x;
        }
        let (end, _) = self.buf.set_stringn(
            self.area.x + x,
            self.area.y + y,
            text,
            usize::from(self.w() - x),
            style,
        );
        end - self.area.x
    }

    /// Write so that it ends before column `end`; the column it begins at.
    fn right(&mut self, end: u16, y: u16, text: &str, style: Style) -> u16 {
        let x = end.saturating_sub(width_of(text));
        self.put(x, y, text, style);
        x
    }

    /// The background of part of a row.
    fn fill(&mut self, x: u16, y: u16, width: u16, colour: Color) {
        if x >= self.w() || y >= self.h() {
            return;
        }
        let area = Rect::new(self.area.x + x, self.area.y + y, width.min(self.w() - x), 1);
        self.buf.set_style(area, Style::new().bg(colour));
    }

    fn rule(&mut self, x: u16, y: u16, width: u16, colour: Color) {
        self.put(x, y, &"─".repeat(usize::from(width)), ink(colour));
    }

    /// A bar of segments, each its share of `total` over `width` cells,
    /// lower than a row is high so that the bars of two rows keep apart.
    /// The first segment is seen if there is any of it.
    fn bar(&mut self, x: u16, y: u16, width: u16, segments: &[(u64, Color)], total: u64) {
        if total == 0 || width == 0 {
            return;
        }
        let cell = |ns: u128| (ns * u128::from(width) + u128::from(total) / 2) / u128::from(total);
        let mut before = 0u128;
        for (i, (ns, colour)) in segments.iter().enumerate() {
            let from = cell(before);
            before += u128::from(*ns);
            let mut to = cell(before).min(u128::from(width));
            if i == 0 && *ns > 0 {
                to = to.max(1);
            }
            if to > from {
                self.put(
                    x + from as u16,
                    y,
                    &"▆".repeat((to - from) as usize),
                    ink(*colour),
                );
            }
        }
    }

    /// The latest values that fit `width` cells, each as high as its share
    /// of the highest, ending at the right.
    fn spark(&mut self, x: u16, y: u16, width: u16, values: &VecDeque<u64>, colour: Color) {
        const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        let shown = values.len().min(usize::from(width));
        let latest = values.iter().skip(values.len() - shown);
        let highest = latest.clone().copied().max().unwrap_or(0).max(1);
        let text: String = latest
            .map(|value| LEVELS[(u128::from(*value) * 7 / u128::from(highest)) as usize])
            .collect();
        self.put(x + width - shown as u16, y, &text, ink(colour));
    }
}

fn draw(frame: &mut Frame, state: &State) {
    let area = frame.area();
    let mut pen = Pen {
        buf: frame.buffer_mut(),
        area,
    };
    if area.width < 72 || area.height < 16 {
        pen.put(0, 0, "blame --tui needs 72 columns and 16 rows", bold());
        return;
    }
    draw_status(&mut pen, state);
    let keys = match state.tab {
        Tab::Overview => draw_overview(&mut pen, state),
        Tab::Requests => draw_requests(&mut pen, state),
        Tab::Processes => draw_processes(&mut pen, state),
    };
    draw_foot(&mut pen, state, keys);
}

/// The first row: the tabs, and what the figures are of.
fn draw_status(pen: &mut Pen, state: &State) {
    let p = state.palette;
    let mut x = pen.put(0, 0, "blame", bold()) + 3;
    for (i, (tab, name)) in TABS.iter().enumerate() {
        let on = *tab == state.tab;
        let at = pen.put(x, 0, &format!("{} ", i + 1), ink(p.dim));
        x = pen.put(at, 0, name, if on { bold() } else { ink(p.dim) }) + 3;
        if on {
            pen.rule(at, 1, name.len() as u16, p.dim);
        }
    }
    let w = pen.w();
    let scope = if state.paused {
        format!(" PAUSED, {} passed ", state.passed)
    } else {
        format!("● {}", state.scope())
    };
    let style = if state.paused {
        bold().add_modifier(Modifier::REVERSED)
    } else {
        Style::new()
    };
    let at = pen.right(w, 0, &scope, style);
    let about = format!(
        "slow ≥ {}   up {}",
        fmt_ns(state.slow_ns),
        clock(state.began.elapsed().as_secs())
    );
    if at >= x + width_of(&about) + 3 {
        pen.right(at - 3, 0, &about, ink(p.dim));
    }
}

/// The last row: the keys, and whether the figures can be trusted.
fn draw_foot(pen: &mut Pen, state: &State, keys: &str) {
    let p = state.palette;
    let (w, y) = (pen.w(), pen.h() - 1);
    let lost: Vec<&str> = state
        .kernel
        .iter()
        .filter(|(_, lost)| *lost)
        .map(|(field, _)| field.as_str())
        .collect();
    let at = if lost.is_empty() {
        pen.right(w, y, "nothing lost", ink(p.dim))
    } else {
        let text = cut(
            &format!("{} lost, counts are low", lost.join(" ")),
            usize::from(w / 2),
        );
        pen.right(w, y, &text, bold().fg(p.hot))
    };
    let all = format!("{keys}   ←→ page   p pause   q quit");
    let keys = if width_of(&all) + 2 <= at {
        all
    } else {
        cut(keys, usize::from(at.saturating_sub(2)))
    };
    pen.put(0, y, &keys, ink(p.dim));
}

/// The colour a row's main kind has: what a method does itself in the
/// terminal's own, what it only waits for in grey.
fn kind_colour(kind: usize, p: Palette) -> Color {
    if own(kind) { Color::Reset } else { p.mid }
}

/// The overview: who is to blame, then the figures that say so.
fn draw_overview(pen: &mut Pen, state: &State) -> &'static str {
    let p = state.palette;
    let (w, h) = (pen.w(), pen.h());
    let view = state.view();
    if !state.summed {
        pen.put(
            0,
            2,
            &format!("the first {}s are being summed up", state.window_s),
            bold(),
        );
        return "";
    }
    let verdict = state.verdict();
    let slow = state.slow_now();
    match &verdict {
        Some(v) => {
            let mut x = 0;
            if slow {
                x = pen.put(0, 2, &v.who, bold().fg(p.hot));
                pen.put(x + 1, 2, "is where the time goes", bold());
                x = 0;
            } else {
                pen.put(0, 2, "nothing is slow", bold());
                x = pen.put(x, 3, &format!("the most goes to {}: ", v.who), Style::new());
            }
            x = pen.put(x, 3, &format!("{} ", KINDS[v.kind]), Style::new());
            x = pen.put(x, 3, &fmt_ns(v.kind_ns), bold());
            x = pen.put(
                x,
                3,
                &format!(" of its {} a request", fmt_ns(v.total_ns)),
                Style::new(),
            );
            if let Some(place) = state.place_of(&view.methods[v.row], v.kind) {
                let room = usize::from(w.saturating_sub(x));
                pen.put(x, 3, &cut(&format!("   at {place}"), room), ink(p.dim));
            }
        }
        None => {
            let text = if view.methods.is_empty() {
                "no requests"
            } else {
                "nothing is slow"
            };
            pen.put(0, 2, text, bold());
        }
    }

    // Four figures of all requests, with how they went over the windows.
    let tile = w / 4;
    let slow_so_far = state.slow.max(state.ended.len() as u64).to_string();
    let latency = &view.latency;
    let tiles: [(&str, String, Option<&VecDeque<u64>>); 4] = [
        (
            "requests/s",
            format!("{:.0}", view.per_s()),
            Some(&state.history_per_s),
        ),
        ("p50", fmt_us(latency.p50_us), Some(&state.history_p50_us)),
        (
            "slowest",
            fmt_ns(view.slowest_ns),
            Some(&state.history_slowest_us),
        ),
        ("slow so far", slow_so_far, None),
    ];
    for (i, (name, value, history)) in tiles.into_iter().enumerate() {
        let x = i as u16 * tile;
        pen.put(x, 5, name, ink(p.dim));
        let end = pen.put(x, 6, &value, bold());
        let from = (end + 2).max(x + 9);
        if let Some(history) = history
            && x + tile >= from + 8
        {
            pen.spark(from, 6, x + tile - 4 - from, history, p.mid);
        }
    }

    // The methods.
    let methods = &view.methods;
    let service_w = methods
        .iter()
        .map(|row| row.service.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(4, 16);
    let name_of = |row: &MethodRow| format!("{:service_w$} {}", row.service, row.method);
    let name_w = methods
        .iter()
        .map(|row| name_of(row).chars().count())
        .max()
        .unwrap_or(0)
        .clamp(20, usize::from(w) * 2 / 5) as u16;
    let errors =
        |row: &MethodRow| row.stats.errors + row.stats.reset_client + row.stats.reset_server;
    let any_errors = methods.iter().any(|row| errors(row) > 0);
    let rate_end = 1 + name_w + 7;
    let p50_end = rate_end + 9;
    let max_end = p50_end + 9;
    let err_end = max_end + if any_errors { 6 } else { 0 };
    let bar_x = err_end + 2;
    let bar_w = w.saturating_sub(bar_x + 17);
    pen.put(1, 8, "method", ink(p.dim));
    pen.right(rate_end, 8, "req/s", ink(p.dim));
    pen.right(p50_end, 8, "p50", ink(p.dim));
    pen.right(max_end, 8, "max", ink(p.dim));
    if any_errors {
        pen.right(err_end, 8, "err", ink(p.dim));
    }
    pen.put(bar_x, 8, "where a request spent it", ink(p.dim));
    // What is below the table needs a dozen rows; the table has the rest.
    let rows = methods
        .len()
        .clamp(1, usize::from(h.saturating_sub(22)).max(3));
    let top = state.method_at.saturating_sub(rows - 1);
    for (i, row) in methods.iter().enumerate().skip(top).take(rows) {
        let y = 9 + (i - top) as u16;
        let on = i == state.method_at;
        let blamed = slow && verdict.as_ref().is_some_and(|v| v.row == i);
        if on {
            pen.fill(0, y, w, p.sel);
        }
        let name_style = if blamed {
            bold().fg(p.hot)
        } else if on {
            bold()
        } else {
            Style::new()
        };
        pen.put(1, y, &cut(&name_of(row), usize::from(name_w)), name_style);
        let stats = &row.stats;
        pen.right(
            rate_end,
            y,
            &format!("{:.0}", stats.calls as f64 / view.secs),
            ink(p.dim),
        );
        pen.right(
            p50_end,
            y,
            &fmt_us(stats.latency().p50_us),
            if on { bold() } else { Style::new() },
        );
        pen.right(max_end, y, &fmt_ns(stats.max_ns), ink(p.dim));
        if errors(row) > 0 {
            pen.right(err_end, y, &errors(row).to_string(), ink(p.hot));
        }
        let total: u64 = row.parts.iter().sum();
        if total == 0 {
            pen.put(bar_x, y, "not followed", ink(p.faint));
            continue;
        }
        let kind = match &verdict {
            Some(v) if blamed => v.kind,
            _ => top_kind(&row.parts),
        };
        let colour = if blamed { p.hot } else { kind_colour(kind, p) };
        pen.bar(
            bar_x,
            y,
            bar_w,
            &[
                (row.parts[kind], colour),
                (total - row.parts[kind], p.faint),
            ],
            total,
        );
        let label = if blamed { ink(p.hot) } else { Style::new() };
        pen.put(bar_x + bar_w + 2, y, KINDS[kind], label);
        pen.right(
            w,
            y,
            &format!("{}%", row.parts[kind] * 100 / total),
            if blamed {
                bold().fg(p.hot)
            } else {
                Style::new()
            },
        );
    }

    // The selected method.
    let y = 9 + rows as u16;
    pen.rule(0, y, w, p.faint);
    let Some(row) = methods.get(state.method_at) else {
        return "";
    };
    let stats = &row.stats;
    let timed = stats.timed.max(1);
    let total: u64 = row.parts.iter().sum();
    let x = pen.put(0, y + 1, &row.service, ink(p.dim));
    pen.put(x + 2, y + 1, &row.method, bold());
    pen.right(
        w,
        y + 1,
        &format!("mean {}", fmt_ns(total / timed)),
        ink(p.dim),
    );
    let room = h.saturating_sub(y + 5);
    if state.open {
        pen.put(0, y + 3, "every figure, a request's mean", ink(p.dim));
        draw_groups(pen, 0, y + 5, w, &method_figures(row, view.secs), p);
        return "↑↓ method   enter back   w window/run";
    }
    let left = w / 2;
    pen.put(0, y + 3, "waited for", ink(p.dim));
    let mut kinds: Vec<usize> = (0..KINDS.len())
        .filter(|kind| row.parts[*kind] * 500 >= total.max(1))
        .collect();
    kinds.sort_by_key(|kind| std::cmp::Reverse(row.parts[*kind]));
    for (i, kind) in kinds.into_iter().take(usize::from(room)).enumerate() {
        let y = y + 4 + i as u16;
        let blamed = slow
            && verdict
                .as_ref()
                .is_some_and(|v| v.row == state.method_at && v.kind == kind);
        pen.put(
            0,
            y,
            KINDS[kind],
            if blamed { ink(p.hot) } else { Style::new() },
        );
        pen.right(
            19,
            y,
            &fmt_ns(row.parts[kind] / timed),
            if blamed { bold().fg(p.hot) } else { bold() },
        );
        pen.bar(
            21,
            y,
            left.saturating_sub(25),
            &[(row.parts[kind], if blamed { p.hot } else { p.mid })],
            total,
        );
    }
    let x = left + 2;
    pen.put(x, y + 3, "its slow requests, newest first", ink(p.dim));
    let its = state
        .ended
        .iter()
        .filter(|one| one.service == row.service && one.method.as_deref() == Some(&row.method));
    let mut any = false;
    for (i, one) in its.take(usize::from(room)).enumerate() {
        any = true;
        let y = y + 4 + i as u16;
        let kind = top_kind(&one.parts);
        let all: u64 = one.parts.iter().sum();
        pen.put(x, y, &one.time, ink(p.dim));
        pen.right(x + 22, y, &fmt_ns(one.latency_ns), Style::new());
        let most = match all {
            0 => "not followed".to_string(),
            all => format!("{} {}%", KINDS[kind], one.parts[kind] * 100 / all),
        };
        pen.put(x + 24, y, &most, ink(p.dim));
        if let (Some(trace), true) = (&one.trace, w >= 110) {
            pen.right(w, y, short_trace(trace), ink(p.faint));
        }
    }
    if !any {
        pen.put(
            x,
            y + 4,
            &format!("none took {} or more", fmt_ns(state.slow_ns)),
            ink(p.dim),
        );
    }
    "↑↓ method   enter every figure   w window/run"
}

/// Figures under one heading: a column of names, each with its value.
struct Group {
    title: &'static str,
    rows: Vec<(String, String)>,
}

impl Group {
    fn new(title: &'static str, rows: Vec<(&str, String)>) -> Self {
        Self {
            title,
            rows: rows
                .into_iter()
                .map(|(name, value)| (name.to_string(), value))
                .collect(),
        }
    }

    /// The columns it takes: the longest name, a gap, the longest value.
    fn width(&self) -> u16 {
        let widest = |of: fn(&(String, String)) -> &str| {
            self.rows
                .iter()
                .map(|row| width_of(of(row)))
                .max()
                .unwrap_or(0)
        };
        (widest(|row| &row.0) + 2 + widest(|row| &row.1)).max(width_of(self.title))
    }
}

/// Between two groups side by side.
const GROUP_GAP: u16 = 4;

/// Where each group goes when they are set side by side in `width` columns,
/// a new band begun when the next does not fit: the column and the row of
/// each from the first's, and the rows they take together.
fn lay_groups(groups: &[Group], width: u16) -> (Vec<(u16, u16)>, u16) {
    let (mut left, mut top, mut tall) = (0, 0, 0);
    let mut at = Vec::with_capacity(groups.len());
    for group in groups {
        if left > 0 && left + group.width() > width {
            top += tall + 1;
            left = 0;
            tall = 0;
        }
        at.push((left, top));
        left += group.width() + GROUP_GAP;
        tall = tall.max(group.rows.len() as u16 + 1);
    }
    (at, top + tall)
}

/// A value that says nothing happened: it is there, and out of the way.
fn nothing(value: &str) -> bool {
    matches!(value, "0" | "0us" | "0.0" | "0%" | "-")
}

/// The groups as a table: a heading over each, names to the left and values
/// to the right. The row after the last.
fn draw_groups(pen: &mut Pen, x: u16, y: u16, width: u16, groups: &[Group], p: Palette) -> u16 {
    let (at, tall) = lay_groups(groups, width);
    for (group, (left, top)) in groups.iter().zip(at) {
        let (left, top) = (x + left, y + top);
        let end = (left + group.width()).min(x + width);
        pen.put(left, top, group.title, ink(p.dim));
        for (i, (name, value)) in group.rows.iter().enumerate() {
            let y = top + 1 + i as u16;
            let (named, valued) = if nothing(value) {
                (ink(p.mid), ink(p.mid))
            } else {
                (Style::new(), bold())
            };
            pen.put(left, y, name, named);
            pen.right(end, y, value, valued);
        }
    }
    y + tall
}

/// A method in full: the figures the text output has in its table by
/// method, and those only the JSON records have.
fn method_figures(row: &MethodRow, secs: f64) -> Vec<Group> {
    let stats = &row.stats;
    let latency = stats.latency();
    // Per request whose handler was followed, as in the text output.
    let mean = |sum: u64| match stats.timed {
        0 => "-".to_string(),
        timed => fmt_ns(sum / timed),
    };
    let mut groups = vec![
        Group::new(
            "requests",
            vec![
                ("calls", stats.calls.to_string()),
                ("a second", format!("{:.1}", stats.calls as f64 / secs)),
                ("followed", stats.timed.to_string()),
                ("ok", stats.ok.to_string()),
                ("errors", stats.errors.to_string()),
                ("status not known", stats.status_unknown.to_string()),
                ("reset by client", stats.reset_client.to_string()),
                ("reset by server", stats.reset_server.to_string()),
                ("without a trace id", stats.no_trace.to_string()),
            ],
        ),
        Group::new(
            "latency",
            vec![
                ("p50", fmt_us(latency.p50_us)),
                ("p99", fmt_opt(latency.p99_us, fmt_us)),
                ("p99.9", fmt_opt(latency.p999_us, fmt_us)),
                ("max", fmt_ns(stats.max_ns)),
            ],
        ),
        Group::new(
            "on a thread",
            vec![
                ("on_cpu", mean(stats.cpu_ns)),
                ("interrupts", mean(stats.irq_ns)),
                ("runq", mean(stats.runq_ns)),
                ("downstream", mean(stats.downstream_ns)),
                ("client", mean(stats.client_ns)),
                ("disk", mean(stats.disk_ns)),
                ("fileservice", mean(stats.file_service_ns)),
                ("memory", mean(stats.memory_ns)),
                ("other", mean(stats.blocked_other_ns)),
            ],
        ),
    ];
    let mut off = vec![
        ("all", mean(stats.off_thread_ns)),
        ("before_handler", mean(stats.before_handler_ns)),
        ("after_handler", mean(stats.after_handler_ns)),
    ];
    off.extend(
        PARKED
            .iter()
            .zip(stats.parked_ns)
            .filter(|(_, ns)| *ns > 0)
            .map(|(name, ns)| (*name, mean(ns))),
    );
    off.push(("not_seen", mean(stats.not_seen_ns)));
    groups.push(Group::new("off its thread", off));
    if stats.spawned > 0 {
        groups.push(Group::new(
            "what it spawned",
            vec![
                (
                    "units",
                    format!("{:.1}", stats.spawned as f64 / stats.timed.max(1) as f64),
                ),
                ("on_cpu", mean(stats.spawned_cpu_ns)),
                ("interrupts", mean(stats.spawned_irq_ns)),
                ("runq", mean(stats.spawned_runq_ns)),
                ("disk", mean(stats.spawned_disk_ns)),
                ("fileservice", mean(stats.spawned_file_service_ns)),
                ("memory", mean(stats.spawned_memory_ns)),
                ("other", mean(stats.spawned_other_ns)),
            ],
        ));
    }
    groups
}

/// A request in full: what the text output says of it on its lines.
fn request_figures(event: &RequestEvent) -> Vec<Group> {
    if !event.timed() {
        return Vec::new();
    }
    let blocked_ns = event.blocked_down_ns
        + event.blocked_client_ns
        + event.blocked_io_ns
        + event.blocked_mem_ns
        + event.blocked_fsvc_ns
        + event.blocked_other_ns;
    let thread_ns = event.cpu_ns + event.irq_ns + event.runq_ns + blocked_ns;
    let off_thread_ns = event.latency_ns().saturating_sub(thread_ns);

    let mut on = vec![("on_cpu", fmt_ns(event.cpu_ns))];
    if event.reclaim_ns > 0 {
        on.push(("  of it reclaim", fmt_ns(event.reclaim_ns)));
    }
    on.extend([
        ("interrupts", fmt_ns(event.irq_ns)),
        ("runq", fmt_ns(event.runq_ns)),
        ("downstream", fmt_ns(event.blocked_down_ns)),
        ("client", fmt_ns(event.blocked_client_ns)),
        ("disk", fmt_ns(event.blocked_io_ns)),
        ("fileservice", fmt_ns(event.blocked_fsvc_ns)),
    ]);
    if event.blocked_fsvc_lock_ns > 0 {
        on.push(("  of it lock", fmt_ns(event.blocked_fsvc_lock_ns)));
    }
    on.extend([
        ("memory", fmt_ns(event.blocked_mem_ns)),
        ("other", fmt_ns(event.blocked_other_ns)),
    ]);
    let mut groups = vec![Group::new("on a thread", on)];

    let mut off = vec![("all", fmt_ns(off_thread_ns))];
    // From the socket becoming readable to the first read, where the
    // arrival was seen.
    if event.ready_boot_ns != 0 && event.ready_boot_ns <= event.hdr.ts_boot_ns {
        off.push(("queued", fmt_ns(event.hdr.ts_boot_ns - event.ready_boot_ns)));
    }
    let split = OffThread::of(event, off_thread_ns);
    let timed = event.flags & REQ_F_HANDLER_TIMED != 0;
    if timed {
        off.push(("before_handler", fmt_ns(split.before_handler_ns)));
        off.push(("after_handler", fmt_ns(split.after_handler_ns)));
    }
    off.extend(
        PARKED
            .iter()
            .zip(event.parked())
            .filter(|(_, ns)| *ns > 0)
            .map(|(name, ns)| (*name, fmt_ns(ns))),
    );
    if timed || split.parked_ns > 0 {
        off.push(("not_seen", fmt_ns(split.not_seen_ns)));
    }
    groups.push(Group::new("off its thread", off));

    if event.helpers > 0 {
        let mut spawned = vec![
            ("units", event.helpers.to_string()),
            ("on_cpu", fmt_ns(event.helper_cpu_ns)),
        ];
        if event.helper_reclaim_ns > 0 {
            spawned.push(("  of it reclaim", fmt_ns(event.helper_reclaim_ns)));
        }
        spawned.extend([
            ("interrupts", fmt_ns(event.helper_irq_ns)),
            ("runq", fmt_ns(event.helper_runq_ns)),
            ("downstream", fmt_ns(event.helper_down_ns)),
            ("client", fmt_ns(event.helper_client_ns)),
            ("disk", fmt_ns(event.helper_io_ns)),
            ("fileservice", fmt_ns(event.helper_fsvc_ns)),
        ]);
        if event.helper_fsvc_lock_ns > 0 {
            spawned.push(("  of it lock", fmt_ns(event.helper_fsvc_lock_ns)));
        }
        spawned.extend([
            ("memory", fmt_ns(event.helper_mem_ns)),
            ("other", fmt_ns(event.helper_other_ns)),
        ]);
        groups.push(Group::new("what it spawned", spawned));
    }
    // Calls on HTTP/1 connections, of an HTTP/1 request: as the other
    // outputs, which say nothing of them for an HTTP/2 one.
    if event.down_calls > 0 && event.flags & REQ_F_HTTP2 == 0 {
        groups.push(Group::new(
            "downstream calls",
            vec![
                ("calls", event.down_calls.to_string()),
                ("wait", fmt_ns(event.down_wait_ns)),
                ("first_byte", fmt_ns(event.down_service_ns)),
                ("transfer", fmt_ns(event.down_transfer_ns)),
                (
                    "unread",
                    fmt_ns(
                        event
                            .down_wait_ns
                            .saturating_sub(event.down_service_ns + event.down_transfer_ns),
                    ),
                ),
            ],
        ));
    }
    let attributed = event.observed_ns + event.retro_ns;
    if let Some(pct) = (event.observed_ns * 100 + attributed / 2).checked_div(attributed) {
        groups.push(Group::new(
            "attributed",
            vec![
                ("observed", format!("{pct}%")),
                ("at_response", format!("{}%", 100 - pct)),
            ],
        ));
    }
    groups
}

/// The slow requests that share a trace id with `one`, itself among them,
/// the longest first: the hops of one request through the services here.
fn hops<'a>(state: &'a State, one: &'a Ended) -> Vec<&'a Ended> {
    let Some(trace) = &one.trace else {
        return vec![one];
    };
    let mut hops: Vec<&Ended> = state
        .ended
        .iter()
        .filter(|other| other.trace.as_ref() == Some(trace))
        .collect();
    hops.sort_by_key(|hop| std::cmp::Reverse(hop.latency_ns));
    hops
}

/// Of the hops of a request, the one most of whose time was its own.
fn held_up_by<'a>(hops: &[&'a Ended]) -> &'a Ended {
    let mut most = hops[0];
    for hop in hops {
        if own_time(&hop.parts).0 > own_time(&most.parts).0 {
            most = hop;
        }
    }
    most
}

/// The slow requests: which method held most of them up, each of them, and
/// the selected one hop by hop and in full.
fn draw_requests(pen: &mut Pen, state: &State) -> &'static str {
    let p = state.palette;
    let (w, h) = (pen.w(), pen.h());
    if state.ended.is_empty() {
        pen.put(
            0,
            2,
            &format!("no request took {} or more yet", fmt_ns(state.slow_ns)),
            bold(),
        );
        return "";
    }
    // The first line: of the latest, which method held up the most. Hops of
    // one trace count once, for the hop that held it up.
    let mut seen: Vec<&str> = Vec::new();
    let mut by: Vec<(String, usize)> = Vec::new();
    for one in state.ended.iter().take(LATEST) {
        if let Some(trace) = &one.trace {
            if seen.contains(&trace.as_str()) {
                continue;
            }
            seen.push(trace);
        }
        let hop = held_up_by(&hops(state, one));
        let who = format!(
            "{} {}",
            hop.service,
            hop.method.as_deref().unwrap_or(&hop.what)
        );
        match by.iter_mut().find(|(name, _)| *name == who) {
            Some((_, n)) => *n += 1,
            None => by.push((who, 1)),
        }
    }
    let latest: usize = by.iter().map(|(_, n)| n).sum();
    by.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let slow = state.slow_now();
    if let Some((who, n)) = by.first() {
        let style = if slow { bold().fg(p.hot) } else { bold() };
        let x = pen.put(0, 2, who, style);
        pen.put(
            x + 1,
            2,
            &format!("held up {n} of the latest {latest} slow requests"),
            bold(),
        );
    }
    let about = if state.held.is_empty() {
        format!(
            "{}the latest {} of {} so far are kept, newest first",
            if slow { "" } else { "nothing is slow now; " },
            state.ended.len(),
            state.slow.max(state.ended.len() as u64),
        )
    } else {
        format!(
            "the list is kept as it is while one is selected: {} newer wait; home shows them",
            state.held.len()
        )
    };
    pen.put(0, 3, &about, ink(p.dim));

    // The list.
    let list_w = (w * 9 / 20).clamp(40, 64);
    pen.put(1, 5, "began", ink(p.dim));
    pen.right(22, 5, "took", ink(p.dim));
    pen.put(24, 5, "request", ink(p.dim));
    pen.right(list_w, 5, "its own time", ink(p.dim));
    let rows = usize::from(h.saturating_sub(8));
    let top = state
        .ended_at
        .saturating_sub(rows.saturating_sub(3))
        .min(state.ended.len().saturating_sub(rows));
    for (i, one) in state.ended.iter().enumerate().skip(top).take(rows) {
        let y = 6 + (i - top) as u16;
        let on = i == state.ended_at;
        if on {
            pen.fill(0, y, list_w + 1, p.sel);
        }
        pen.put(1, y, &one.time, ink(p.dim));
        pen.right(
            22,
            y,
            &fmt_ns(one.latency_ns),
            if on { bold() } else { Style::new() },
        );
        let kind = match own_time(&one.parts) {
            (0, _) => "-",
            (_, kind) => KINDS[kind],
        };
        let room = usize::from(list_w.saturating_sub(24 + 2)).saturating_sub(kind.len());
        let what = if one.failed {
            format!("{} {}", one.status, one.what)
        } else {
            one.what.clone()
        };
        let style = match (one.failed, on) {
            (true, _) => ink(p.hot),
            (false, true) => bold(),
            (false, false) => Style::new(),
        };
        pen.put(24, y, &cut(&what, room), style);
        pen.right(list_w, y, kind, ink(p.dim));
    }
    for y in 5..h - 2 {
        pen.put(list_w + 2, y, "│", ink(p.faint));
    }

    // The selected one.
    let Some(one) = state.ended.get(state.ended_at) else {
        return "";
    };
    let x = list_w + 5;
    let room = w.saturating_sub(x);
    let end = pen.put(
        x,
        5,
        &cut(&one.what, usize::from(room.saturating_sub(24))),
        bold(),
    );
    pen.put(end + 1, 5, &fmt_ns(one.latency_ns), bold());
    if let Some(trace) = &one.trace {
        pen.right(w, 5, &format!("trace …{}", short_trace(trace)), ink(p.dim));
    }
    let status = format!("{}   status {}", one.service, one.status);
    let end = pen.put(
        x,
        6,
        &status,
        if one.failed { ink(p.hot) } else { ink(p.dim) },
    );
    pen.put(end + 3, 6, &one.ids, ink(p.dim));
    if state.open {
        if one.figures.is_empty() {
            pen.put(
                x,
                8,
                &cut(
                    "its handler was not followed: no time breakdown",
                    usize::from(room),
                ),
                ink(p.dim),
            );
            return "enter back";
        }
        let y = draw_groups(pen, x, 8, room, &one.figures, p);
        if !one.waits.is_empty() && y + 2 < h - 2 {
            pen.put(x, y + 1, "where it waited", ink(p.dim));
            let area = Rect::new(pen.area.x + x, pen.area.y + y + 2, room, h - 2 - (y + 2));
            let lines: Vec<Line> = one
                .waits
                .iter()
                .map(|(time, place)| {
                    Line::from(vec![
                        Span::styled(format!("{time:>8}"), bold()),
                        Span::raw(format!("  {place}")),
                    ])
                })
                .collect();
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((state.scroll, 0))
                .render(area, pen.buf);
        }
        return "↑↓ scroll   enter back";
    }
    let mut y = 8;
    let hops = hops(state, one);
    if hops.len() > 1 {
        let guilty = held_up_by(&hops);
        pen.put(
            x,
            y,
            &cut(
                "own time at each slow hop of its trace, without waits for others",
                usize::from(room),
            ),
            ink(p.dim),
        );
        let longest = hops
            .iter()
            .map(|hop| own_time(&hop.parts).0)
            .max()
            .unwrap_or(0);
        for hop in hops.iter().take(6) {
            y += 1;
            let blamed = std::ptr::eq(*hop, guilty);
            let style = if blamed {
                bold().fg(p.hot)
            } else {
                Style::new()
            };
            let name = format!(
                "{:9} {}",
                cut(&hop.service, 9),
                hop.method.as_deref().unwrap_or(&hop.what)
            );
            pen.put(x, y, &cut(&name, 30), style);
            let (own_ns, _) = own_time(&hop.parts);
            pen.right(
                x + 39,
                y,
                &fmt_ns(own_ns),
                if blamed { style } else { bold() },
            );
            pen.bar(
                x + 41,
                y,
                room.saturating_sub(41),
                &[(own_ns, if blamed { p.hot } else { p.mid })],
                longest + longest / 50,
            );
        }
        y += 2;
        pen.rule(x, y - 1, room, p.faint);
    }
    let total: u64 = one.parts.iter().sum();
    if total == 0 {
        pen.put(
            x,
            y,
            &cut(
                "its handler was not followed: no time breakdown",
                usize::from(room),
            ),
            ink(p.dim),
        );
        return "↑↓ request";
    }
    pen.put(x, y, "waited for", ink(p.dim));
    let (_, own_kind) = own_time(&one.parts);
    let mut kinds: Vec<usize> = (0..KINDS.len())
        .filter(|kind| one.parts[*kind] > 0)
        .collect();
    kinds.sort_by_key(|kind| std::cmp::Reverse(one.parts[*kind]));
    for kind in kinds {
        y += 1;
        if y >= h - 2 {
            break;
        }
        let blamed = kind == own_kind && own(kind);
        pen.put(
            x,
            y,
            KINDS[kind],
            if blamed { ink(p.hot) } else { Style::new() },
        );
        pen.right(
            x + 19,
            y,
            &fmt_ns(one.parts[kind]),
            if blamed { bold().fg(p.hot) } else { bold() },
        );
        pen.right(
            x + 25,
            y,
            &format!("{}%", one.parts[kind] * 100 / total.max(1)),
            ink(p.dim),
        );
        if let (true, Some(place)) = (kind == top_kind(&one.parts), &one.place) {
            pen.put(
                x + 27,
                y,
                &cut(place, usize::from(room.saturating_sub(27))),
                Style::new(),
            );
        }
    }
    // What room is left has the places it waited at, then its figures if
    // all of them fit.
    y += 2;
    if !one.waits.is_empty() && y + 1 < h - 2 {
        pen.put(x, y, "where it waited", ink(p.dim));
        for (time, place) in &one.waits {
            y += 1;
            if y >= h - 2 {
                break;
            }
            pen.right(x + 8, y, time, bold());
            pen.put(
                x + 10,
                y,
                &cut(place, usize::from(room.saturating_sub(10))),
                Style::new(),
            );
        }
        y += 2;
    }
    if y + lay_groups(&one.figures, room).1 <= h - 2 {
        draw_groups(pen, x, y, room, &one.figures, p);
    }
    "↑↓ request   enter every field"
}

/// What a process's threads waited for a CPU, by what the CPU did
/// meanwhile, in milliseconds a second: its own threads had it, a limit
/// kept it off (`None`: not known by thread; then the group's throttled
/// time, if any), others had it, it was idle; and what the hypervisor took.
struct CpuWait {
    ms: [f64; 5],
    /// The limit's figure is the group's, not the threads'.
    limit_of_group: bool,
}

const CPU_WAITS: [(&str, &str); 5] = [
    ("own", "its own threads had it"),
    ("limit", "a cpu limit kept it off"),
    ("others", "other programs had it"),
    ("idle", "the cpu was idle"),
    ("steal", "the hypervisor took (its cpus)"),
];

impl CpuWait {
    fn of(cpu: Option<&ProcCpu>, over_ns: u64) -> Self {
        let Some(cpu) = cpu else {
            return Self {
                ms: [0.0; 5],
                limit_of_group: false,
            };
        };
        let ms = |ns: u64| ns as f64 * 1e3 / over_ns.max(1) as f64;
        Self {
            ms: [
                ms(cpu.runq_own_ns),
                ms(cpu
                    .runq_cpu_limit_ns
                    .or(cpu.cgroup_throttled_ns)
                    .unwrap_or(0)),
                ms(cpu.runq_others_ns),
                ms(cpu.runq_cpu_idle_ns),
                ms(cpu.steal_ns),
            ],
            limit_of_group: cpu.runq_cpu_limit_ns.is_none()
                && cpu.cgroup_throttled_ns.is_some_and(|ns| ns > 0),
        }
    }

    /// Which of them the process is short of CPU by: the limit or others.
    fn short_by(&self) -> Option<usize> {
        [1, 2]
            .into_iter()
            .find(|which| self.ms[*which] >= SHORT_OF_CPU_MS)
    }
}

/// The processes: whether one is short of CPU, what each waited for one,
/// and what was found out about the selected one.
fn draw_processes(pen: &mut Pen, state: &State) -> &'static str {
    let p = state.palette;
    let (w, h) = (pen.w(), pen.h());
    let view = state.view();
    let pids = state.pids();
    let waits: Vec<CpuWait> = pids
        .iter()
        .map(|pid| CpuWait::of(view.cpu.get(pid), view.over_ns))
        .collect();
    match waits.iter().position(|wait| wait.short_by().is_some()) {
        Some(i) => {
            let which = waits[i].short_by().unwrap_or(1);
            let x = pen.put(0, 2, &state.name_of(pids[i]), bold().fg(p.hot));
            pen.put(
                x + 1,
                2,
                if which == 2 {
                    "is robbed of its cpu by other programs"
                } else {
                    "is held back by its cpu limit"
                },
                bold(),
            );
            let x = pen.put(0, 3, "its threads waited ", Style::new());
            let x = pen.put(x, 3, &format!("{:.0}ms", waits[i].ms[which]), bold());
            pen.put(x, 3, " of every second", Style::new());
        }
        None => {
            pen.put(0, 2, "no process is short of cpu", bold());
            pen.put(
                0,
                3,
                &format!(
                    "none waited {SHORT_OF_CPU_MS:.0}ms a second or more for a limit or for other programs"
                ),
                ink(p.dim),
            );
        }
    }
    if pids.is_empty() {
        pen.put(0, 5, "nothing found out about a process yet", ink(p.dim));
        return "";
    }

    let ends: [u16; 5] = [w - 32, w - 24, w - 16, w - 8, w];
    let bar_x = 30;
    let bar_w = ends[0].saturating_sub(bar_x + 8);
    pen.put(1, 5, "process", ink(p.dim));
    pen.right(27, 5, "pid", ink(p.dim));
    pen.put(
        bar_x,
        5,
        &cut("waited for a cpu, ms a second", usize::from(bar_w)),
        ink(p.dim),
    );
    for ((name, _), end) in CPU_WAITS.iter().zip(ends) {
        pen.right(end, 5, name, ink(p.dim));
    }
    let longest = waits
        .iter()
        .map(|wait| wait.ms[..4].iter().sum::<f64>())
        .fold(0.0, f64::max);
    let rows = pids.len().min(usize::from(h.saturating_sub(21)).max(3));
    let top = state.process_at.saturating_sub(rows - 1);
    for (i, (pid, wait)) in pids.iter().zip(&waits).enumerate().skip(top).take(rows) {
        let y = 6 + (i - top) as u16;
        let on = i == state.process_at;
        let short = wait.short_by();
        if on {
            pen.fill(0, y, w, p.sel);
        }
        let style = if short.is_some() {
            bold().fg(p.hot)
        } else if on {
            bold()
        } else {
            Style::new()
        };
        pen.put(1, y, &cut(&state.name_of(*pid), 18), style);
        pen.right(27, y, &pid.to_string(), ink(p.dim));
        // What it is short by first, in red; else its own threads.
        let first = short.unwrap_or(0);
        let mut segments = vec![(
            wait.ms[first] as u64,
            if short.is_some() { p.hot } else { Color::Reset },
        )];
        for (n, which) in (0..4).filter(|which| *which != first).enumerate() {
            segments.push((
                wait.ms[which] as u64,
                if n % 2 == 0 { p.mid } else { p.faint },
            ));
        }
        pen.bar(bar_x, y, bar_w, &segments, (longest * 1.02) as u64);
        for (which, end) in ends.iter().enumerate() {
            let ms = wait.ms[which];
            let text = if which == 1 && wait.limit_of_group {
                format!("~{ms:.0}")
            } else if which == 1
                && view
                    .cpu
                    .get(pid)
                    .is_some_and(|cpu| cpu.runq_cpu_limit_ns.is_none())
                && !wait.limit_of_group
            {
                "-".to_string()
            } else {
                format!("{ms:.0}")
            };
            let style = if short == Some(which) {
                bold().fg(p.hot)
            } else if ms < 0.5 {
                ink(p.faint)
            } else {
                Style::new()
            };
            pen.right(*end, y, &text, style);
        }
    }

    // The selected one.
    let y = 6 + rows as u16;
    pen.rule(0, y, w, p.faint);
    let (Some(pid), Some(wait)) = (pids.get(state.process_at), waits.get(state.process_at)) else {
        return "";
    };
    let name = state.name_of(*pid);
    let x = pen.put(0, y + 1, &name, bold());
    pen.put(x + 3, y + 1, &format!("pid {pid}"), ink(p.dim));
    let process = state.processes.get(pid);
    if let Some(process) = process.filter(|process| !process.units.is_empty()) {
        pen.right(
            w,
            y + 1,
            &format!("its requests are followed by {}", process.units),
            ink(p.dim),
        );
    }
    let left = w / 2;
    let short = wait.short_by();
    let all: f64 = wait.ms[..4].iter().sum();
    pen.put(0, y + 3, "while its threads waited for a cpu", ink(p.dim));
    for (which, (_, says)) in CPU_WAITS.iter().enumerate() {
        let y = y + 4 + which as u16;
        if y >= h - 2 {
            break;
        }
        let blamed = short == Some(which);
        pen.put(0, y, says, if blamed { ink(p.hot) } else { Style::new() });
        pen.right(
            38,
            y,
            &format!("{:.0}ms", wait.ms[which]),
            if blamed { bold().fg(p.hot) } else { bold() },
        );
        // What the hypervisor took is not part of the waits.
        if which < 4 {
            pen.bar(
                40,
                y,
                left.saturating_sub(43),
                &[(wait.ms[which] as u64, if blamed { p.hot } else { p.mid })],
                all as u64,
            );
        }
    }
    let x = left + 2;
    let its_methods = match view.services.iter().find(|(service, _)| *service == name) {
        Some((_, latency)) => format!(
            "its methods   all of them: p50 {}  p99 {}  max {}{}",
            fmt_us(latency.p50_us),
            fmt_opt(latency.p99_us, fmt_us),
            if latency.in_overflow { ">" } else { "" },
            fmt_us(latency.max_us)
        ),
        None => "its methods".to_string(),
    };
    pen.put(
        x,
        y + 3,
        &cut(&its_methods, usize::from(w.saturating_sub(x))),
        ink(p.dim),
    );
    let its: Vec<&MethodRow> = view
        .methods
        .iter()
        .filter(|row| row.service == name)
        .collect();
    if its.is_empty() {
        pen.put(x, y + 4, "none seen", ink(p.dim));
    }
    for (i, row) in its.iter().take(5).enumerate() {
        let y = y + 4 + i as u16;
        if y >= h - 2 {
            break;
        }
        let name_w = usize::from(w.saturating_sub(x + 26)).max(8);
        pen.put(x, y, &cut(&row.method, name_w), Style::new());
        let end = x + name_w as u16 + 9;
        pen.right(end, y, &fmt_us(row.stats.latency().p50_us), bold());
        let total: u64 = row.parts.iter().sum();
        let kind = top_kind(&row.parts);
        if let Some(pct) = (row.parts[kind] * 100).checked_div(total) {
            pen.put(end + 2, y, &format!("{} {}%", KINDS[kind], pct), ink(p.dim));
        }
    }
    // What was found out about it, and what these figures are not.
    let mut y = y + 10;
    for note in process
        .map(|process| process.notes.as_slice())
        .unwrap_or(&[])
    {
        if y >= h - 3 {
            break;
        }
        pen.put(0, y, &cut(note, usize::from(w)), ink(p.dim));
        y += 1;
    }
    if h >= 4 && y < h - 2 {
        pen.put(
            0,
            h - 3,
            "these waits are the process's own, not divided among its requests",
            ink(p.dim),
        );
    }
    "↑↓ process   w window/run"
}

/// The verdict as lines to leave in the terminal when the screen goes.
fn verdict_lines(state: &State) -> Vec<String> {
    let view = state.view();
    match state.verdict() {
        Some(v) if state.slow_now() => {
            let place = state
                .place_of(&view.methods[v.row], v.kind)
                .map(|place| format!(", at {place}"))
                .unwrap_or_default();
            vec![
                format!("{} is where the time went", v.who),
                format!(
                    "{} {} of its {} a request{place}",
                    KINDS[v.kind],
                    fmt_ns(v.kind_ns),
                    fmt_ns(v.total_ns)
                ),
            ]
        }
        Some(v) => vec![
            "nothing was slow".to_string(),
            format!(
                "the most went to {}: {} {} of its {} a request",
                v.who,
                KINDS[v.kind],
                fmt_ns(v.kind_ns),
                fmt_ns(v.total_ns)
            ),
        ],
        None => Vec::new(),
    }
}

/// Whether the terminal's background is light, asked of the terminal: its
/// background colour, then what it is (which every terminal answers, so
/// the wait ends at once where the first is not understood). Dark where it
/// does not say. The terminal is in raw mode: the answers are not echoed
/// and are read here, before the keys are.
fn light_terminal() -> bool {
    use std::io::Write as _;
    let mut out = std::io::stdout();
    if out.write_all(b"\x1b]11;?\x1b\\\x1b[c").is_err() || out.flush().is_err() {
        return false;
    }
    let mut answer: Vec<u8> = Vec::new();
    let until = Instant::now() + Duration::from_millis(300);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one descriptor of this process, in a struct that lives
        // through the call.
        let ready = unsafe { libc::poll(&mut fd, 1, left.as_millis() as i32) };
        if ready <= 0 {
            break;
        }
        let mut bytes = [0u8; 64];
        // SAFETY: reads into a buffer of that length.
        let n = unsafe { libc::read(0, bytes.as_mut_ptr().cast(), bytes.len()) };
        if n <= 0 {
            break;
        }
        answer.extend_from_slice(&bytes[..n as usize]);
        // What it is ends the answers: `ESC [ ? ... c`.
        if let Some(at) = answer.windows(3).position(|w| w == b"\x1b[?")
            && answer[at..].contains(&b'c')
        {
            break;
        }
    }
    background_is_light(&String::from_utf8_lossy(&answer))
}

/// `rgb:RRRR/GGGG/BBBB` in a terminal's answer, by how bright it is.
fn background_is_light(answer: &str) -> bool {
    let Some(at) = answer.find("rgb:") else {
        return false;
    };
    let mut parts = answer[at + 4..].split('/').map(|part| {
        let hex: String = part
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .take(2)
            .collect();
        u32::from_str_radix(&hex, 16).unwrap_or(0)
    });
    let (r, g, b) = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    (r * 2126 + g * 7152 + b * 722) / 10000 > 127
}

/// The standard error, kept off the screen: what is written to it while
/// the screen is up (warnings, the log) would be drawn over, and leave
/// its letters behind. It is written out once the screen is gone.
struct HeldStderr {
    real: i32,
    held: File,
}

impl HeldStderr {
    fn hold() -> Option<Self> {
        // SAFETY: file descriptors of this process; each call is checked.
        unsafe {
            let held = libc::memfd_create(c"blame-stderr".as_ptr(), libc::MFD_CLOEXEC);
            if held < 0 {
                return None;
            }
            let held = File::from_raw_fd(held);
            let real = libc::dup(2);
            if real < 0 {
                return None;
            }
            use std::os::fd::AsRawFd as _;
            if libc::dup2(held.as_raw_fd(), 2) < 0 {
                libc::close(real);
                return None;
            }
            Some(Self { real, held })
        }
    }

    fn release(mut self) {
        // SAFETY: puts back the descriptor `hold` set aside.
        unsafe {
            libc::dup2(self.real, 2);
            libc::close(self.real);
        }
        let mut text = String::new();
        if self.held.seek(SeekFrom::Start(0)).is_ok() && self.held.read_to_string(&mut text).is_ok()
        {
            eprint!("{text}");
        }
    }
}

struct Screen {
    state: State,
    terminal: DefaultTerminal,
    drawn: Instant,
}

impl Screen {
    fn draw(&mut self) {
        let state = &self.state;
        let _ = self.terminal.draw(|frame| draw(frame, state));
        self.state.dirty = false;
        self.drawn = Instant::now();
    }
}

pub struct Tui {
    config: Config,
    screen: Arc<Mutex<Screen>>,
    /// Told to the thread that reads the keys: the screen is gone.
    over: Arc<AtomicBool>,
    keys: Option<JoinHandle<()>>,
    stderr: Option<HeldStderr>,
}

/// The least time between two drawings that data asks for: requests can
/// arrive far more often than a screen is worth drawing.
const DRAW_EVERY: Duration = Duration::from_millis(100);

fn lock(screen: &Mutex<Screen>) -> MutexGuard<'_, Screen> {
    screen
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Tui {
    pub fn new(config: Config) -> Result<Self> {
        if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
            bail!("--tui needs a terminal to draw on and read keys from");
        }
        let terminal = ratatui::try_init().context("setting up the terminal for --tui")?;
        let stderr = HeldStderr::hold();
        let mut state = State::new(config);
        if light_terminal() {
            state.palette = LIGHT;
        }
        let screen = Arc::new(Mutex::new(Screen {
            state,
            terminal,
            drawn: Instant::now(),
        }));
        let over = Arc::new(AtomicBool::new(false));
        let keys = {
            let (screen, over) = (Arc::clone(&screen), Arc::clone(&over));
            thread::spawn(move || read_keys(&screen, &over))
        };
        Ok(Self {
            config,
            screen,
            over,
            keys: Some(keys),
            stderr,
        })
    }

    /// Give the terminal back as it was. Done once.
    fn leave(&mut self) {
        let Some(keys) = self.keys.take() else {
            return;
        };
        self.over.store(true, Ordering::Relaxed);
        let _ = keys.join();
        ratatui::restore();
        if let Some(stderr) = self.stderr.take() {
            stderr.release();
        }
    }
}

fn read_keys(screen: &Mutex<Screen>, over: &AtomicBool) {
    while !over.load(Ordering::Relaxed) {
        if !event::poll(Duration::from_millis(100)).unwrap_or(false) {
            continue;
        }
        let Ok(event) = event::read() else { continue };
        let mut screen = lock(screen);
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                if !screen.state.key(key.code, ctrl) {
                    // The run ends as it does at Ctrl-C without a screen.
                    // SAFETY: a signal to this process.
                    unsafe {
                        libc::kill(libc::getpid(), libc::SIGINT);
                    }
                    return;
                }
            }
            Event::Resize(..) => {}
            _ => continue,
        }
        screen.draw();
    }
}

impl Output for Tui {
    fn start(&mut self, start: &Start) {
        let mut screen = lock(&self.screen);
        screen.state.slow_ns = start.slow_ns;
        screen.state.window_s = start.window_s;
        screen.draw();
    }

    fn process(&mut self, note: &ProcessNote) {
        let mut screen = lock(&self.screen);
        // Its service as its requests will name it, from its control group:
        // one whose requests are never slow is not told of here otherwise.
        let service = std::fs::read_to_string(format!("/proc/{}/cgroup", note.pid))
            .ok()
            .and_then(|groups| {
                let path = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
                Some(identity::label(path, &HashMap::new()))
            });
        if let Some(service) = service {
            screen
                .state
                .names
                .entry(note.pid)
                .or_insert_with(|| shown_service(&service));
        }
        let process = screen.state.processes.entry(note.pid).or_default();
        process.units = note.units;
        if process.comm.is_none() {
            process.comm = std::fs::read_to_string(format!("/proc/{}/comm", note.pid))
                .ok()
                .map(|comm| plain(comm.trim()));
        }
        if note.http2_handlers_followed {
            let followed = "the handler of each HTTP/2 stream is followed".to_string();
            if !process.notes.contains(&followed) {
                process.notes.push(followed);
            }
        }
        for text in note.note.iter().chain(&note.unsupported) {
            if !process.notes.contains(text) {
                process.notes.push(text.clone());
            }
        }
        screen.state.dirty = true;
    }

    fn request(&mut self, request: &Request<'_>) {
        // The list is of requests that ended.
        if request.event.in_flight() {
            return;
        }
        lock(&self.screen).state.add(request);
    }

    fn flush(&mut self) {
        let mut screen = lock(&self.screen);
        // Drawn also when nothing came, once a second: the time it has
        // been up is on it.
        let since = screen.drawn.elapsed();
        if (screen.state.dirty && since >= DRAW_EVERY) || since >= Duration::from_secs(1) {
            screen.draw();
        }
    }

    fn wants_so_far(&self) -> bool {
        true
    }

    fn so_far(&mut self, summary: &Summary<'_>) {
        let mut screen = lock(&self.screen);
        screen.state.sum_up_run(summary);
        screen.draw();
    }

    fn summary(&mut self, summary: &Summary<'_>, end: Option<&RunEnd>) {
        if end.is_none() {
            let mut screen = lock(&self.screen);
            screen.state.sum_up(summary);
            screen.draw();
            return;
        }
        // The run is over: the screen goes, and what it found and summed
        // up to are left in the terminal, the latter as the lines of the
        // text output.
        let found = {
            let mut screen = lock(&self.screen);
            let state = &mut screen.state;
            state.paused = false;
            state.sum_up_run(summary);
            state.slow = summary.slow;
            state.whole_run = true;
            verdict_lines(state)
        };
        self.leave();
        for line in &found {
            println!("{line}");
        }
        if !found.is_empty() {
            println!();
        }
        Text::new(self.config).summary(summary, end);
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State::new(Config {
            wall_offset: 0,
            rows: 20,
            wait_places: false,
        })
    }

    #[test]
    fn what_was_lost_comes_first_and_zeros_are_left_out() {
        let line = "kernel  req_queue_full=0  req_upgraded=3  ringbuf_full=7 (!)  spawn_followed=2";
        assert_eq!(
            losses(line),
            [
                ("ringbuf_full=7".to_string(), true),
                ("req_upgraded=3".to_string(), false),
                ("spawn_followed=2".to_string(), false),
            ]
        );
        assert!(losses("kernel  req_queue_full=0").is_empty());
    }

    /// Events with every figure set, by a fixed sequence of numbers.
    fn events() -> Vec<RequestEvent> {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        (0..400)
            .map(|i| {
                let mut e = crate::test_event::event("GET /a");
                for field in [
                    &mut e.cpu_ns,
                    &mut e.irq_ns,
                    &mut e.runq_ns,
                    &mut e.blocked_down_ns,
                    &mut e.blocked_client_ns,
                    &mut e.blocked_io_ns,
                    &mut e.blocked_mem_ns,
                    &mut e.blocked_fsvc_ns,
                    &mut e.blocked_other_ns,
                    &mut e.helper_cpu_ns,
                    &mut e.helper_irq_ns,
                    &mut e.helper_runq_ns,
                    &mut e.helper_down_ns,
                    &mut e.helper_client_ns,
                    &mut e.helper_io_ns,
                    &mut e.helper_mem_ns,
                    &mut e.helper_fsvc_ns,
                    &mut e.helper_other_ns,
                    &mut e.before_handler_ns,
                    &mut e.after_handler_ns,
                    &mut e.down_wait_ns,
                    &mut e.down_service_ns,
                    &mut e.down_transfer_ns,
                ] {
                    *field = if next(3) == 0 { 0 } else { next(40_000_000) };
                }
                for ns in &mut e.parked_ns {
                    *ns = if next(2) == 0 { 0 } else { next(40_000_000) };
                }
                e.reclaim_ns = e.cpu_ns / (1 + next(4));
                e.helper_reclaim_ns = if next(2) == 0 { 0 } else { e.helper_cpu_ns / 2 };
                e.blocked_fsvc_lock_ns = if next(2) == 0 {
                    0
                } else {
                    e.blocked_fsvc_ns / 2
                };
                e.helper_fsvc_lock_ns = e.helper_fsvc_ns / 3;
                e.helpers = next(4) as u32;
                e.down_calls = next(3) as u32;
                e.observed_ns = if next(5) == 0 { 0 } else { next(1_000_000) };
                e.retro_ns = if next(3) == 0 { 0 } else { next(1_000_000) };
                e.ready_boot_ns = match next(3) {
                    0 => 0,
                    1 => e.hdr.ts_boot_ns + 5,
                    _ => e.hdr.ts_boot_ns - next(1_000_000),
                };
                e.flags = [0, REQ_F_HTTP2, crate::wire::REQ_F_HANDLER_TIMED][i % 3]
                    | if next(4) == 0 { REQ_F_HANDLER_TIMED } else { 0 };
                e
            })
            .collect()
    }

    /// The screen's table of a request is built apart from the JSON record:
    /// what one says the other says, and neither says what the other
    /// leaves out as not known.
    #[test]
    fn a_request_s_table_says_what_its_json_record_says() {
        for event in events() {
            let record = crate::output::json::call(&event, None, None, 0);
            let groups = request_figures(&event);
            if record["time"].is_null() {
                assert!(groups.is_empty());
                assert_eq!(parts_of_request(&event), Parts::default());
                continue;
            }
            let of = |title: &str| groups.iter().find(|group| group.title == title);
            let said = |title: &str, name: &str| {
                of(title)?
                    .rows
                    .iter()
                    .find(|row| row.0 == name)
                    .map(|row| row.1.clone())
            };
            let ns = |value: &serde_json::Value| value.as_u64().map(fmt_ns);
            let time = &record["time"];
            for (name, key) in [
                ("on_cpu", "on_cpu_ns"),
                ("interrupts", "interrupts_ns"),
                ("runq", "runq_ns"),
                ("downstream", "blocked_downstream_ns"),
                ("client", "blocked_client_ns"),
                ("disk", "blocked_disk_ns"),
                ("fileservice", "blocked_file_service_ns"),
                ("memory", "blocked_memory_ns"),
                ("other", "blocked_other_ns"),
            ] {
                assert_eq!(said("on a thread", name), ns(&time[key]), "{name}");
            }
            let or_zero = |said: Option<String>| said.or(Some(fmt_ns(0)));
            assert_eq!(
                or_zero(said("on a thread", "  of it reclaim")),
                ns(&time["on_cpu_reclaim_ns"])
            );
            assert_eq!(
                or_zero(said("on a thread", "  of it lock")),
                ns(&time["blocked_file_service_lock_ns"])
            );
            for (name, key) in [
                ("all", "off_thread_ns"),
                ("before_handler", "before_handler_ns"),
                ("after_handler", "after_handler_ns"),
            ] {
                assert_eq!(said("off its thread", name), ns(&time[key]), "{name}");
            }
            assert_eq!(said("off its thread", "queued"), ns(&record["queued_ns"]));
            for name in PARKED {
                let why = &time["off_thread_by_why"][format!("{name}_ns")];
                let json = why.as_u64().filter(|ns| *ns > 0).map(fmt_ns);
                assert_eq!(said("off its thread", name), json, "{name}");
            }
            // Left out where nothing says how the time off the thread was
            // spent: then all of it is not seen.
            assert_eq!(
                said("off its thread", "not_seen").or(said("off its thread", "all")),
                ns(&time["not_seen_ns"])
            );
            let spawned = &record["spawned"];
            assert_eq!(of("what it spawned").is_some(), !spawned.is_null());
            if !spawned.is_null() {
                assert_eq!(
                    said("what it spawned", "units"),
                    spawned["count"].as_u64().map(|n| n.to_string())
                );
                for (name, key) in [
                    ("on_cpu", "on_cpu_ns"),
                    ("interrupts", "interrupts_ns"),
                    ("runq", "runq_ns"),
                    ("downstream", "blocked_downstream_ns"),
                    ("client", "blocked_client_ns"),
                    ("disk", "blocked_disk_ns"),
                    ("fileservice", "blocked_file_service_ns"),
                    ("memory", "blocked_memory_ns"),
                    ("other", "blocked_other_ns"),
                ] {
                    assert_eq!(said("what it spawned", name), ns(&spawned[key]), "{name}");
                }
            }
            let down = &record["downstream"];
            assert_eq!(of("downstream calls").is_some(), !down.is_null());
            if !down.is_null() {
                assert_eq!(said("downstream calls", "wait"), ns(&down["wait_ns"]));
                assert_eq!(
                    said("downstream calls", "first_byte"),
                    ns(&down["first_byte_ns"])
                );
                assert_eq!(
                    said("downstream calls", "transfer"),
                    ns(&down["transfer_ns"])
                );
            }
            // And the bar of it is all of its time, where its parts fit in it.
            let parts: u64 = parts_of_request(&event).iter().sum();
            let off = time["off_thread_ns"].as_u64().unwrap();
            if off
                >= event.before_handler_ns * u64::from(event.flags & REQ_F_HANDLER_TIMED != 0)
                    + event.after_handler_ns * u64::from(event.flags & REQ_F_HANDLER_TIMED != 0)
                    + event.parked().iter().sum::<u64>()
                && off > 0
            {
                assert_eq!(parts, event.latency_ns());
            }
        }
    }

    #[test]
    fn the_parts_of_a_request_add_up_to_its_time() {
        let event = crate::test_event::event("GET /orders HTTP/1.1");
        let parts = parts_of_request(&event);
        assert_eq!(parts.iter().sum::<u64>(), event.latency_ns());
        assert_eq!(parts[NETWORK], 380_000_000);
        assert_eq!(parts[CPU], 3_000_000);
        // Waiting for another service is not the request's own time.
        let (own_ns, kind) = own_time(&parts);
        assert_eq!(own_ns, event.latency_ns() - parts[NETWORK] - parts[OTHER]);
        assert!(own(kind));
    }

    #[test]
    fn the_list_stays_under_a_selected_request_until_the_newest_is_selected_again() {
        let mut state = state();
        let event = crate::test_event::event("GET /orders HTTP/1.1");
        let request = Request {
            event: &event,
            what: None,
            waited: &[],
            open: None,
            service: "shop.service",
        };
        state.add(&request);
        state.add(&request);
        assert_eq!(state.ended_at, 0, "the newest is followed");
        assert_eq!(state.ended[0].service, "shop");
        assert!(state.ended[0].method.is_some());
        // Another one selected: the list stays under it, and what ends
        // meanwhile joins it when the newest is selected again.
        state.key(KeyCode::Char('2'), false);
        state.key(KeyCode::Down, false);
        state.add(&request);
        assert_eq!(
            (state.ended_at, state.ended.len(), state.held.len()),
            (1, 2, 1)
        );
        state.key(KeyCode::Home, false);
        assert_eq!(
            (state.ended_at, state.ended.len(), state.held.len()),
            (0, 3, 0)
        );
        state.key(KeyCode::Char('p'), false);
        state.add(&request);
        assert_eq!((state.ended.len(), state.passed), (3, 1));
    }

    fn row(service: &str, method: &str, timed: u64, parts: &[(usize, u64)]) -> MethodRow {
        let mut row = MethodRow {
            service: service.to_string(),
            method: method.to_string(),
            stats: Stats::default(),
            parts: Parts::default(),
        };
        row.stats.timed = timed;
        row.stats.calls = timed;
        for (kind, ns) in parts {
            row.parts[*kind] = *ns;
        }
        row
    }

    #[test]
    fn the_one_to_blame_is_not_the_one_that_waits_for_it() {
        let mut state = state();
        state.summed = true;
        // The gateway's requests are the longest, all of it waiting for the
        // ledger, which waits for a lock.
        state.window.methods = vec![
            row(
                "gateway",
                "POST /pay",
                100,
                &[(NETWORK, 3_000_000_000), (CPU, 20_000_000)],
            ),
            row(
                "ledger",
                "Append",
                100,
                &[(2, 2_500_000_000), (CPU, 30_000_000)],
            ),
        ];
        let verdict = state.verdict().unwrap();
        assert_eq!(
            (verdict.who.as_str(), KINDS[verdict.kind]),
            ("ledger Append", "lock/chan")
        );
        assert_eq!(
            (verdict.kind_ns, verdict.total_ns),
            (25_000_000, 25_300_000)
        );
        // The selected method is that one until another is selected.
        state.keep_in_range();
        assert_eq!(state.method_at, 1);
        state.key(KeyCode::Up, false);
        state.keep_in_range();
        assert_eq!(state.method_at, 0);
        // Nothing is said to be slow until enough requests are.
        state.window.latency.samples = 200;
        state.slow_window = 15;
        assert!(!state.slow_now());
        state.slow_window = 16;
        assert!(state.slow_now());
        assert_eq!(
            verdict_lines(&state)[0],
            "ledger Append is where the time went"
        );
    }

    #[test]
    fn a_terminal_s_background_is_light_or_dark_by_what_it_answers() {
        assert!(background_is_light(
            "\x1b]11;rgb:ffff/ffff/ffff\x1b\\\x1b[?62;c"
        ));
        assert!(!background_is_light("\x1b]11;rgb:0d0d/1111/1717\x07"));
        assert!(!background_is_light("\x1b[?62;c"));
    }

    #[test]
    fn every_page_is_drawn_at_any_size_without_going_off_the_screen() {
        use ratatui::{Terminal, backend::TestBackend};
        let mut state = state();
        let event = crate::test_event::event("GET /orders HTTP/1.1");
        for _ in 0..30 {
            state.add(&Request {
                event: &event,
                what: None,
                waited: &[],
                open: None,
                service: "shop.service",
            });
        }
        state.summed = true;
        state.window.methods = (0..12)
            .map(|i| {
                row(
                    "shop",
                    &format!("GET /orders/{i}"),
                    10,
                    &[(CPU, 1000), (NETWORK, 5000)],
                )
            })
            .collect();
        for (width, height) in [(72, 16), (80, 24), (150, 40), (40, 10), (240, 70)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            for keys in ["1", "1\n", "2", "2\n", "3"] {
                for key in keys.chars() {
                    state.key(
                        if key == '\n' {
                            KeyCode::Enter
                        } else {
                            KeyCode::Char(key)
                        },
                        false,
                    );
                }
                terminal.draw(|frame| draw(frame, &state)).unwrap();
            }
        }
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        state.key(KeyCode::Char('1'), false);
        terminal.draw(|frame| draw(frame, &state)).unwrap();
        let screen = format!("{:?}", terminal.backend().buffer());
        assert!(
            screen.contains("the most goes to shop GET /orders/0"),
            "{screen}"
        );
    }
}
