//! `--tui`: a screen kept up to date, in three tabs. The methods with where
//! their time went, the slow requests as they end and the selected one in
//! full; a method's figures in full; the services and the processes. The
//! tables are of the last window or of the run so far (`w`). The summary of
//! the whole run is left as lines once it ends.
//!
//! The screen is drawn when something to show arrives and when a key is
//! pressed. Keys are read on a thread of their own; `q` ends the run the
//! way Ctrl-C does elsewhere, with SIGINT to the agent itself.

use std::{
    collections::{BTreeMap, VecDeque},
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
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Cell, Paragraph, Row, Sparkline, Table, TableState, Wrap},
};

use super::{
    Config, Output, Request, RunEnd, Start, Summary,
    text::{Text, fmt_ns, line_text, render_request, stream_name},
};
use crate::{
    clock::format_wall_clock,
    hist::{self, Hist, fmt_opt, fmt_us},
    identity::UNATTRIBUTED,
    methods::{OffThread, Stats},
    places,
    proc_cpu::ProcCpu,
    process::ProcessNote,
    summary::{kernel_line, request_line},
    wire::{
        PARKED, REQ_F_HTTP2, REQ_F_RESET_CLIENT, REQ_F_RESET_SERVER, RUNQ_BUCKETS, RequestEvent,
    },
};

/// What a request's time is shown as having gone to, and in what colour.
/// The kinds of the breakdown, put together until they are few enough to
/// tell apart on a bar.
const KINDS: [(&str, Color); 9] = [
    ("cpu", Color::Green),
    ("wait cpu", Color::Yellow),
    ("lock/chan", Color::LightRed),
    ("disk", Color::Magenta),
    ("memory", Color::Red),
    ("network", Color::Blue),
    ("client", Color::Cyan),
    ("sleep", Color::LightBlue),
    ("other", Color::DarkGray),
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
const PARKED_KIND: [usize; 16] = [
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
];

/// Time by kind.
type Parts = [u64; KINDS.len()];

fn parts_of_request(event: &RequestEvent) -> Parts {
    let mut parts = Parts::default();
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

/// The parts as a bar of `width` cells, each kind its share of them.
fn bar(parts: &Parts, width: usize) -> Line<'static> {
    let total: u64 = parts.iter().sum();
    if total == 0 || width == 0 {
        return Line::from(Span::styled(
            "·".repeat(width),
            Style::new().fg(Color::DarkGray),
        ));
    }
    // Whole cells first; the cells left over go to the largest remainders.
    let mut cells: Vec<usize> = parts
        .iter()
        .map(|ns| (*ns as u128 * width as u128 / total as u128) as usize)
        .collect();
    let mut rest: Vec<(u128, usize)> = parts
        .iter()
        .enumerate()
        .map(|(i, ns)| (*ns as u128 * width as u128 % total as u128, i))
        .collect();
    rest.sort_by(|a, b| b.cmp(a));
    let left = width - cells.iter().sum::<usize>();
    for (_, i) in rest.into_iter().take(left) {
        cells[i] += 1;
    }
    Line::from(
        cells
            .into_iter()
            .enumerate()
            .filter(|(_, n)| *n > 0)
            .map(|(i, n)| Span::styled("█".repeat(n), Style::new().fg(KINDS[i].1)))
            .collect::<Vec<_>>(),
    )
}

/// The kind most of the time went to, with its share.
fn mostly(parts: &Parts) -> Line<'static> {
    let total: u64 = parts.iter().sum();
    let Some((kind, ns)) = parts.iter().enumerate().max_by_key(|(_, ns)| **ns) else {
        return Line::default();
    };
    if total == 0 {
        return Line::from("-");
    }
    Line::from(Span::styled(
        format!("{} {}%", KINDS[kind].0, ns * 100 / total),
        Style::new().fg(KINDS[kind].1),
    ))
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

fn shown_service(name: &str) -> String {
    if name == UNATTRIBUTED {
        "-".to_string()
    } else {
        name.to_string()
    }
}

/// What was found out about a process.
#[derive(Default)]
struct Process {
    units: &'static str,
    notes: Vec<String>,
}

/// A slow request that ended.
struct Ended {
    time: String,
    latency_ns: u64,
    status: String,
    failed: bool,
    what: String,
    parts: Parts,
    /// As the lines of the text output say it.
    detail: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Methods,
    Requests,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Methods,
    Processes,
}

const TABS: [(Tab, &str); 3] = [
    (Tab::Overview, "1 overview"),
    (Tab::Methods, "2 methods"),
    (Tab::Processes, "3 processes"),
];

/// Requests kept to look at; older ones go.
const KEPT: usize = 500;
/// Windows the two graphs go back.
const HISTORY: usize = 240;

struct State {
    config: Config,
    began: Instant,
    slow_ns: u64,
    window_s: u64,
    traced: usize,
    processes: BTreeMap<u32, Process>,
    /// The last window, and the run so far.
    window: View,
    run: View,
    /// The tables are of the run so far, not of the last window.
    whole_run: bool,
    /// Whether a window has been summed up yet.
    summed: bool,
    history_per_s: VecDeque<u64>,
    history_slowest_us: VecDeque<u64>,
    kernel: Vec<(String, bool)>,
    /// How many requests began, ended and are under way, as the text
    /// output says it.
    counts: String,
    slow: u64,
    /// Newest first.
    ended: VecDeque<Ended>,
    tab: Tab,
    focus: Focus,
    method_at: usize,
    ended_at: usize,
    /// The selected request fills the lower half, and the keys scroll it.
    zoom: bool,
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
            began: Instant::now(),
            slow_ns: 0,
            window_s: 0,
            traced: 0,
            processes: BTreeMap::new(),
            window: View::empty(),
            run: View::empty(),
            whole_run: false,
            summed: false,
            history_per_s: VecDeque::new(),
            history_slowest_us: VecDeque::new(),
            kernel: Vec::new(),
            counts: String::new(),
            slow: 0,
            ended: VecDeque::new(),
            tab: Tab::Overview,
            focus: Focus::Requests,
            method_at: 0,
            ended_at: 0,
            zoom: false,
            scroll: 0,
            paused: false,
            passed: 0,
            dirty: true,
        }
    }

    fn add(&mut self, request: &Request<'_>) {
        if self.paused {
            self.passed += 1;
            return;
        }
        let event = request.event;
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
        let detail = render_request(
            event,
            request.what,
            request.service,
            self.config.wall_offset,
        ) + &places::render(
            request.waited,
            event.waited_elsewhere_ns,
            event.waited_to_run_ns,
        );
        self.ended.push_front(Ended {
            time: format_wall_clock(event.hdr.ts_boot_ns, self.config.wall_offset),
            latency_ns: event.latency_ns(),
            status,
            failed,
            what,
            parts: parts_of_request(event),
            detail,
        });
        self.ended.truncate(KEPT);
        // The newest is followed while it is the one selected; another
        // one, or one being read in full, stays selected as the list moves
        // under it.
        if (self.ended_at > 0 || self.zoom) && self.ended.len() > 1 {
            self.ended_at = (self.ended_at + 1).min(self.ended.len() - 1);
        }
        self.dirty = true;
    }

    fn sum_up(&mut self, summary: &Summary<'_>) {
        self.kernel = losses(&kernel_line(summary.counters));
        self.counts = request_line(summary.counters, summary.listed)
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join("  ");
        self.slow = summary.slow;
        self.dirty = true;
        let window = View::from(summary);
        for (history, value) in [
            (&mut self.history_per_s, window.per_s().round() as u64),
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
            "the run so far".to_string()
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

    fn keep_in_range(&mut self) {
        self.method_at = self
            .method_at
            .min(self.view().methods.len().saturating_sub(1));
    }

    /// A key was pressed. False: the run is to end.
    fn key(&mut self, code: KeyCode, ctrl: bool) -> bool {
        self.dirty = true;
        let overview = self.tab == Tab::Overview;
        match code {
            KeyCode::Char('q') => return false,
            KeyCode::Char('c') if ctrl => return false,
            KeyCode::Char('1') => self.show(Tab::Overview),
            KeyCode::Char('2') => self.show(Tab::Methods),
            KeyCode::Char('3') => self.show(Tab::Processes),
            KeyCode::Right | KeyCode::Left => {
                let at = TABS
                    .iter()
                    .position(|(tab, _)| *tab == self.tab)
                    .unwrap_or(0);
                let step = if code == KeyCode::Right {
                    1
                } else {
                    TABS.len() - 1
                };
                self.show(TABS[(at + step) % TABS.len()].0);
            }
            KeyCode::Tab | KeyCode::BackTab if overview && !self.zoom => {
                self.focus = match self.focus {
                    Focus::Methods => Focus::Requests,
                    Focus::Requests => Focus::Methods,
                };
            }
            KeyCode::Char('w') => {
                self.whole_run = !self.whole_run;
                self.keep_in_range();
            }
            KeyCode::Enter if overview => {
                self.zoom = !self.zoom && !self.ended.is_empty();
                self.focus = Focus::Requests;
                self.scroll = 0;
            }
            KeyCode::Esc => self.zoom = false,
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
        true
    }

    fn show(&mut self, tab: Tab) {
        self.tab = tab;
        self.zoom = false;
        self.scroll = 0;
    }

    fn step(&mut self, by: isize) {
        let methods = self.view().methods.len();
        let (at, len) = match (self.tab, self.focus) {
            (Tab::Overview, _) if self.zoom => (None, 0),
            (Tab::Processes, _) => (None, 0),
            (Tab::Methods, _) | (Tab::Overview, Focus::Methods) => {
                (Some(&mut self.method_at), methods)
            }
            (Tab::Overview, Focus::Requests) => (Some(&mut self.ended_at), self.ended.len()),
        };
        match at {
            // Nothing to select: the keys scroll what is there to read.
            None => {
                self.scroll = self
                    .scroll
                    .saturating_add_signed(by.clamp(-1000, 1000) as i16);
            }
            Some(at) => {
                *at = at.saturating_add_signed(by).min(len.saturating_sub(1));
                self.scroll = 0;
            }
        }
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

fn dim() -> Style {
    Style::new().fg(Color::DarkGray)
}

fn bold() -> Style {
    Style::new().add_modifier(Modifier::BOLD)
}

fn panel(title: &str, focused: bool) -> Block<'_> {
    let block = Block::bordered().title(Span::styled(format!(" {title} "), bold()));
    if focused {
        block.border_style(Style::new().fg(Color::Cyan))
    } else {
        block.border_style(dim())
    }
}

fn selected() -> Style {
    Style::new()
        .bg(Color::Indexed(237))
        .add_modifier(Modifier::BOLD)
}

fn right(text: impl Into<String>) -> Cell<'static> {
    Cell::from(Line::from(text.into()).right_aligned())
}

/// `name=value` pairs on a line, the names dimmed.
fn pairs(lead: &str, pairs: &[(&str, String)]) -> Line<'static> {
    let mut spans = vec![Span::styled(lead.to_string(), dim())];
    for (name, value) in pairs {
        spans.push(Span::styled(format!("{name} "), dim()));
        spans.push(Span::raw(format!("{value}   ")));
    }
    Line::from(spans)
}

fn draw(frame: &mut Frame, state: &State) {
    let [head, tabs, body, legend, status] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    draw_head(frame, head, state);
    draw_tabs(frame, tabs, state);
    match state.tab {
        Tab::Overview if state.zoom => draw_detail(frame, body, state),
        Tab::Overview => {
            let [methods, lower] =
                Layout::vertical([Constraint::Fill(2), Constraint::Fill(3)]).areas(body);
            draw_methods(frame, methods, state, state.focus == Focus::Methods);
            let [list, detail] =
                Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)])
                    .areas(lower);
            draw_ended(frame, list, state);
            draw_detail(frame, detail, state);
        }
        Tab::Methods => {
            let [methods, one] =
                Layout::vertical([Constraint::Fill(1), Constraint::Length(13)]).areas(body);
            draw_methods(frame, methods, state, true);
            draw_method(frame, one, state);
        }
        Tab::Processes => draw_processes(frame, body, state),
    }
    draw_legend(frame, legend, state);
    // What was lost in red, by itself: the other counters are no fault.
    let mut spans = vec![Span::styled(" kernel:", dim())];
    if !state.kernel.iter().any(|(_, lost)| *lost) {
        spans.push(Span::styled(" nothing lost ", dim()));
    }
    for (field, lost) in &state.kernel {
        spans.push(if *lost {
            Span::styled(format!(" {field} (!) "), Style::new().fg(Color::Red))
        } else {
            Span::styled(format!(" {field} "), dim())
        });
    }
    spans.push(Span::styled(format!("  requests: {}", state.counts), dim()));
    frame.render_widget(Paragraph::new(Line::from(spans)), status);
}

fn draw_tabs(frame: &mut Frame, area: Rect, state: &State) {
    let on = Style::new()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let mut spans = vec![Span::raw(" ")];
    for (tab, name) in TABS {
        spans.push(Span::styled(
            format!(" {name} "),
            if tab == state.tab { on } else { dim() },
        ));
        spans.push(Span::raw(" "));
    }
    spans.push(Span::styled("     the tables are of: ", dim()));
    for (whole, name) in [
        (false, format!("last {}s", state.window_s)),
        (true, "the run so far".to_string()),
    ] {
        spans.push(Span::styled(
            format!(" {name} "),
            if whole == state.whole_run { on } else { dim() },
        ));
        spans.push(Span::raw(" "));
    }
    spans.push(Span::styled("(w)", dim()));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_head(frame: &mut Frame, area: Rect, state: &State) {
    let [info, rate, tail] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Percentage(28),
        Constraint::Percentage(28),
    ])
    .areas(area);
    let up = state.began.elapsed().as_secs();
    let processes = state.traced.max(state.processes.len());
    let mut first = vec![
        Span::raw(format!(
            "{processes} process{}",
            if processes == 1 { "" } else { "es" }
        )),
        Span::styled("  ·  slow ≥ ", dim()),
        Span::raw(fmt_ns(state.slow_ns)),
        Span::styled("  ·  up ", dim()),
        Span::raw(format!(
            "{:02}:{:02}:{:02}",
            up / 3600,
            up / 60 % 60,
            up % 60
        )),
    ];
    if state.paused {
        first.push(Span::styled(
            format!("   PAUSED ({} requests passed)", state.passed),
            Style::new().fg(Color::Black).bg(Color::Yellow),
        ));
    }
    let view = state.view();
    let second = if state.summed {
        let latency = &view.latency;
        Line::from(vec![
            Span::styled(format!("{:.0}", view.per_s()), bold()),
            Span::styled(" req/s   p50 ", dim()),
            Span::styled(fmt_us(latency.p50_us), bold()),
            Span::styled("   p99 ", dim()),
            Span::styled(fmt_opt(latency.p99_us, fmt_us), bold()),
            Span::styled("   max ", dim()),
            Span::styled(
                format!(
                    "{}{}",
                    if latency.in_overflow { ">" } else { "" },
                    fmt_us(latency.max_us)
                ),
                bold(),
            ),
        ])
    } else {
        Line::from(Span::styled(
            format!("the first {}s are being summed up...", state.window_s),
            dim(),
        ))
    };
    let third = Line::from(vec![
        Span::styled("slow requests ", dim()),
        Span::styled(
            state.slow.max(state.ended.len() as u64).to_string(),
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        ),
        // Here, not beside the figures it is about: there it would not
        // fit a narrow terminal.
        Span::styled(format!("   ·   tables: {}", state.scope()), dim()),
    ]);
    frame.render_widget(
        Paragraph::new(vec![Line::from(first), second, third]).block(panel("blame", false)),
        info,
    );
    // The graphs are of the windows, one figure each, whatever the tables
    // are of.
    for (area, name, history, colour) in [
        (rate, "requests/s", &state.history_per_s, Color::Green),
        (tail, "slowest", &state.history_slowest_us, Color::Yellow),
    ] {
        let last = match history.back() {
            None => "-".to_string(),
            Some(value) if name == "slowest" => fmt_us(*value),
            Some(value) => value.to_string(),
        };
        let title = format!("{name}  {last}");
        let room = usize::from(area.width.saturating_sub(2));
        let data: Vec<u64> = history
            .iter()
            .skip(history.len().saturating_sub(room))
            .copied()
            .collect();
        frame.render_widget(
            Sparkline::default()
                .block(panel(&title, false))
                .data(&data)
                .style(Style::new().fg(colour)),
            area,
        );
    }
}

fn draw_methods(frame: &mut Frame, area: Rect, state: &State, focused: bool) {
    let view = state.view();
    let title = format!("methods, slowest first ({})", state.scope());
    let block = panel(&title, focused);
    if view.methods.is_empty() {
        let text = if state.summed {
            "no requests"
        } else {
            "waiting for the first window..."
        };
        frame.render_widget(Paragraph::new(Span::styled(text, dim())).block(block), area);
        return;
    }
    let bar_width = usize::from((area.width / 4).clamp(12, 40));
    let service_width = view
        .methods
        .iter()
        .map(|row| row.service.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(7, 20) as u16;
    let rows = view.methods.iter().map(|row| {
        let stats = &row.stats;
        let latency = stats.latency();
        let errors = stats.errors + stats.reset_client + stats.reset_server;
        Row::new(vec![
            Cell::from(row.service.clone()),
            Cell::from(row.method.clone()),
            right(format!("{:.1}", stats.calls as f64 / view.secs)),
            Cell::from(
                Line::from(Span::styled(
                    errors.to_string(),
                    if errors > 0 {
                        Style::new().fg(Color::Red)
                    } else {
                        dim()
                    },
                ))
                .right_aligned(),
            ),
            right(fmt_us(latency.p50_us)),
            right(fmt_opt(latency.p99_us, fmt_us)),
            right(fmt_ns(stats.max_ns)),
            Cell::from(bar(&row.parts, bar_width)),
            Cell::from(mostly(&row.parts)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(service_width),
            Constraint::Fill(1),
            Constraint::Length(8),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(bar_width as u16),
            Constraint::Length(14),
        ],
    )
    .header(
        Row::new(vec![
            Cell::from("service"),
            Cell::from("method"),
            right("req/s"),
            right("err"),
            right("p50"),
            right("p99"),
            right("max"),
            Cell::from("where the time went"),
            Cell::from("mostly"),
        ])
        .style(dim()),
    )
    .column_spacing(2)
    .block(block)
    .row_highlight_style(if focused { selected() } else { Style::new() });
    let mut at = TableState::default().with_selected(Some(state.method_at));
    frame.render_stateful_widget(table, area, &mut at);
}

/// The selected method in full: the figures the text output has in its
/// table by method, and those only the JSON records have.
fn draw_method(frame: &mut Frame, area: Rect, state: &State) {
    let view = state.view();
    let Some(row) = view.methods.get(state.method_at) else {
        frame.render_widget(panel("the selected method", false), area);
        return;
    };
    let stats = &row.stats;
    let latency = stats.latency();
    // Per request whose handler was followed, as in the text output.
    let mean = |sum: u64| match stats.timed {
        0 => "-".to_string(),
        timed => fmt_ns(sum / timed),
    };
    let width = usize::from(area.width.saturating_sub(4));
    let mut lines = vec![
        Line::from(vec![
            Span::styled(row.service.clone(), dim()),
            Span::raw("  "),
            Span::styled(row.method.clone(), bold()),
        ]),
        pairs(
            "",
            &[
                ("calls", stats.calls.to_string()),
                ("a second", format!("{:.1}", stats.calls as f64 / view.secs)),
                ("ok", stats.ok.to_string()),
                ("errors", stats.errors.to_string()),
                ("status not known", stats.status_unknown.to_string()),
                ("reset by client", stats.reset_client.to_string()),
                ("reset by server", stats.reset_server.to_string()),
                ("without a trace id", stats.no_trace.to_string()),
            ],
        ),
        pairs(
            "latency  ",
            &[
                ("p50", fmt_us(latency.p50_us)),
                ("p99", fmt_opt(latency.p99_us, fmt_us)),
                ("p99.9", fmt_opt(latency.p999_us, fmt_us)),
                ("max", fmt_ns(stats.max_ns)),
            ],
        ),
        bar(&row.parts, width),
        pairs(
            &format!(
                "a request ({} of {} had their handler followed)  ",
                stats.timed, stats.calls
            ),
            &[],
        ),
        pairs(
            "  on a thread  ",
            &[
                ("on_cpu", mean(stats.cpu_ns)),
                ("interrupts", mean(stats.irq_ns)),
                ("runq", mean(stats.runq_ns)),
                ("disk", mean(stats.disk_ns)),
                ("fileservice", mean(stats.file_service_ns)),
                ("memory", mean(stats.memory_ns)),
                ("downstream", mean(stats.downstream_ns)),
                ("client", mean(stats.client_ns)),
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
    lines.push(pairs("  off its thread  ", &off));
    if stats.spawned > 0 {
        lines.push(pairs(
            "  what it spawned  ",
            &[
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
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(panel("the selected method", false)),
        area,
    );
}

/// The services, what the processes waited for a CPU, and what was found
/// out about each process.
fn draw_processes(frame: &mut Frame, area: Rect, state: &State) {
    let view = state.view();
    let waited: Vec<(&u32, &ProcCpu)> = {
        let mut rows: Vec<_> = view.cpu.iter().filter(|(_, p)| p.any()).collect();
        rows.sort_by_key(|(pid, p)| (std::cmp::Reverse(p.total_ns()), **pid));
        rows
    };
    let rows_of = |n: usize| Constraint::Length((n.clamp(1, 8) + 3) as u16);
    let [services, cpu, about] = Layout::vertical([
        rows_of(view.services.len()),
        rows_of(waited.len()),
        Constraint::Fill(1),
    ])
    .areas(area);

    let title = format!("services ({})", state.scope());
    let table = Table::new(
        view.services.iter().map(|(name, latency)| {
            Row::new(vec![
                Cell::from(name.clone()),
                right(latency.samples.to_string()),
                right(format!("{:.1}", latency.samples as f64 / view.secs)),
                right(fmt_us(latency.p50_us)),
                right(fmt_opt(latency.p99_us, fmt_us)),
                right(fmt_opt(latency.p999_us, fmt_us)),
                right(format!(
                    "{}{}",
                    if latency.in_overflow { ">" } else { "" },
                    fmt_us(latency.max_us)
                )),
            ])
        }),
        [
            Constraint::Fill(1),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(vec![
            Cell::from("service"),
            right("requests"),
            right("req/s"),
            right("p50"),
            right("p99"),
            right("p99.9"),
            right("max"),
        ])
        .style(dim()),
    )
    .column_spacing(2)
    .block(panel(&title, false));
    frame.render_widget(table, services);

    // Per second of the time the view covers, as in the text output.
    let rate = |ns: u64| {
        let per_s = u128::from(ns) * 1_000_000_000 / u128::from(view.over_ns.max(1));
        format!(
            "{}/s",
            fmt_us(u64::try_from(per_s / 1000).unwrap_or(u64::MAX))
        )
    };
    let title = format!(
        "waiting for a cpu, by what the cpu did meanwhile ({})",
        state.scope()
    );
    let table = Table::new(
        waited.iter().map(|(pid, p)| {
            // Not known by thread on this kernel: the group's throttled
            // time, if there was any, marked as such.
            let limit = match (p.runq_cpu_limit_ns, p.cgroup_throttled_ns) {
                (Some(ns), _) => rate(ns),
                (None, Some(ns)) if ns > 0 => format!("~{}", rate(ns)),
                (None, _) => "-".to_string(),
            };
            let limited = p.runq_cpu_limit_ns.or(p.cgroup_throttled_ns).unwrap_or(0) > 0;
            Row::new(vec![
                Cell::from(pid.to_string()),
                right(rate(p.runq_own_ns)),
                Cell::from(
                    Line::from(Span::styled(
                        limit,
                        if limited {
                            Style::new().fg(Color::Red)
                        } else {
                            Style::new()
                        },
                    ))
                    .right_aligned(),
                ),
                right(rate(p.runq_others_ns)),
                right(rate(p.runq_cpu_idle_ns)),
                right(rate(p.steal_ns)),
            ])
        }),
        [
            Constraint::Fill(1),
            Constraint::Length(20),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(12),
            Constraint::Length(18),
        ],
    )
    .header(
        Row::new(vec![
            Cell::from("pid"),
            right("own threads had it"),
            right("cpu limit"),
            right("others"),
            right("cpu idle"),
            right("steal (its cpus)"),
        ])
        .style(dim()),
    )
    .column_spacing(2)
    .block(panel(&title, false));
    frame.render_widget(table, cpu);

    let mut lines = Vec::new();
    for (pid, process) in &state.processes {
        lines.push(Line::from(vec![
            Span::styled(format!("pid {pid}"), bold()),
            Span::styled("  attributed by ", dim()),
            Span::raw(process.units),
        ]));
        for note in &process.notes {
            lines.push(Line::from(format!("  {note}")));
        }
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "nothing found out about a process yet",
            dim(),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0))
            .block(panel("the processes", false)),
        about,
    );
}

fn draw_ended(frame: &mut Frame, area: Rect, state: &State) {
    let focused = state.focus == Focus::Requests;
    let title = format!("slow requests, newest first ({} kept)", state.ended.len());
    let block = panel(&title, focused);
    if state.ended.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                format!("none took {} or more yet", fmt_ns(state.slow_ns)),
                dim(),
            ))
            .block(block),
            area,
        );
        return;
    }
    let bar_width = usize::from((area.width / 5).clamp(8, 20));
    let rows = state.ended.iter().map(|one| {
        Row::new(vec![
            Cell::from(Span::styled(one.time.clone(), dim())),
            Cell::from(Line::from(fmt_ns(one.latency_ns)).right_aligned()),
            Cell::from(Span::styled(
                one.status.clone(),
                if one.failed {
                    Style::new().fg(Color::Red)
                } else {
                    Style::new()
                },
            )),
            Cell::from(one.what.clone()),
            Cell::from(bar(&one.parts, bar_width)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Length(5),
            Constraint::Fill(1),
            Constraint::Length(bar_width as u16),
        ],
    )
    .column_spacing(1)
    .block(block)
    .highlight_symbol("▸")
    .row_highlight_style(selected());
    let mut at = TableState::default().with_selected(Some(state.ended_at));
    frame.render_stateful_widget(table, area, &mut at);
}

fn draw_detail(frame: &mut Frame, area: Rect, state: &State) {
    let block = panel(
        if state.zoom {
            "the selected request (enter: back)"
        } else {
            "the selected request (enter: larger)"
        },
        state.zoom,
    );
    let Some(one) = state.ended.get(state.ended_at) else {
        frame.render_widget(block, area);
        return;
    };
    let width = usize::from(area.width.saturating_sub(4));
    let total: u64 = one.parts.iter().sum();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(fmt_ns(one.latency_ns), bold()),
            Span::raw("  "),
            Span::styled(
                one.status.clone(),
                if one.failed {
                    Style::new().fg(Color::Red)
                } else {
                    Style::new()
                },
            ),
            Span::raw("  "),
            Span::styled(one.what.clone(), bold()),
        ]),
        bar(&one.parts, width),
    ];
    // The parts of the bar, largest first, with their time.
    let mut by_size: Vec<(usize, u64)> = one
        .parts
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, ns)| *ns > 0)
        .collect();
    by_size.sort_by(|a, b| b.1.cmp(&a.1));
    let mut shares = Vec::new();
    for (kind, ns) in by_size {
        shares.push(Span::styled("█ ", Style::new().fg(KINDS[kind].1)));
        shares.push(Span::raw(format!(
            "{} {} ({}%)   ",
            KINDS[kind].0,
            fmt_ns(ns),
            ns * 100 / total.max(1)
        )));
    }
    lines.push(Line::from(shares));
    lines.push(Line::default());
    for (i, text) in one.detail.lines().enumerate() {
        let text = text.trim_start();
        // The first line says again what the head of the panel does; the
        // places a request waited at stand out from its figures.
        let style = if i == 0 {
            dim()
        } else if text.starts_with("waited") || text.starts_with("woken") {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new()
        };
        lines.push(Line::from(Span::styled(text.to_string(), style)));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0))
            .block(block),
        area,
    );
}

fn draw_legend(frame: &mut Frame, area: Rect, state: &State) {
    let keys = match state.tab {
        Tab::Overview if state.zoom => "↑↓ scroll  enter back  p pause  q quit ",
        Tab::Overview => "←→ tab  tab panel  ↑↓ select  enter larger  p pause  q quit ",
        Tab::Methods => "←→ tab  ↑↓ select  p pause  q quit ",
        Tab::Processes => "←→ tab  ↑↓ scroll  p pause  q quit ",
    };
    // What fits is shown whole: the kinds with room between them, or
    // closer; then the keys by name only, so they do not cover a kind.
    let names: usize = KINDS.iter().map(|(name, _)| name.len()).sum();
    let (wide, close) = (names + 4 * KINDS.len() + 1, names + 2 * KINDS.len() + 1);
    let room = |keys: &str| usize::from(area.width).saturating_sub(keys.chars().count());
    let keys = if room(keys) >= close {
        keys
    } else {
        "←→ tab ↑↓ enter p q "
    };
    let roomy = room(keys) >= wide;
    let [left, right] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(keys.chars().count() as u16),
    ])
    .areas(area);
    let mut spans = vec![Span::raw(" ")];
    for (name, colour) in KINDS {
        spans.push(Span::styled(
            if roomy { "█ " } else { "█" },
            Style::new().fg(colour),
        ));
        spans.push(Span::styled(
            format!("{name}{}", if roomy { "  " } else { " " }),
            dim(),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), left);
    frame.render_widget(Paragraph::new(Span::styled(keys, bold())), right);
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
        let screen = Arc::new(Mutex::new(Screen {
            state: State::new(config),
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
        screen.state.traced = start.traced;
        screen.draw();
    }

    fn process(&mut self, note: &ProcessNote) {
        let mut screen = lock(&self.screen);
        let process = screen.state.processes.entry(note.pid).or_default();
        process.units = note.units;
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
        // The run is over: the screen goes, and what it summed up to is
        // left in the terminal as the lines of the text output.
        self.leave();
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

    fn widths(line: &Line<'_>) -> Vec<usize> {
        line.spans
            .iter()
            .map(|span| span.content.chars().count())
            .collect()
    }

    #[test]
    fn a_bar_is_as_wide_as_asked_and_each_kind_has_its_share() {
        let mut parts = Parts::default();
        parts[CPU] = 250;
        parts[DISK] = 750;
        assert_eq!(widths(&bar(&parts, 20)), [5, 15]);
        // Shares that are no whole cells: the cells still add up.
        parts[OTHER] = 1;
        assert_eq!(widths(&bar(&parts, 7)).iter().sum::<usize>(), 7);
        assert_eq!(widths(&bar(&Parts::default(), 7)), [7]);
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

    #[test]
    fn the_parts_of_a_request_add_up_to_its_time() {
        let event = crate::test_event::event("GET /orders HTTP/1.1");
        let parts = parts_of_request(&event);
        assert_eq!(parts.iter().sum::<u64>(), event.latency_ns());
        assert_eq!(parts[NETWORK], 380_000_000);
        assert_eq!(parts[CPU], 3_000_000);
    }

    #[test]
    fn a_selected_request_stays_selected_as_newer_ones_arrive() {
        let config = Config {
            wall_offset: 0,
            rows: 20,
            wait_places: false,
        };
        let mut state = State::new(config);
        let event = crate::test_event::event("GET /orders HTTP/1.1");
        let request = Request {
            event: &event,
            what: None,
            waited: &[],
            service: "shop",
        };
        state.add(&request);
        state.add(&request);
        assert_eq!(state.ended_at, 0, "the newest is followed");
        state.key(KeyCode::Down, false);
        state.add(&request);
        assert_eq!(state.ended_at, 2);
        state.key(KeyCode::Char('p'), false);
        state.add(&request);
        assert_eq!((state.ended.len(), state.passed), (3, 1));
    }
}
