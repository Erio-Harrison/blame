//! The default output: lines for a person. Each slow request as it ends
//! (`render_request`), and tables by service, by method and by process
//! every window and at the end.

use std::io::Write as _;

use crate::wire::{
    PARKED, REQ_F_ENDED_BY_CLOSE, REQ_F_HANDLER_TIMED, REQ_F_HTTP2, REQ_F_LINE_TRUNCATED,
    REQ_F_RESET_CLIENT, REQ_F_RESET_SERVER, RequestEvent, UNIT_GOROUTINE, UNIT_TOKIO_TASK,
};

use super::{Config, Out, Output, Request, RunEnd, Start, Summary};
use crate::{
    clock::format_wall_clock,
    hist::{fmt_opt, fmt_us},
    identity::UNATTRIBUTED,
    methods::{self, OffThread, Row},
    places, proc_cpu,
    process::ProcessNote,
    proto::h2meta::Meta,
    stats::human_bytes,
    summary::{kernel_line, render_services, request_line},
};

pub struct Text {
    config: Config,
    out: Out,
}

impl Text {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            out: super::out(),
        }
    }
}

impl Output for Text {
    fn start(&mut self, start: &Start) {
        let _ = writeln!(
            self.out,
            "blame: attached (requests >= {}, {} traced at start, tables {})",
            fmt_ns(start.slow_ns),
            if start.traced_by_pid {
                format!("{} listed processes", start.traced)
            } else {
                format!("{} listening processes", start.traced)
            },
            human_bytes(start.table_bytes),
        );
        let _ = self.out.flush();
    }

    /// A process with nothing to say of it is not mentioned.
    fn process(&mut self, note: &ProcessNote) {
        if let Some(text) = &note.note {
            let _ = writeln!(self.out, "blame: pid {}: {text}", note.pid);
            let _ = self.out.flush();
        }
    }

    fn request(&mut self, request: &Request<'_>) {
        let event = request.event;
        let _ = write!(
            self.out,
            "{}{}{}{}",
            render_request(
                event,
                request.what,
                request.service,
                self.config.wall_offset
            ),
            response_line(event),
            in_flight_line(event, request.open),
            places::render(
                request.waited,
                event.waited_elsewhere_ns,
                event.waited_to_run_ns
            ),
        );
    }

    fn flush(&mut self) {
        let _ = self.out.flush();
    }

    fn summary(&mut self, summary: &Summary<'_>, end: Option<&RunEnd>) {
        let rows = self.config.rows;
        let out = &mut self.out;
        let _ = match summary.window_s {
            Some(secs) => writeln!(
                out,
                "--- slow (window {}) ---",
                window_text(secs, summary.over_ns)
            ),
            None => writeln!(out, "\n--- slow (final) ---"),
        };
        let _ = write!(out, "{}", render_services(&super::services(summary), rows));
        let _ = write!(
            out,
            "{}",
            methods::render(&by_method(summary.methods), rows)
        );
        let _ = write!(
            out,
            "{}",
            proc_cpu::render(summary.cpu, summary.over_ns, rows)
        );
        if end.is_some() {
            let _ = writeln!(out, "  {}", request_line(summary.counters, summary.slow));
        }
        let _ = writeln!(out, "  {}", kernel_line(summary.counters));
        if let Some(end) = end {
            if end.rejected > 0 {
                let _ = writeln!(out, "  agent   rejected_records={} (!)", end.rejected);
            }
            let _ = write!(out, "{}", end.bpf_cost);
            let _ = writeln!(
                out,
                "  self    cpu={:.2}%  rss={}",
                end.cpu_percent,
                human_bytes(end.rss_bytes)
            );
        }
        let _ = out.flush();
    }
}

/// The length of a window: the one asked for, or how long it was when that
/// is not it: longer, the agent was held up, and the figures are of all
/// that time; shorter, it is the last, which the end of the run cut.
fn window_text(secs: u64, over_ns: u64) -> String {
    let asked_ns = secs * 1_000_000_000;
    if over_ns.abs_diff(asked_ns) * 20 <= asked_ns {
        format!("{secs}s")
    } else if over_ns < asked_ns {
        format!("{:.1}s, the last: the run ended", over_ns as f64 / 1e9)
    } else {
        format!(
            "{:.1}s, not {secs}s: blame was held up",
            over_ns as f64 / 1e9
        )
    }
}

/// The rows by method with a service that is not known shown as `-`, in
/// the order they then have.
fn by_method(rows: &[Row]) -> Vec<Row> {
    let mut rows: Vec<Row> = rows
        .iter()
        .cloned()
        .map(|row| Row {
            service: if row.service == UNATTRIBUTED {
                "-".to_string()
            } else {
                row.service
            },
            ..row
        })
        .collect();
    methods::sort(&mut rows);
    rows
}

pub fn fmt_ns(ns: u64) -> String {
    fmt_us(ns / 1000)
}

/// Where a request's time went, derived from its event.
struct Breakdown {
    latency_ns: u64,
    blocked_ns: u64,
    /// Time of the request during which no thread was attributed to it:
    /// queued inside the server, or waiting while its thread served others.
    off_thread_ns: u64,
    /// From the socket becoming readable to the first read; `None` when the
    /// arrival was not seen (e.g. data that came before the connection was
    /// accepted).
    queued_ns: Option<u64>,
    /// Share of the attributed thread time by how it was attributed.
    observed_pct: Option<u64>,
}

fn breakdown(event: &RequestEvent) -> Breakdown {
    let latency_ns = event.latency_ns();
    let blocked_ns = event.blocked_down_ns
        + event.blocked_client_ns
        + event.blocked_io_ns
        + event.blocked_mem_ns
        + event.blocked_fsvc_ns
        + event.blocked_other_ns;
    let thread_ns = event.cpu_ns + event.irq_ns + event.runq_ns + blocked_ns;
    let attributed = event.observed_ns + event.retro_ns;
    Breakdown {
        latency_ns,
        blocked_ns,
        off_thread_ns: latency_ns.saturating_sub(thread_ns),
        queued_ns: (event.ready_boot_ns != 0 && event.ready_boot_ns <= event.hdr.ts_boot_ns)
            .then(|| event.hdr.ts_boot_ns - event.ready_boot_ns),
        observed_pct: (attributed > 0)
            .then(|| (event.observed_ns * 100 + attributed / 2) / attributed),
    }
}

pub(super) fn line_text(event: &RequestEvent) -> String {
    let mut text: String = String::from_utf8_lossy(event.line_bytes())
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if event.flags & REQ_F_LINE_TRUNCATED != 0 {
        text.push_str("...");
    }
    if text.is_empty() {
        text.push('-');
    }
    text
}

/// A request for a person: what and how slow, then where the time went.
pub fn render_request(
    event: &RequestEvent,
    what: Option<&Meta>,
    label: &str,
    wall_offset: i128,
) -> String {
    let b = breakdown(event);
    let label = if label == UNATTRIBUTED { "-" } else { label };
    let status = match event.status {
        0 => "-".to_string(),
        code => code.to_string(),
    };
    let closed = if event.flags & REQ_F_ENDED_BY_CLOSE != 0 {
        "  (ended by close)"
    } else {
        ""
    };
    if event.flags & REQ_F_HTTP2 != 0 {
        return render_stream(event, what, &b, label, wall_offset);
    }
    let unit = match event.first_unit.kind {
        UNIT_GOROUTINE => format!(" goroutine={}", event.first_unit.id),
        UNIT_TOKIO_TASK => format!(" task={}", event.first_unit.id),
        _ => String::new(),
    };
    let trace = event
        .http1_trace()
        .map(|id| format!("  trace={}", String::from_utf8_lossy(&id)))
        .unwrap_or_default();
    let mut out = format!(
        "  {}  {}  {status}  {}  {label}  pid={}{unit}{closed}{trace}\n",
        format_wall_clock(event.hdr.ts_boot_ns, wall_offset),
        fmt_ns(b.latency_ns),
        line_text(event),
        event.hdr.pid,
    );
    out += &format!(
        "      on_cpu={} interrupts={} runq={} blocked={} (downstream={} client={} disk={} fileservice={} memory={} other={}) off_thread={} queued={}\n",
        cpu_text(event.cpu_ns, event.reclaim_ns),
        fmt_ns(event.irq_ns),
        fmt_ns(event.runq_ns),
        fmt_ns(b.blocked_ns),
        fmt_ns(event.blocked_down_ns),
        fmt_ns(event.blocked_client_ns),
        fmt_ns(event.blocked_io_ns),
        fsvc_text(event.blocked_fsvc_ns, event.blocked_fsvc_lock_ns),
        fmt_ns(event.blocked_mem_ns),
        fmt_ns(event.blocked_other_ns),
        fmt_ns(b.off_thread_ns),
        fmt_opt(b.queued_ns, fmt_ns),
    );
    out += &parked_line(event, b.off_thread_ns);
    out += &helpers_line(event);
    let attribution = match b.observed_pct {
        Some(pct) => format!("attributed observed={pct}% at_response={}%", 100 - pct),
        None => "attributed -".to_string(),
    };
    if event.down_calls > 0 {
        out += &format!(
            "      downstream calls={} wait={} (first_byte={} transfer={} unread={})  {attribution}\n",
            event.down_calls,
            fmt_ns(event.down_wait_ns),
            fmt_ns(event.down_service_ns),
            fmt_ns(event.down_transfer_ns),
            fmt_ns(
                event
                    .down_wait_ns
                    .saturating_sub(event.down_service_ns + event.down_transfer_ns)
            ),
        );
    } else {
        out += &format!("      {attribution}\n");
    }
    out
}

/// When the response was written, since the request's start, for one written
/// in more than one go (a stream) or not over yet: its first byte, the first
/// byte of its body, the last write so far.
fn response_line(event: &RequestEvent) -> String {
    let since = |at: u64| at.saturating_sub(event.hdr.ts_boot_ns);
    if event.resp_ns == 0 || (event.resp_last_ns == event.resp_ns && !event.in_flight()) {
        return String::new();
    }
    let body = match event.resp_body_ns {
        0 => "-".to_string(),
        at => fmt_ns(since(at)),
    };
    let gap = match event.resp_gap_ns {
        0 => String::new(),
        ns => format!(
            " longest_gap={} (from {})",
            fmt_ns(ns),
            fmt_ns(since(event.resp_gap_at_ns))
        ),
    };
    format!(
        "      response first_byte={} first_body_byte={body} last_write={}{gap}\n",
        fmt_ns(since(event.resp_ns)),
        fmt_ns(since(event.resp_last_ns)),
    )
}

/// For a request that has not ended: that it has not, and what its own
/// goroutine or task is in the middle of, where that is known.
fn in_flight_line(event: &RequestEvent, at: Option<&places::Waited>) -> String {
    if !event.in_flight() {
        return String::new();
    }
    let Some((open, ns)) = event.open() else {
        return "      in flight\n".to_string();
    };
    let why = event
        .open_why()
        .map(|why| format!(" ({why})"))
        .unwrap_or_default();
    let at = at
        .map(|at| format!(" at {}", places::where_text(at)))
        .unwrap_or_default();
    format!(
        "      in flight: {}{why} for {}{at}\n",
        open.name(),
        fmt_ns(ns)
    )
}

/// Go, following why goroutines park: where the request's goroutine was
/// while on no thread. What is left of off_thread is time no probe saw
/// (before the goroutine was bound to the request, or on the way to
/// parking).
fn parked_line(event: &RequestEvent, off_thread_ns: u64) -> String {
    let parked = event.parked();
    let seen: u64 = parked.iter().sum();
    let timed = event.flags & REQ_F_HANDLER_TIMED != 0;
    if seen == 0 && !timed {
        return String::new();
    }
    let mut parts = Vec::new();
    let split = OffThread::of(event, off_thread_ns);
    // Before the handler first ran, after it last left its thread.
    if timed {
        parts.push(format!(
            "before_handler={}",
            fmt_ns(split.before_handler_ns)
        ));
        parts.push(format!("after_handler={}", fmt_ns(split.after_handler_ns)));
    }
    // Why the handler was off its thread in between. The last two are tokio's alone: shown when there is any.
    if seen > 0 {
        parts.extend(
            PARKED
                .iter()
                .zip(parked)
                .enumerate()
                .filter(|&(i, (_, ns))| i < 7 || ns > 0)
                .map(|(_, (name, ns))| format!("{name}={}", fmt_ns(ns))),
        );
    }
    // The parts add up to off_thread.
    parts.push(format!("not_seen={}", fmt_ns(split.not_seen_ns)));
    format!("      off_thread: {}\n", parts.join(" "))
}

/// The goroutines and tasks a request spawned, if any: their
/// time, which is not part of the breakdown above it. They run side by side
/// with the handler and with each other, so it can add up to more than the
/// latency; it is not a share of it.
fn helpers_line(event: &RequestEvent) -> String {
    if event.helpers == 0 {
        return String::new();
    }
    let blocked = event.helper_down_ns
        + event.helper_client_ns
        + event.helper_io_ns
        + event.helper_mem_ns
        + event.helper_fsvc_ns
        + event.helper_other_ns;
    format!(
        "      spawned={} their on_cpu={} interrupts={} runq={} blocked={} (downstream={} disk={} fileservice={} memory={} other={})\n",
        event.helpers,
        cpu_text(event.helper_cpu_ns, event.helper_reclaim_ns),
        fmt_ns(event.helper_irq_ns),
        fmt_ns(event.helper_runq_ns),
        fmt_ns(blocked),
        fmt_ns(event.helper_down_ns),
        fmt_ns(event.helper_io_ns),
        fsvc_text(event.helper_fsvc_ns, event.helper_fsvc_lock_ns),
        fmt_ns(event.helper_mem_ns),
        fmt_ns(event.helper_other_ns + event.helper_client_ns),
    )
}

/// A file-service wait, and of it the part spent waiting for a lock that
/// another thread held (mostly another request writing or flushing the same
/// file), when there was any: `76ms(lock=72ms)`.
/// Time on a CPU, with how much of it the kernel spent reclaiming memory
/// for the thread, when it did.
fn cpu_text(total_ns: u64, reclaim_ns: u64) -> String {
    if reclaim_ns == 0 {
        fmt_ns(total_ns)
    } else {
        format!("{}(reclaim={})", fmt_ns(total_ns), fmt_ns(reclaim_ns))
    }
}

fn fsvc_text(total_ns: u64, lock_ns: u64) -> String {
    if lock_ns == 0 {
        fmt_ns(total_ns)
    } else {
        format!("{}(lock={})", fmt_ns(total_ns), fmt_ns(lock_ns))
    }
}

/// Text from the wire, safe to print on one line.
pub(super) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || c == ' ' || c == '"' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// What an HTTP/2 request is, on one line: `GET /path` when it is known
/// not to be gRPC, else its path.
pub(super) fn stream_name(meta: &Meta) -> Option<String> {
    let path = printable(meta.path.as_deref()?);
    Some(match meta.verb() {
        Some(verb) => format!("{} {path}", printable(verb)),
        None => path,
    })
}

/// An HTTP/2 stream for a person.
///
/// What it is comes from its header blocks, when the connection's could be
/// decoded (`what`); otherwise it is shown by connection and stream number.
/// Where its time went is known only when the runtime's adapter found the
/// goroutine or task that served it: the unit that reads the connection
/// serves many streams at once and none in particular.
fn render_stream(
    event: &RequestEvent,
    what: Option<&Meta>,
    b: &Breakdown,
    label: &str,
    wall_offset: i128,
) -> String {
    let name = match what.and_then(stream_name) {
        Some(name) => name,
        None => format!("HTTP/2 stream {} on :{}", event.stream_id, event.lport),
    };
    let reset = event.flags & (REQ_F_RESET_CLIENT | REQ_F_RESET_SERVER) != 0;
    let http_status = what.and_then(|meta| meta.http_status).filter(|_| !reset);
    // A request known not to be gRPC is laid out as an HTTP/1 one is, its
    // status before it.
    let plain = what.is_some_and(|meta| meta.verb().is_some());
    let before = match (plain, http_status) {
        (false, _) => String::new(),
        (true, Some(status)) => format!("{status}  "),
        (true, None) => "-  ".to_string(),
    };
    let mut first = format!(
        "  {}  {}  {before}{name}",
        format_wall_clock(event.hdr.ts_boot_ns, wall_offset),
        fmt_ns(b.latency_ns),
    );
    // Reset instead of answered: there is no status, and the times below
    // are those up to the reset.
    if event.flags & REQ_F_RESET_CLIENT != 0 {
        first += "  reset by client";
    } else if event.flags & REQ_F_RESET_SERVER != 0 {
        first += "  reset by server";
    } else if let Some(status) = what.and_then(|meta| meta.grpc_status) {
        first += &format!("  grpc_status={status}");
    } else if let Some(status) = http_status.filter(|_| !plain) {
        // No gRPC status came: what was sent instead (a 503 from in front).
        first += &format!("  http_status={status}");
    }
    first += &format!("  {label}  pid={}", event.hdr.pid);
    let followed = event.timed();
    if followed {
        match event.first_unit.kind {
            UNIT_GOROUTINE => first += &format!(" goroutine={}", event.first_unit.id),
            UNIT_TOKIO_TASK => first += &format!(" task={}", event.first_unit.id),
            _ => {}
        }
    }
    if let Some(trace) = what.and_then(Meta::trace) {
        first += &format!("  trace={trace}");
    }
    let second = if followed {
        format!(
            "      on_cpu={} interrupts={} runq={} blocked={} (disk={} fileservice={} memory={} other={}) off_thread={} queued={}",
            cpu_text(event.cpu_ns, event.reclaim_ns),
            fmt_ns(event.irq_ns),
            fmt_ns(event.runq_ns),
            fmt_ns(b.blocked_ns),
            fmt_ns(event.blocked_io_ns),
            fsvc_text(event.blocked_fsvc_ns, event.blocked_fsvc_lock_ns),
            fmt_ns(event.blocked_mem_ns),
            fmt_ns(event.blocked_other_ns + event.blocked_down_ns + event.blocked_client_ns),
            fmt_ns(b.off_thread_ns),
            fmt_opt(b.queued_ns, fmt_ns),
        )
    } else {
        format!(
            "      queued={}  (its handler was not followed: no time breakdown)",
            fmt_opt(b.queued_ns, fmt_ns)
        )
    };
    let parked = if followed {
        parked_line(event, b.off_thread_ns)
    } else {
        String::new()
    };
    format!("{first}\n{second}\n{parked}{}", helpers_line(event))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_event::event;
    use crate::wire::REQ_F_TRACE;

    #[test]
    fn time_no_thread_was_attributed_is_what_is_left_of_the_latency() {
        let b = breakdown(&event("GET /a"));
        assert_eq!(b.latency_ns, 500_000_000);
        assert_eq!(b.blocked_ns, 396_000_000);
        assert_eq!(b.off_thread_ns, 100_000_000);
        assert_eq!(b.queued_ns, Some(15_000));
        assert_eq!(b.observed_pct, Some(75));
    }

    #[test]
    fn a_response_written_in_more_than_one_go_says_when() {
        let mut e = event("GET /a");
        assert_eq!(response_line(&e), "");
        let start = e.hdr.ts_boot_ns;
        // One write: it says nothing the request's end does not.
        e.resp_ns = start + 5_000_000;
        e.resp_body_ns = e.resp_ns;
        e.resp_last_ns = e.resp_ns;
        assert_eq!(response_line(&e), "");
        e.resp_body_ns = start + 700_000_000;
        e.resp_last_ns = start + 1_100_000_000;
        assert_eq!(
            response_line(&e),
            "      response first_byte=5.0ms first_body_byte=700.0ms last_write=1.1s\n"
        );
        e.resp_gap_ns = 695_000_000;
        e.resp_gap_at_ns = e.resp_ns;
        assert_eq!(
            response_line(&e),
            "      response first_byte=5.0ms first_body_byte=700.0ms last_write=1.1s longest_gap=695.0ms (from 5.0ms)\n"
        );
        e.resp_gap_ns = 0;
        // In flight with only its head out.
        e.resp_body_ns = 0;
        e.resp_last_ns = e.resp_ns;
        e.bits = crate::wire::REQ_B_IN_FLIGHT;
        assert_eq!(
            response_line(&e),
            "      response first_byte=5.0ms first_body_byte=- last_write=5.0ms\n"
        );
    }

    #[test]
    fn a_request_in_flight_says_what_it_is_in_the_middle_of() {
        let mut e = event("GET /a");
        assert_eq!(in_flight_line(&e, None), "");
        e.bits = crate::wire::REQ_B_IN_FLIGHT;
        assert_eq!(in_flight_line(&e, None), "      in flight\n");
        e.open = 4;
        e.open_why = 2;
        e.open_at.ns = 16_000_000;
        assert_eq!(
            in_flight_line(&e, None),
            format!("      in flight: off_thread ({}) for 16.0ms\n", PARKED[2])
        );
        e.open = 1;
        assert_eq!(
            in_flight_line(&e, None),
            "      in flight: running for 16.0ms\n"
        );
    }

    #[test]
    fn threads_working_in_parallel_do_not_make_the_remainder_negative() {
        let mut e = event("GET /a");
        e.cpu_ns = 900_000_000;
        assert_eq!(breakdown(&e).off_thread_ns, 0);
    }

    #[test]
    fn unknown_arrival_and_no_attributed_time_are_shown_as_unknown() {
        let mut e = event("GET /a");
        e.ready_boot_ns = 0;
        e.observed_ns = 0;
        e.retro_ns = 0;
        e.down_calls = 0;
        let b = breakdown(&e);
        assert_eq!((b.queued_ns, b.observed_pct), (None, None));
        let out = render_request(&e, None, "shop.service", 0);
        assert!(out.contains("queued=-"));
        assert!(out.contains("attributed -"));
        assert!(!out.contains("downstream calls"));
    }

    #[test]
    fn a_request_is_rendered_with_its_line_service_and_breakdown() {
        let out = render_request(&event("GET /api/orders"), None, "shop.service", 0);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("500.0ms  200  GET /api/orders  shop.service  pid=812"));
        assert!(lines[1].contains(
            "on_cpu=3.0ms interrupts=0us runq=1.0ms blocked=396.0ms (downstream=380.0ms client=0us disk=4.0ms fileservice=0us memory=2.0ms other=10.0ms) off_thread=100.0ms queued=15us"
        ));
        assert!(lines[2].contains(
            "downstream calls=2 wait=381.0ms (first_byte=380.5ms transfer=300us unread=200us)"
        ));
        assert!(lines[2].contains("attributed observed=75% at_response=25%"));
    }

    #[test]
    fn an_http2_stream_is_shown_without_what_is_not_known_about_it() {
        let mut e = event("");
        e.flags = REQ_F_HTTP2;
        e.stream_id = 41;
        e.status = 0;
        // No handler was found for it: no unit's time is its own.
        e.observed_ns = 0;
        e.retro_ns = 0;
        let out = render_request(&e, None, "shop.service", 0);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("500.0ms  HTTP/2 stream 41 on :8080  shop.service  pid=812"));
        assert!(lines[1].contains("queued=15us"));
        assert!(lines[1].contains("not followed"));
        assert!(!out.contains("on_cpu") && !out.contains("off_thread"));
    }

    #[test]
    fn a_grpc_call_is_shown_with_its_method_status_trace_and_breakdown() {
        let mut e = event("");
        e.flags = REQ_F_HTTP2;
        e.stream_id = 41;
        e.status = 0;
        e.first_unit.kind = UNIT_GOROUTINE;
        e.first_unit.id = 8841;
        let what = Meta {
            path: Some("/order.Orders/Create new".into()),
            trace: Some(*b"4bf92f3577b34da6a3ce929d0e0e4736"),
            grpc_status: Some(5),
            ..Meta::default()
        };
        let out = render_request(&e, Some(&what), "shop.service", 0);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        // A space in what came off the wire would break the line apart.
        assert!(lines[0].contains(
            "500.0ms  /order.Orders/Create?new  grpc_status=5  shop.service  pid=812 goroutine=8841  trace=4bf92f3577b34da6a3ce929d0e0e4736"
        ));
        assert!(lines[1].contains(
            "on_cpu=3.0ms interrupts=0us runq=1.0ms blocked=396.0ms (disk=4.0ms fileservice=0us memory=2.0ms other=390.0ms) off_thread=100.0ms queued=15us"
        ));
    }

    #[test]
    fn an_http2_request_that_is_not_grpc_is_shown_as_an_http1_one_is() {
        let mut e = event("");
        e.flags = REQ_F_HTTP2;
        e.stream_id = 41;
        e.status = 0;
        let mut what = Meta {
            path: Some("/order/7".into()),
            method: Some("GET".into()),
            grpc: Some(false),
            http_status: Some(404),
            ..Meta::default()
        };
        let first = |what: &Meta| {
            let out = render_request(&e, Some(what), "shop.service", 0);
            out.lines().next().unwrap().to_string()
        };
        assert!(first(&what).contains("500.0ms  404  GET /order/7  shop.service  pid=812"));
        what.http_status = None;
        assert!(first(&what).contains("500.0ms  -  GET /order/7  shop.service"));
        // May be gRPC: its path, and the status it was sent in place of one.
        what.grpc = None;
        what.http_status = Some(503);
        assert!(first(&what).contains("500.0ms  /order/7  http_status=503  shop.service"));
    }

    #[test]
    fn a_call_that_was_reset_says_by_whom_and_gives_no_status() {
        let mut e = event("");
        e.flags = REQ_F_HTTP2 | REQ_F_RESET_CLIENT;
        e.stream_id = 41;
        e.status = 0;
        let what = Meta {
            path: Some("/order.Orders/Create".into()),
            trace: None,
            // The stream's trailers never came; whatever is here is not shown.
            grpc_status: Some(0),
            ..Meta::default()
        };
        let out = render_request(&e, Some(&what), "shop.service", 0);
        assert!(
            out.lines()
                .next()
                .unwrap()
                .contains("500.0ms  /order.Orders/Create  reset by client  shop.service  pid=812")
        );
        assert!(!out.contains("grpc_status"));
        e.flags = REQ_F_HTTP2 | REQ_F_RESET_SERVER;
        assert!(render_request(&e, None, "shop.service", 0).contains("  reset by server  "));
    }

    #[test]
    fn truncated_lines_and_control_bytes_are_marked() {
        let mut e = event("GET /a\x01b");
        e.flags = REQ_F_LINE_TRUNCATED | REQ_F_ENDED_BY_CLOSE;
        e.status = 0;
        assert_eq!(line_text(&e), "GET /a?b...");
        let out = render_request(&e, None, UNATTRIBUTED, 0);
        assert!(
            out.lines()
                .next()
                .unwrap()
                .contains("  -  GET /a?b...  -  pid=812  (ended by close)")
        );
    }

    #[test]
    fn spawned_units_get_a_line_of_their_own_only_when_there_are_some() {
        let mut e = event("GET /api/orders");
        assert!(!render_request(&e, None, "shop.service", 0).contains("spawned="));
        e.helpers = 3;
        e.helper_cpu_ns = 12_000_000;
        e.helper_runq_ns = 1_000_000;
        e.helper_io_ns = 900_000_000;
        e.helper_other_ns = 2_000_000;
        e.helper_client_ns = 1_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4);
        // More than the latency (500 ms): the helpers ran side by side.
        assert!(lines[2].contains(
            "spawned=3 their on_cpu=12.0ms interrupts=0us runq=1.0ms blocked=903.0ms (downstream=0us disk=900.0ms fileservice=0us memory=0us other=3.0ms)"
        ));
    }

    #[test]
    fn time_waiting_for_a_file_service_is_shown_apart_from_the_disk() {
        let mut e = event("POST /orders");
        e.blocked_fsvc_ns = 90_000_000;
        e.helpers = 1;
        e.helper_fsvc_ns = 7_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        // Part of the blocked time, so not left over as off-thread.
        assert!(out.contains(
            "blocked=486.0ms (downstream=380.0ms client=0us disk=4.0ms fileservice=90.0ms memory=2.0ms other=10.0ms) off_thread=10.0ms"
        ));
        assert!(out.contains("(downstream=0us disk=0us fileservice=7.0ms memory=0us other=0us)"));
        // Of it, waiting for a lock: shown only when there was any.
        assert!(!out.contains("(lock="));
        e.blocked_fsvc_lock_ns = 72_000_000;
        e.helper_fsvc_lock_ns = 1_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        assert!(out.contains(" fileservice=90.0ms(lock=72.0ms) memory=2.0ms "));
        assert!(out.contains(" fileservice=7.0ms(lock=1.0ms) "));
    }

    #[test]
    fn cpu_time_spent_reclaiming_memory_is_shown_as_part_of_on_cpu() {
        let mut e = event("POST /orders");
        assert!(!render_request(&e, None, "shop.service", 0).contains("(reclaim="));
        e.reclaim_ns = 2_000_000;
        e.helpers = 1;
        e.helper_cpu_ns = 12_000_000;
        e.helper_reclaim_ns = 9_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        // Part of on_cpu: off_thread does not change.
        assert!(out.contains("on_cpu=3.0ms(reclaim=2.0ms) interrupts=0us "));
        assert!(out.contains("off_thread=100.0ms"));
        assert!(out.contains("their on_cpu=12.0ms(reclaim=9.0ms) "));
    }

    #[test]
    fn where_a_goroutine_was_off_its_thread_is_shown_when_seen() {
        let mut e = event("GET /api/orders");
        assert!(!render_request(&e, None, "shop.service", 0).contains("off_thread:"));
        // off_thread is 100 ms; 70 of it is accounted for.
        e.parked_ns = [5_000_000, 40_000_000, 20_000_000, 0, 5_000_000, 0, 0];
        let out = render_request(&e, None, "shop.service", 0);
        assert!(out.contains(
            "off_thread: runnable=5.0ms channel=40.0ms sync=20.0ms sleep=0us network=5.0ms gc=0us other=0us not_seen=30.0ms"
        ));
        // Before the handler first ran and after it last left: not part of
        // what was not seen.
        e.flags |= REQ_F_HANDLER_TIMED;
        e.before_handler_ns = 12_000_000;
        e.after_handler_ns = 3_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        assert!(out.contains(
            "off_thread: before_handler=12.0ms after_handler=3.0ms runnable=5.0ms channel=40.0ms sync=20.0ms sleep=0us network=5.0ms gc=0us other=0us not_seen=15.0ms"
        ));
    }

    #[test]
    fn what_woke_a_tokio_task_is_shown_only_when_there_is_any() {
        let mut e = event("GET /api/orders");
        e.parked_ns = [5_000_000, 0, 0, 0, 20_000_000, 0, 0];
        let go = render_request(&e, None, "shop.service", 0);
        assert!(!go.contains(" task=") && !go.contains(" blocking="));
        e.parked_task_ns = 30_000_000;
        e.parked_blocking_ns = 15_000_000;
        let out = render_request(&e, None, "shop.service", 0);
        assert!(out.contains(
            "off_thread: runnable=5.0ms channel=0us sync=0us sleep=0us network=20.0ms gc=0us other=0us task=30.0ms blocking=15.0ms not_seen=30.0ms"
        ));
    }

    #[test]
    fn the_time_outside_the_handler_is_shown_without_the_reasons_too() {
        let mut e = event("GET /api/orders");
        e.flags |= REQ_F_HANDLER_TIMED;
        e.before_handler_ns = 12_000_000;
        e.after_handler_ns = 0;
        let out = render_request(&e, None, "shop.service", 0);
        // The rest of the 100 ms off the thread: not seen why.
        assert!(out.contains(
            "      off_thread: before_handler=12.0ms after_handler=0us not_seen=88.0ms\n"
        ));
        // Not known: not shown.
        e.flags &= !REQ_F_HANDLER_TIMED;
        assert!(!render_request(&e, None, "shop.service", 0).contains("off_thread:"));
    }

    #[test]
    fn an_http1_request_shows_the_trace_id_of_its_traceparent() {
        let mut e = event("GET /api/orders");
        assert!(!render_request(&e, None, "shop.service", 0).contains("trace="));
        e.flags |= REQ_F_TRACE;
        e.trace = [
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
            0x47, 0x36,
        ];
        let out = render_request(&e, None, "shop.service", 0);
        assert!(
            out.lines()
                .next()
                .unwrap()
                .ends_with("  trace=4bf92f3577b34da6a3ce929d0e0e4736")
        );
    }
}
