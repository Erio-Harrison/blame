//! `blame --json`: what the agent found, one JSON object per line, for
//! a program (or a model) to read.
//!
//! Every record has a `type`. What is not known is `null`, never a stand-in
//! value; what does not apply is left out. Durations are integers in
//! nanoseconds, in fields ending in `_ns`. What each field means is in
//! [`fields`], which `--json-fields` prints.

use crate::wire::{
    Counter, PARKED, REQ_F_ENDED_BY_CLOSE, REQ_F_HANDLER_TIMED, REQ_F_HTTP2, REQ_F_RESET_CLIENT,
    REQ_F_RESET_SERVER, REQ_F_TLS, RequestEvent, UNIT_GOROUTINE, UNIT_THREAD, UNIT_TOKIO_TASK,
};
use std::io::Write as _;

use serde_json::{Value, json};

use super::{Config, Out, Output, Request, RunEnd, Start, Summary};
use crate::{
    identity::UNATTRIBUTED,
    methods::{Method, OffThread, Row},
    places,
    proc_cpu::ProcCpu,
    process::ProcessNote,
    proto::h2meta::Meta,
    stats::Counters,
};

pub struct Json {
    config: Config,
    out: Out,
}

impl Json {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            out: super::out(),
        }
    }

    fn record(&mut self, record: &Value) {
        let _ = writeln!(self.out, "{record}");
    }
}

/// A service's name, if one is known.
fn known(name: &str) -> Option<&str> {
    (name != UNATTRIBUTED).then_some(name)
}

impl Output for Json {
    fn start(&mut self, at: &Start) {
        self.record(&start(at.slow_ns, at.window_s, at.traced));
        let _ = self.out.flush();
    }

    fn process(&mut self, note: &ProcessNote) {
        self.record(&process(
            note.pid,
            note.units,
            note.http2_handlers_followed,
            note.note.as_deref(),
            &note.unsupported,
        ));
        let _ = self.out.flush();
    }

    fn request(&mut self, request: &Request<'_>) {
        let event = request.event;
        let mut call = call(
            event,
            request.what,
            known(request.service),
            self.config.wall_offset,
        );
        if self.config.wait_places
            && let Some(time) = call.get_mut("time").and_then(|time| time.as_object_mut())
        {
            time.insert("waited_at".into(), places::json(request.waited));
            time.insert(
                "waited_elsewhere_ns".into(),
                event.waited_elsewhere_ns.into(),
            );
            time.insert("waited_to_run_ns".into(), event.waited_to_run_ns.into());
            if let Some(open) = time.get_mut("open").and_then(|open| open.as_object_mut()) {
                let at = request
                    .open
                    .map(|at| places::json(std::slice::from_ref(at))[0].take());
                open.insert("at".into(), json!(at));
            }
        }
        self.record(&call);
    }

    fn flush(&mut self) {
        let _ = self.out.flush();
    }

    /// Services, methods and processes, then how complete they are.
    fn summary(&mut self, summary: &Summary<'_>, end: Option<&RunEnd>) {
        let window_s = summary.window_s;
        for (name, latency) in super::services(summary) {
            self.record(&service(window_s, summary.over_ns, known(&name), &latency));
        }
        for row in summary.methods {
            self.record(&method(window_s, summary.over_ns, known(&row.service), row));
        }
        for (pid, cpu) in summary.cpu {
            if cpu.any() {
                self.record(&process_cpu(window_s, *pid, summary.over_ns, cpu));
            }
        }
        let agent = end.map(|end| (end.cpu_percent, end.rss_bytes));
        self.record(&health(window_s, summary.counters, summary.slow, agent));
        let _ = self.out.flush();
    }
}

/// Bumped when a field changes meaning or goes away; adding fields does not.
pub const FORMAT: u32 = 2;

/// `2026-11-13T10:24:59.414123Z` for nanoseconds since the Unix epoch.
pub fn rfc3339(unix_ns: i128) -> Option<String> {
    if unix_ns < 0 {
        return None;
    }
    let seconds = (unix_ns / 1_000_000_000) as i64;
    let micros = (unix_ns % 1_000_000_000) / 1000;
    let days = seconds.div_euclid(86_400);
    let of_day = seconds.rem_euclid(86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60,
    ))
}

/// The first record: what this run is.
pub fn start(threshold_ns: u64, window_s: u64, traced: usize) -> Value {
    json!({
        "type": "start",
        "format": FORMAT,
        "blame": env!("CARGO_PKG_VERSION"),
        "threshold_ns": threshold_ns,
        "window_s": window_s,
        "processes_traced": traced,
    })
}

/// What was found out about a traced process.
pub fn process(
    pid: u32,
    units: &str,
    http2_handlers_followed: bool,
    note: Option<&str>,
    unsupported: &[String],
) -> Value {
    json!({
        "type": "process",
        "pid": pid,
        "units": units,
        "http2_handlers_followed": http2_handlers_followed,
        "note": note,
        "unsupported": unsupported,
    })
}

/// What a traced process's threads waited for a CPU,
/// over a window or the whole run (`over_ns`).
pub fn process_cpu(window_s: Option<u64>, pid: u32, over_ns: u64, cpu: &ProcCpu) -> Value {
    let (scope, window_s) = scope(window_s);
    json!({
        "type": "process_cpu",
        "scope": scope,
        "window_s": window_s,
        "pid": pid,
        "over_ns": over_ns,
        "runq_own_threads_ns": cpu.runq_own_ns,
        "runq_cpu_limit_ns": cpu.runq_cpu_limit_ns,
        "runq_others_ns": cpu.runq_others_ns,
        "runq_cpu_idle_ns": cpu.runq_cpu_idle_ns,
        "steal_ns": cpu.steal_ns,
        "cgroup_throttled_ns": cpu.cgroup_throttled_ns,
    })
}

/// `at_ns` (boot time) as time since the request's start; `None` for 0.
fn since_start(event: &RequestEvent, at_ns: u64) -> Option<u64> {
    (at_ns != 0).then(|| at_ns.saturating_sub(event.hdr.ts_boot_ns))
}

/// A request that took at least the threshold.
pub fn call(
    event: &RequestEvent,
    what: Option<&Meta>,
    service: Option<&str>,
    wall_offset: i128,
) -> Value {
    let http2 = event.flags & REQ_F_HTTP2 != 0;
    let latency = event.latency_ns();
    let outcome = if event.in_flight() {
        None
    } else if event.flags & REQ_F_RESET_CLIENT != 0 {
        Some("reset_by_client")
    } else if event.flags & REQ_F_RESET_SERVER != 0 {
        Some("reset_by_server")
    } else if event.flags & REQ_F_ENDED_BY_CLOSE != 0 {
        Some("ended_by_close")
    } else {
        Some("answered")
    };
    let answered = matches!(outcome, Some("answered" | "ended_by_close"));
    let handler = match event.first_unit.kind {
        UNIT_THREAD => Some("thread"),
        UNIT_GOROUTINE => Some("goroutine"),
        UNIT_TOKIO_TASK => Some("task"),
        _ => None,
    };
    // Whose time is attributed: for HTTP/2, only a handler that was followed.
    let timed = event.timed();
    let on_thread = event.cpu_ns
        + event.irq_ns
        + event.runq_ns
        + event.blocked_down_ns
        + event.blocked_client_ns
        + event.blocked_io_ns
        + event.blocked_mem_ns
        + event.blocked_fsvc_ns
        + event.blocked_other_ns;
    let mut out = json!({
        "type": if event.in_flight() { "call_in_flight" } else { "call" },
        "start": rfc3339(i128::from(event.hdr.ts_boot_ns) + wall_offset),
        "duration_ns": latency,
        "protocol": if http2 { "http2" } else { "http1" },
        "tls": event.flags & REQ_F_TLS != 0,
        "outcome": outcome,
        "response": {
            "first_byte_ns": since_start(event, event.resp_ns),
            "first_body_byte_ns": since_start(event, event.resp_body_ns),
            "last_write_ns": since_start(event, event.resp_last_ns),
            "longest_gap_ns": (event.resp_gap_ns != 0).then_some(event.resp_gap_ns),
            "longest_gap_at_ns": since_start(event, event.resp_gap_at_ns),
        },
        "service": service,
        "pid": event.hdr.pid,
        "server_port": event.lport,
        "client_port": event.rport,
        "queued_ns": (event.ready_boot_ns != 0 && event.ready_boot_ns <= event.hdr.ts_boot_ns)
            .then(|| event.hdr.ts_boot_ns - event.ready_boot_ns),
        "handler": handler
            .filter(|_| timed || !http2)
            .map(|kind| json!({"kind": kind, "id": event.first_unit.id})),
        "time": timed.then(|| json!({
            "on_cpu_ns": event.cpu_ns,
            "on_cpu_reclaim_ns": event.reclaim_ns,
            "interrupts_ns": event.irq_ns,
            "runq_ns": event.runq_ns,
            "blocked_downstream_ns": event.blocked_down_ns,
            "blocked_client_ns": event.blocked_client_ns,
            "blocked_disk_ns": event.blocked_io_ns,
            "blocked_memory_ns": event.blocked_mem_ns,
            "blocked_file_service_ns": event.blocked_fsvc_ns,
            "blocked_file_service_lock_ns": event.blocked_fsvc_lock_ns,
            "blocked_other_ns": event.blocked_other_ns,
            "off_thread_ns": latency.saturating_sub(on_thread),
        })),
    });
    let fields = out.as_object_mut().expect("an object");
    fields.insert(
        "kernel".into(),
        json!({
            "req_id": event.req_id,
            "start_boot_ns": event.hdr.ts_boot_ns,
            "end_boot_ns": event.end_boot_ns,
            "ready_boot_ns": event.ready_boot_ns,
            "tid": event.hdr.tid,
            "last_tid": event.last_tid,
            "cgroup_id": event.hdr.cgroup_id,
            "conn": event.conn,
            "flags": event.flags,
            "status": event.status,
            "unit_kind": event.first_unit.kind,
            "unit_id": event.first_unit.id,
            "observed_ns": event.observed_ns,
            "retro_ns": event.retro_ns,
        }),
    );
    if let Some(time) = fields.get_mut("time").and_then(|time| time.as_object_mut()) {
        if event.flags & REQ_F_HANDLER_TIMED != 0 {
            time.insert("before_handler_ns".into(), json!(event.before_handler_ns));
            time.insert("after_handler_ns".into(), json!(event.after_handler_ns));
        }
        let parts = OffThread::of(event, latency.saturating_sub(on_thread));
        if let Some(ns) = parts.before_handler_runnable_ns {
            time.insert("before_handler_runnable_ns".into(), json!(ns));
        }
        if let Some(why) = parked(&event.parked(), 1) {
            time.insert("off_thread_by_why".into(), why);
        }
        time.insert("not_seen_ns".into(), json!(parts.not_seen_ns));
        if event.in_flight() {
            let open = event
                .open()
                .map(|(open, ns)| json!({"state": open.name(), "why": event.open_why(), "ns": ns}));
            time.insert("open".into(), json!(open));
        }
    }
    if event.helpers > 0 {
        fields.insert(
            "spawned".into(),
            json!({
                "count": event.helpers,
                "on_cpu_ns": event.helper_cpu_ns,
                "on_cpu_reclaim_ns": event.helper_reclaim_ns,
                "interrupts_ns": event.helper_irq_ns,
                "runq_ns": event.helper_runq_ns,
                "blocked_downstream_ns": event.helper_down_ns,
                "blocked_client_ns": event.helper_client_ns,
                "blocked_disk_ns": event.helper_io_ns,
                "blocked_memory_ns": event.helper_mem_ns,
                "blocked_file_service_ns": event.helper_fsvc_ns,
                "blocked_file_service_lock_ns": event.helper_fsvc_lock_ns,
                "blocked_other_ns": event.helper_other_ns,
            }),
        );
    }
    if http2 {
        fields.insert("stream".into(), json!(event.stream_id));
        fields.insert("method".into(), json!(what.and_then(Meta::name)));
        fields.insert("trace_id".into(), json!(what.and_then(Meta::trace)));
        if answered {
            fields.insert(
                "grpc_status".into(),
                json!(what.and_then(|meta| meta.grpc_status)),
            );
            fields.insert(
                "http_status".into(),
                json!(what.and_then(|meta| meta.http_status)),
            );
        }
    } else {
        let trace = event.http1_trace();
        fields.insert(
            "trace_id".into(),
            json!(trace.as_ref().and_then(|id| std::str::from_utf8(id).ok())),
        );
        let line = String::from_utf8_lossy(event.line_bytes()).into_owned();
        fields.insert("request".into(), json!((!line.is_empty()).then_some(line)));
        fields.insert(
            "http_status".into(),
            json!((event.status != 0).then_some(event.status)),
        );
    }
    if event.down_calls > 0 {
        fields.insert(
            "downstream".into(),
            json!({
                "calls": event.down_calls,
                "wait_ns": event.down_wait_ns,
                "first_byte_ns": event.down_service_ns,
                "transfer_ns": event.down_transfer_ns,
            }),
        );
    }
    out
}

fn scope(window_s: Option<u64>) -> (&'static str, Option<u64>) {
    match window_s {
        Some(seconds) => ("window", Some(seconds)),
        None => ("total", None),
    }
}

/// A service's request latencies, over a window or the whole run.
pub fn service(
    window_s: Option<u64>,
    over_ns: u64,
    name: Option<&str>,
    s: &crate::hist::Summary,
) -> Value {
    let (scope, window_s) = scope(window_s);
    json!({
        "type": "service",
        "scope": scope,
        "window_s": window_s,
        "over_ns": over_ns,
        "service": name,
        "requests": s.samples,
        "p50_ns": s.p50_us * 1000,
        "p99_ns": s.p99_us.map(|us| us * 1000),
        "p999_ns": s.p999_us.map(|us| us * 1000),
        "max_ns": s.max_us * 1000,
    })
}

/// One row of the summary by method.
pub fn method(window_s: Option<u64>, over_ns: u64, service: Option<&str>, row: &Row) -> Value {
    let (scope, window_s) = scope(window_s);
    let s = &row.stats;
    let latency = s.latency();
    let mean = |sum: u64| sum / s.timed.max(1);
    json!({
        "type": "method",
        "scope": scope,
        "window_s": window_s,
        "over_ns": over_ns,
        "service": service,
        "method": match &row.method {
            Method::Path(path) => Some(&**path),
            Method::Other | Method::Unknown => None,
        },
        "method_group": match &row.method {
            Method::Path(_) => None,
            Method::Other => Some("other_paths"),
            Method::Unknown => Some("path_not_known"),
        },
        "calls": s.calls,
        "ok": s.ok,
        "errors": s.errors,
        "status_not_known": s.status_unknown,
        "reset_by_client": s.reset_client,
        "reset_by_server": s.reset_server,
        "without_trace_id": s.no_trace,
        "p50_ns": latency.p50_us * 1000,
        "p99_ns": latency.p99_us.map(|us| us * 1000),
        "max_ns": s.max_ns,
        "timed": s.timed,
        "time_mean": (s.timed > 0).then(|| json!({
            "on_cpu_ns": mean(s.cpu_ns),
            "interrupts_ns": mean(s.irq_ns),
            "runq_ns": mean(s.runq_ns),
            "blocked_disk_ns": mean(s.disk_ns),
            "blocked_memory_ns": mean(s.memory_ns),
            "blocked_file_service_ns": mean(s.file_service_ns),
            "blocked_downstream_ns": mean(s.downstream_ns),
            "blocked_client_ns": mean(s.client_ns),
            "blocked_other_ns": mean(s.blocked_other_ns),
            "off_thread_ns": mean(s.off_thread_ns),
            "before_handler_ns": mean(s.before_handler_ns),
            "before_handler_runnable_ns": (s.before_handler_unsplit == 0)
                .then(|| mean(s.before_handler_runnable_ns)),
            "after_handler_ns": mean(s.after_handler_ns),
            "not_seen_ns": mean(s.not_seen_ns),
        })),
        "off_thread_by_why_mean": parked(&s.parked_ns, s.timed),
        "spawned_mean": (s.spawned > 0).then(|| json!({
            "count": s.spawned as f64 / s.timed as f64,
            "on_cpu_ns": mean(s.spawned_cpu_ns),
            "interrupts_ns": mean(s.spawned_irq_ns),
            "runq_ns": mean(s.spawned_runq_ns),
            "blocked_disk_ns": mean(s.spawned_disk_ns),
            "blocked_memory_ns": mean(s.spawned_memory_ns),
            "blocked_file_service_ns": mean(s.spawned_file_service_ns),
            "blocked_other_ns": mean(s.spawned_other_ns),
        })),
    })
}

/// Go, following why goroutines park: time on no thread by why, divided by
/// `count`; `None` if none was seen.
fn parked(ns: &[u64; 18], count: u64) -> Option<Value> {
    if ns.iter().sum::<u64>() == 0 || count == 0 {
        return None;
    }
    let fields: serde_json::Map<String, Value> = PARKED
        .iter()
        .zip(ns)
        .map(|(name, ns)| (format!("{name}_ns"), json!(ns / count)))
        .collect();
    Some(Value::Object(fields))
}

/// How complete the rest is: what was counted, what was lost.
pub fn health(
    window_s: Option<u64>,
    counters: &Counters,
    slow: u64,
    agent: Option<(f64, u64)>,
) -> Value {
    let (scope, window_s) = scope(window_s);
    let started = counters.get(Counter::ReqStarted);
    let finished = counters.get(Counter::ReqFinished);
    let reset = counters.get(Counter::ReqReset);
    let aborted = counters.get(Counter::ReqAborted);
    let lost: serde_json::Map<String, Value> = Counter::ALL
        .into_iter()
        .filter(|counter| counter.is_loss() && counters.get(*counter) > 0)
        .map(|counter| (counter.name().to_string(), json!(counters.get(counter))))
        .collect();
    json!({
        "type": "health",
        "scope": scope,
        "window_s": window_s,
        "requests": {
            "started": started,
            "finished": finished,
            "reset": reset,
            "aborted": aborted,
            "in_flight": started.saturating_sub(finished + reset + aborted),
        },
        "calls_slow": slow,
        "lost": lost,
        "counters": Counter::ALL
            .into_iter()
            .map(|counter| (counter.name().to_string(), json!(counters.get(counter))))
            .collect::<serde_json::Map<String, Value>>(),
        "agent": agent.map(|(cpu_percent, rss_bytes)| json!({
            "cpu_percent": (cpu_percent * 100.0).round() / 100.0,
            "rss_bytes": rss_bytes,
        })),
    })
}

/// What every field of every record means: what `--json-fields` prints.
pub fn fields() -> Value {
    let mut fields = fields_of_records();
    // A call in flight has the fields of one that ended, as far as it has come.
    let mut in_flight = fields["records"]["call"].clone();
    in_flight["about"] = json!(
        "One request that had not ended when it was looked at: at every summary and at the end of the run, each one that began `threshold_ns` or longer ago, the oldest first. The fields of `call`, as far as it has come: `duration_ns` is its age, `outcome` is null, and `time.open` says what it is in the middle of. One that goes on is given again at the next look, and as a `call` when it ends. In no summary."
    );
    in_flight["outcome"] = json!("null: it has not ended.");
    in_flight["duration_ns"] = json!("Its age: from the start to when it was looked at.");
    in_flight["grpc_status"] = json!("Absent: it has not ended.");
    in_flight["http_status"] = json!("http1: null. http2: absent. It has not ended.");
    in_flight["time.after_handler_ns"] = json!(
        "Of `off_thread_ns`: from when the handler last left its thread to when the call was looked at, if it has gone on to another request. 0 while it is off its thread and may be back: that wait is `open`. Absent when not known."
    );
    in_flight["time.not_seen_ns"] = json!(
        "Of `off_thread_ns`, what is left after `before_handler_ns`, `after_handler_ns`, `off_thread_by_why` and the wait it is in (`open.ns`, when `open` is a wait): off any thread, and nothing seen says why. The four and that wait add up to `off_thread_ns`, unless the others are more than it (threads that worked for the request at the same time: see `time`): then it is 0."
    );
    // What a call that ended says of its end, said of the look instead.
    for (field, ended, in_flight_says) in [
        (
            "time.off_thread_ns",
            " split it.",
            " split it, with the wait it is in (`open`), which is here as well: also one asleep on its thread, which is one of the `blocked_` parts once it ends, when what it slept for is known.",
        ),
        (
            "time.off_thread_by_why",
            "less `before_handler_ns` and `after_handler_ns`, was not seen",
            "less `before_handler_ns`, `after_handler_ns` and the wait it is in (`open`), was not seen",
        ),
        (
            "kernel",
            "nothing was followed)}.",
            "nothing was followed)}. `end_boot_ns` is when it was looked at; `last_tid` and `status` are 0.",
        ),
    ] {
        let text = in_flight[field].as_str().expect("a description");
        assert!(text.contains(ended), "`{field}` no longer says `{ended}`");
        in_flight[field] = json!(text.replace(ended, in_flight_says));
    }
    in_flight["time.open"] = json!(
        "Of a goroutine or task: what the handler is in the middle of, {state, why, ns, at}. null: not known (a call served by threads, or a handler that changed at every look). `state`: `running` or `runq` (on a thread, on a CPU or waiting for one; `ns` is in `on_cpu_ns`, `interrupts_ns` or `runq_ns` as well), or a wait, which is in none of the other parts and not in `not_seen_ns`, but within `off_thread_ns`: `asleep` (on its thread, in the kernel), `off_thread` (parked), `handler_not_started` (handed to a handler that has not run yet; since the call began). `why`: for `off_thread`, as the names of `off_thread_by_why` without `_ns`; null where it is not known until the wait ends. `ns`: for how long so far. `at` (with `--where`, for `off_thread`): the place, as one of `waited_at`; null if not known."
    );
    fields["records"]["call_in_flight"] = in_flight;
    fields
}

fn fields_of_records() -> Value {
    json!({
        "format": FORMAT,
        "about": "One JSON object per line. `type` says which record it is. A value that is not \
                  known is null: it is never a stand-in, and nothing is inferred. A field that does \
                  not apply to a record is absent. Durations are integers in nanoseconds (`_ns`). \
                  Counts in `health` are since the agent started, also in window records.",
        "records": {
            "start": {
                "about": "First record of a run.",
                "format": "Version of this format; changes when a field changes meaning or goes away. 2: `time.off_thread_by_why.network_ns` no longer holds the waits on the request's own connection and on connections the process called out on, which are `client_ns` and `downstream_ns`; `downstream` is no longer given from TLS ciphertext or on HTTP/2 connections; `response` is new.",
                "blame": "Version of the agent.",
                "threshold_ns": "Requests at least this slow are listed as `call` records (--above).",
                "window_s": "Seconds between summaries; 0: only at the end (--interval).",
                "processes_traced": "Processes traced from the start; others are added when they accept a connection.",
            },
            "process": {
                "about": "What was found out about a traced process. Read these before drawing conclusions from missing data.",
                "pid": "The process.",
                "units": "What a request's time is attributed by: `thread`, `goroutine` (Go) or `task` (tokio).",
                "http2_handlers_followed": "Whether probes are attached that find the goroutine or task serving each HTTP/2 stream. If false, HTTP/2 calls of this process have no `handler` and no `time`.",
                "note": "The agent's own words on the above, with versions and, where something is not followed, why.",
                "unsupported": "Versions the process uses that the agent does not know (Go, grpc-go, tokio, rustc), each with what is not followed because of it; also printed to stderr as warnings. Empty: none.",
            },
            "call": {
                "about": "One request that took at least `threshold_ns`: from the first byte of the request read by the server to the last byte of the response written (or to the reset).",
                "start": "When the server read the request's first byte (UTC).",
                "duration_ns": "Start to end.",
                "protocol": "`http1` or `http2` (gRPC is http2).",
                "tls": "Whether the call came over TLS: read from the TLS library's calls (with `--tls`), or from its socket's where kernel TLS decrypted it.",
                "outcome": "`answered`; `reset_by_client` (cancelled, or past its deadline); `reset_by_server` (refused, or the server enforced the deadline); `ended_by_close` (HTTP/1 response without a length).",
                "service": "The systemd unit, container or pod the process runs in; null if not known.",
                "pid": "The server process.",
                "server_port": "Port the request came in on.",
                "client_port": "The client's port on that connection.",
                "queued_ns": "From the request's bytes arriving at the socket to the server reading them. null: the arrival was not seen.",
                "handler": "What served the request: {kind: thread|goroutine|task, id}. null for an HTTP/2 call whose handler was not followed.",
                "time": "Where the handler's time went. null if no handler was followed: then nothing is known about where the time went, not that it went nowhere. The parts (all but `on_cpu_reclaim_ns` and `blocked_file_service_lock_ns`, which are parts of parts) add up to `duration_ns`, `off_thread_ns` being what is left of it. They add up to more, and `off_thread_ns` is 0, when threads worked for the request at the same time: each one's time is counted (a thread that hands the request to another and goes on running).",
                "time.on_cpu_ns": "Running on a CPU, without `interrupts_ns`.",
                "time.on_cpu_reclaim_ns": "Of `on_cpu_ns`: the kernel reclaiming or compacting memory for the thread (inside a memory stall section, as Linux's pressure stall information counts it), because its cgroup was at its memory limit or the machine short of free memory. Its CPU time, but what it waited for is memory. Not seen when the kernel's pressure stall information is turned off (`psi=0`).",
                "time.interrupts_ns": "On a CPU that was handling an interrupt meanwhile: a device's or a timer's handler, and the work those leave for right after (packets received, timers run out). The kernel counts this as the interrupted thread's CPU time (so do `top` and `/proc`); it is not what the request computed. On x86, the local timer's and other vectors' own handlers are not seen and stay in `on_cpu_ns`.",
                "time.runq_ns": "Runnable, waiting for a CPU. High values mean CPU contention or throttling, not slow code.",
                "time.blocked_downstream_ns": "Asleep until a downstream connection of the request had data (HTTP/1, thread-per-request servers).",
                "time.blocked_client_ns": "Asleep until the client sent more of the request.",
                "time.blocked_disk_ns": "Asleep for a disk of this machine: a read or write in the block layer, or a flush (fsync and the like) of a file on a local filesystem.",
                "time.blocked_memory_ns": "Asleep because memory was short: reclaim, throttling, refault.",
                "time.blocked_file_service_ns": "Asleep waiting for a file service: a file on NFS (EFS, NAS), SMB, FUSE or virtiofs, read, written, flushed or looked up. The server, the network or the daemon behind the path is what to look at, not this machine's disk. Not counted as disk although the kernel marks part of it so.",
                "time.blocked_file_service_lock_ns": "Of `blocked_file_service_ns`: asleep for a lock (a kernel rwsem or mutex) another thread held, mostly a file's lock held by another request's write or flush of the same file. Many requests writing one file wait for each other here, not for the service.",
                "time.blocked_other_ns": "Asleep for another reason (locks, timers, other I/O).",
                "time.off_thread_ns": "The rest of the duration: the handler was on no thread (a goroutine or task that is parked: waiting for a downstream call, a lock, a channel, or the runtime's scheduler), or the request was waiting for a handler. `before_handler_ns`, `after_handler_ns`, `off_thread_by_why` and `not_seen_ns` split it.",
                "time.before_handler_ns": "Of `off_thread_ns`, when a runtime handed the request to a handler (gRPC in Go and tokio) and its switches were followed exactly: from the start to when the handler first ran. The runtime's own goroutines or tasks had it: the one reading the connection had not got to it yet, or the new handler was waiting to be run. Absent when not known.",
                "time.after_handler_ns": "Of `off_thread_ns`, likewise: from when the handler last left its thread to the end, if it did not run again. It was done; the runtime's own goroutines or tasks were writing the response. Absent when not known.",
                "time.off_thread_by_why": "Of `off_thread_ns`, in a process followed by goroutine or task, where the request's goroutine or task was, by why, in ns: {runnable_ns, channel_ns, sync_ns, sleep_ns, network_ns, gc_ns, other_ns, task_ns, blocking_ns, waker_cpu_ns, late_ns, waker_gc_ns, waker_disk_ns, waker_down_ns, waker_sleep_ns, waker_client_ns, client_ns, downstream_ns}. Go: from why the goroutine parked: channel, sync (Mutex, RWMutex, Cond, WaitGroup), sleep, network (waiting for a socket in Go's poller), gc, other; each includes, after the goroutine was woken, any wait for a thread to run it; runnable (taken off its thread and waiting to run again: more runnable goroutines than GOMAXPROCS lets run); task and blocking are 0. tokio (multi-thread and current-thread runtimes): from what woke the task, up to the wake: network (the I/O driver: a socket or another event source), sleep (a timer), task (another task: a channel, a lock, a join handle, not told apart), blocking (the blocking pool finished work for it), other (anything else); runnable is from the wake to its next poll, and the time of a task woken while it ran. Both: client and downstream are waits on a socket told by whose it is, when the goroutine's or task's last call on it found nothing to read or no room to write: client, the request's own connection (the client to send more of the request, or to take what was written to it: a reader slower than the response); downstream, a connection the process called out on (an answer the request's own goroutine or task reads). network is what is left: any other socket, and with tokio one that is not known for sure (the task was woken for a socket it had not just tried, with nothing arrived on the one it used last). Both: waker_cpu is taken out of the reason's part (but for gc): once what it waited for was there (the socket's data arrived, room to write on it came back, the waking unit had it), what the units and threads that had to pass the wake on (the goroutine or task reading the connection, Go's netpoll, tokio's I/O driver, a helper) waited to be run or for a CPU. Its process was short of CPU there, not slow to be answered. late, the same way: its data was there and the runtime had not looked for it yet (its threads ran other goroutines or tasks first), or it waited to be run once woken for it; with `--where`, also a tokio timer that was due and not fired yet, taken out of sleep (`timer_late` and `timer_late_ns` in `health` count them). waker_gc (Go), the same way: the goroutine that had to wake it was itself stopped for the garbage collector, in the middle of getting to it (it allocated while a cycle ended, which waits for every P to stop). waker_disk, the same way, taken out of the reason's part: while the unit waited, what had to wake it waited for the disk — the thread that passed the wake on (its sleeps the kernel marks as waits for the disk, an fsync's included), and what had woken that thread or its unit in turn, through a lock held while reading, a blocking pool, a helper task. A request parked on a channel whose other end is a worker reading or flushing the disk shows that disk here, not only `task_ns`; requests queued behind the same worker each show the part of it that fell in their own wait. Kept for the last 8.6 s of a wait. waker_down and waker_sleep, the same way: what had to wake it waited for an answer on a connection the process called out on (a downstream call made by a client's own goroutines or tasks, a peer), or slept until a timer fired — a handler waiting on a channel for a pooled HTTP client's answer shows waker_down, one waiting for a task that waits out a timeout shows waker_sleep. waker_client, the same way: what had to wake it waited for the client to send (the goroutine or task that reads the connection: a stream's handler waiting for its next message). A handler that waits for the goroutines it spawned until the request is over (a streaming handler) is given what they waited for the same way. A lower bound: only waits seen for sure are counted (on an HTTP/2 connection read together with later data, the wait before that data arrived is not). What is left of off_thread_ns, less `before_handler_ns` and `after_handler_ns`, was not seen: `not_seen_ns`. Absent if nothing was seen.",
                "time.before_handler_runnable_ns": "Of `before_handler_ns`, from when the handler was made runnable (Go: the goroutine spawned for it, or woken; tokio: the task scheduled) to its first run for the request: it waited for a thread of its runtime. The rest of `before_handler_ns` is before that: the request was not the handler's yet (the goroutine or task reading the connection had not read it or handed it over, itself waiting for a CPU included). Absent when it was not seen when it was made runnable was not seen.",
                "time.not_seen_ns": "Of `off_thread_ns`, what is left after `before_handler_ns`, `after_handler_ns` and `off_thread_by_why`: off any thread, and nothing seen says why (all of `off_thread_ns` when none of those is there). The four add up to `off_thread_ns`, unless the other three are more than it (threads that worked for the request at the same time: see `time`): then it is 0.",
                "time.waited_at": "Only with `--where`, in a process followed by goroutine or task: where in the code the request's own goroutine or task was when it left its thread to wait, longest first, at most 8 places: [{ns, at, inside, also_inside, woken_by, stack}]. `ns`: its waits there, each up to when it was woken; what it then waited to be run again is `waited_to_run_ns`, at no place. Together the same time that `off_thread_by_why` has by reason, so the places, `waited_elsewhere_ns` and `waited_to_run_ns` add up to it, less `runnable_ns` of a goroutine that was taken off its thread without parking (it waited nowhere). A wait for a tokio timer ends for the place when the timer was due: what came after, until the runtime fired it, is in `waited_to_run_ns` too (tokio's time driver says both times, to the millisecond; of several timers of the task due when it is woken, the one due last; not where a build has inlined the functions that do, as fat LTO does: then all of it is at the place). `at`: {function, file, line}, the innermost function of the program's own code on the stack (not of Go's standard library or a module, not of Rust's or a crate from a registry), null if none was found; `file` and `line` are null where the binary has no debug information (a Go binary has it unless stripped; a Rust release build has none unless asked for). `inside`: the library function it waited in (Go: the innermost one that is not the runtime's, `database/sql.(*DB).conn`, `sync.(*Mutex).Lock`, or the runtime's own where the program waits on a channel itself; Rust: the future the program polled, `<tokio::time::sleep::Sleep as core::future::future::Future>::poll`; not one that only polls another, as `select!` and `join!` put around their branches). `also_inside`: tokio, where the binary has line numbers: what else the task waited in at the same line at the same time, the other branches of a `select!` or a `join!` (up to 3; the task's waker was copied for each in the same poll), sorted by name with `inside` the first; which of them it was woken for, `woken_by` says. Empty otherwise. `woken_by`: tokio, on a runtime whose wakes are followed (see the `process` record's note): what woke the task from the longest of its waits at that place, {kind, at, through, stack}, or null if the wake was not seen. `kind`: `timer` (the time driver fired a timer), `network` (the I/O driver found a socket or another event source ready), `task` (another task), `blocking` (a task of the blocking pool), `other` (a thread that polls no task), `itself` (the task asked to be run again, as `tokio::task::yield_now` does: the thread that had just polled it woke it). For `task`, `blocking` and `other`, the stack of the thread that woke it, taken at the wake as the place's own is: `at` is {function, file, line} of the program's own code there, where it did what the task waited for (sent on the channel, gave the lock back, called notify; null if no function of the program is on it, as when a spawned task ends and wakes the one that joins it), `through` the library call it did it with (`<tokio::sync::mpsc::bounded::Sender<u8>>::send::{closure#0}`, `<tokio::sync::batch_semaphore::Semaphore>::add_permits_locked` for a lock or a permit given back; null where that call was inlined whole into the program's function), `stack` the whole stack; all three null for `timer`, `network` and `itself`. Which of two timers or of two sockets in one `select!` it was is not told apart. `stack`: the whole stack, innermost first, each `function (file:line)`; a function inlined into the next has an entry of its own where debug information says so. Go: the stack of the goroutine at `runtime.gopark`. tokio: the stack where the task's waker was last copied in the poll before the wait, or of the poll before if that one copied none (a future polled again that has the waker already). Walked by frame pointers in Go; in a Rust program on x86-64 by the unwind rules of its binary (`.eh_frame`), through the binary's own code and up to 64 frames, the innermost ones if there are more (`wait_unwound` and `wait_unwind_cut` in `health` count the stacks walked that way and those cut short). Named while the process is there; addresses as hexadecimal where it was gone. Not for the goroutines and tasks the request spawned.",
                "time.waited_elsewhere_ns": "Only with `--where`: waits of the request's goroutine or task that have no place in `waited_at`: its ninth place and on, a stack that could not be kept (`wait_stack_failed` in `health`), or a task that had not copied its waker since blame attached.",
                "time.waited_to_run_ns": "Only with `--where`: of the waits of the request's goroutine or task, what came after it was woken (Go: made runnable), until it ran again, and, waiting for a tokio timer, after the timer was due until the runtime fired it: it waited for a thread of its runtime, whatever it had waited for before. In none of `waited_at` and `waited_elsewhere_ns`. Long where the runtime's threads are all busy or blocked (a tokio worker in a blocking call, more runnable goroutines than GOMAXPROCS lets run).",
                "kernel": "What the kernel side recorded, to join a call with other data: {req_id, start_boot_ns, end_boot_ns, ready_boot_ns (CLOCK_BOOTTIME; ready: when the request's bytes arrived, 0 if not seen), tid (the thread that read the first byte), last_tid (the one that wrote the last), cgroup_id, conn (the connection's number for this run), flags (bits: http2 4, reset by client 8, by server 16), status (the response status as read, http2 too), unit_kind and unit_id (the first unit bound: 1 thread, 2 the runtime's own code, 3 goroutine, 5 tokio task), observed_ns and retro_ns (of the time, what was followed as it happened and what was put together afterwards; both 0: nothing was followed)}.",
                "stream": "http2: the stream id on its connection.",
                "method": "http2: what was asked for. A gRPC call: its :path, `/package.Service/Method`. Any other request: its method and :path without the query, `GET /order/17`, as `request` is for http1. A request that may be gRPC (on a connection older than the agent, when its content-type could not be read) has the path alone. null: not known. On a connection older than the agent the header blocks cannot be decoded; the method then comes from the process itself where it is read there (see `process.note`: grpc-go, and tonic with symbols), else once the client spells it out again.",
                "trace_id": "The trace id of the request's W3C `traceparent` header: the 32 hex digits after the two of the version, where the value is laid out so (`vv-<32 hex>-...`), not all zero; otherwise not taken. null: the request had none, or it is not known. http1: read from the request's headers as they arrive. http2: on a connection older than the agent only a process whose headers are read (see `process.note`) gives it, and not for a request whose headers were read before the agent was attached.",
                "grpc_status": "http2, answered calls: the `grpc-status` the server sent. null: none was sent (not gRPC) or it is not known (on a connection older than the agent, only where the process's headers are read: see `trace_id`; with tonic, only for a call whose handler is followed: not for one whose handler task was spawned before the agent had found where such tasks keep their stream id, in its first calls, which has no `time` either). Absent for calls that were reset.",
                "request": "http1: method and path, without the query string, up to 64 bytes.",
                "http_status": "The response status. http1: null when not seen. http2: the `:status` of answered calls (of the response itself, not an interim 1xx); null: not known (on a connection older than the agent a status the server sent before may not be readable). Absent for http2 calls that were reset.",
                "response": "The response as the server wrote it, each as time since `start`, in ns: {first_byte_ns (the first byte of its head: the status line, or an HTTP/2 stream's first HEADERS frame), first_body_byte_ns (the first byte of its body: of a stream of events, when the first one went out; null for a response with no body), last_write_ns (the last write of any of it so far: in `call_in_flight`, how long ago the stream last moved), longest_gap_ns (the longest time between two writes of it that follow one another: a stream that stalled once for long is told from one that was slow all along; not since `start`, a length) and longest_gap_at_ns (when the first of those two writes was); both null with fewer than two writes}. When the write was made, not when the client had it. null: not yet, or not seen.",
                "downstream": "only if downstream calls were seen to be the request's: {calls, wait_ns (first write to last read), first_byte_ns, transfer_ns}. A call is a write on a connection this process opened and the reads that answer it, taken from bytes that can be read: not from a TLS connection's ciphertext (a handshake's turns look like calls, and what is inside is not known), whose calls are timed only where its plaintext is read (`--tls`, in a process whose library is known); the time of one that is not timed is in `time` alone. On a connection that speaks HTTP/2 (told by its preface or its frames), which carries many calls at once, a call is a stream the process opened: wait_ns from the write of its HEADERS to the read that took the end of its answer, first_byte_ns to the arrival before the read that took the first frame of its answer, transfer_ns from there to the arrival before the read that took its last. Such a call is timed only where whose it is is known from the library that made it: Go's net/http (and golang.org/x/net/http2), where the goroutine that writes a call is the request's own, grpc-go (1.40 to 1.85), where the goroutine that writes a call's messages says so, and hyper's HTTP/2 client (h2; tonic's channel too), where the task that holds a call's answer and lets it go, read or not, is the request's own; another client's calls are in `time` alone. A call made on a connection that was open before blame attached is timed once the connection's frames can be followed, which a burst of calls may delay. One reset before any of its answer was read is not counted. A call is the request's when its own thread, goroutine or task wrote it, or woke the one that did (net/http's and hyper's pooled clients, where the connection has a goroutine or task of its own; needs `why goroutines park` / `why tasks wait` followed, see `process.note`). With tokio, where a task is scheduled once however often it is woken before it runs, the one a call's answer is handed to says whose it was: the task that read the answer wakes the request's own. Not seen so: a tokio call whose answer is handed to a task that was not waiting (it had been woken already, or polls several calls at once: the count is then short), and a call whose connection carried another request's at the same time (`req_down_mixed` in `health`). The time itself is in `time` either way.",
                "spawned": "Only if the request spawned goroutines or tasks (the units bound to it spawned them while they were; what those spawned counts too): {count, on_cpu_ns, on_cpu_reclaim_ns, interrupts_ns, runq_ns, blocked_downstream_ns, blocked_client_ns, blocked_disk_ns, blocked_memory_ns, blocked_file_service_ns, blocked_file_service_lock_ns, blocked_other_ns}, as in `time` but for them. Not part of `time`: they run side by side with the handler and with each other, so the sum can exceed `duration_ns`. Their time after the request ended is not counted. tokio's `spawn_blocking` closures (and so `tokio::fs` calls) count as spawned tasks.",
            },
            "service": {
                "about": "Latency of all requests of a service, slow or not, over a window or the whole run.",
                "scope": "`window`: the last `window_s` seconds. `total`: since the agent started.",
                "window_s": "Length a window is meant to have (--interval); null for `total`.",
                "over_ns": "The time the record covers: the window as long as it was, or since the agent started. A window is longer than `window_s` when the agent was held up; rates are to be taken over this.",
                "service": "As in `call.service`.",
                "requests": "Requests answered (not those reset): the ones the agent was told of, which are the answered ones of the `method` records of the same scope. When records were lost on the way to the agent (`health.lost.ringbuf_full` not 0), the kernel side's count instead, which has them all.",
                "p50_ns": "Median latency of the answered requests, read off a histogram of those the agent was told of: within 1.6% of the value, and never above `max_ns`. When a tenth or more of the requests' records were lost on the way to the agent (`health.lost.ringbuf_full`), this and the fields below are read off the kernel side's histogram instead, which has every request but coarser: percentiles within a quarter of the value.",
                "p99_ns": "null until at least 10,000 requests are in the summary.",
                "p999_ns": "null until at least 100,000.",
                "max_ns": "The longest answered request, to the microsecond. Read off the kernel side's histogram (see `p50_ns`): the upper edge of the highest occupied bucket, up to a quarter above the longest request; of requests of 33.5 s and more it says only that much.",
            },
            "method": {
                "about": "Requests of one service and path, all of them, slow or not: for HTTP/2 the path (for gRPC, one method), for HTTP/1 the method and route.",
                "scope": "As in `service`.",
                "window_s": "As in `service`.",
                "over_ns": "As in `service`.",
                "service": "As in `call.service`.",
                "method": "A gRPC call: as in `call.method`. Any other request, HTTP/1 or HTTP/2: its method and path with ids put together: a path segment of digits only, a UUID, or 16 or more hex digits becomes `{id}` (`GET /order/{id}`); nothing else is changed; `...` at the end: the line was longer than the agent keeps. null when `method_group` says why.",
                "method_group": "null for a row about one path. `path_not_known`: the requests whose path could not be decoded, together. `other_paths`: paths beyond the 256 kept apart per service, together.",
                "calls": "Requests that ended: answered or reset. Those the agent was told of: all of them unless records were lost on the way (`health.lost.ringbuf_full`), when `service.requests`, which the kernel side counts, has the ones this is short of.",
                "ok": "Answered with gRPC status 0; not gRPC, HTTP/1 or HTTP/2: with a 1xx to 3xx status.",
                "errors": "Answered with another gRPC status, or with a 4xx or 5xx status (HTTP/2: where no gRPC status was sent).",
                "status_not_known": "Answered, status not known: HTTP/1, no status line seen; HTTP/2, neither status read, or a status below 400 without a gRPC status on a request not known not to be gRPC (a gRPC call fails with `:status` 200). See `call.grpc_status`, `call.http_status`.",
                "reset_by_client": "As in `call.outcome`.",
                "reset_by_server": "As in `call.outcome`.",
                "without_trace_id": "Requests whose trace id is not known (see `call.trace_id`).",
                "p50_ns": "As in `service`.",
                "p99_ns": "As in `service`.",
                "max_ns": "The longest request, exactly.",
                "timed": "Requests whose handler was followed. `time_mean` is over these only.",
                "time_mean": "Mean per timed request of the fields of `call.time`; a request without `before_handler_ns` or `after_handler_ns` counts 0 there, so `before_handler_ns`, `after_handler_ns`, `not_seen_ns` and the sum of `off_thread_by_why_mean` add up to `off_thread_ns` (within rounding); `before_handler_runnable_ns` is null where a request had `before_handler_ns` without it. null if `timed` is 0.",
                "off_thread_by_why_mean": "Mean per timed request of `call.time.off_thread_by_why`. null if none was seen.",
                "spawned_mean": "Mean per timed request of `call.spawned` (`count` is the mean number of units spawned; `blocked_other_ns` includes their downstream and client waits). Not part of `time_mean`, and can exceed the latency. null if no timed request spawned any.",
            },
            "process_cpu": {
                "about": "A traced process's threads, all of them, whatever they were doing: per process, not per request. A request's own `runq_ns` is only what a thread waited while working for it. A runtime's thread that waits for a CPU before it can read an answer and wake the goroutine or task the answer is for works for no request: the request then waits longer on a channel, a lock or another task, and only these figures say a CPU was what it waited for, and by what the CPU did meanwhile, why. They cannot be divided among requests: one wait can delay several, or none.",
                "scope": "As in `health`. Written with the summaries, one record per process whose threads waited.",
                "window_s": "As in `service`.",
                "pid": "The process.",
                "over_ns": "The time the figures cover: the window, or since the agent started. A process first seen later is covered from then.",
                "runq_own_threads_ns": "Its threads runnable and waiting for a CPU while another thread of the same process ran on the CPU they were queued on. That is all it says: other CPUs may have been idle meanwhile (threads kept to too few CPUs, load balancing not caught up yet, more Go threads allowed than CPUs), so it is not by itself a shortage of CPUs. Interrupts handled meanwhile are in it. This and the three below add up to all its threads waited.",
                "runq_cpu_limit_ns": "The same while a CPU limit of their control group, or of one above it, kept them off the CPU (the kernel's own count of the time the group's queue on that CPU was throttled with threads in it): the limit was used up. The CPU may have been idle meanwhile, or run something else. null on a kernel that does not keep that count (before 6.6, or without group scheduling); such a wait is then in the two below.",
                "runq_others_ns": "The same, outside a limit, while something else ran on that CPU: a thread of another process, or of the kernel (ksoftirqd among them). The CPU was taken from the process. Other processes of the same service are others here. Interrupts handled meanwhile are in it.",
                "runq_cpu_idle_ns": "The same, outside a limit, while that CPU ran nothing but its idle task: a wait counts from the wakeup, and an idle CPU takes a while to be woken and to take the thread; interrupts the CPU handled while idle (a busy network's, say) are in it too. No thread had the CPU.",
                "steal_ns": "What the hypervisor took from the CPUs its threads ran or waited on (`steal` in /proc/stat), summed over those CPUs, at the resolution of clock ticks. Not split from the four above: a stolen stretch is in whichever of them the CPU was in. 0 also where the hypervisor does not say.",
                "cgroup_throttled_ns": "The most any of its control groups (its own and those above it, cgroup v2) was throttled by a CPU limit, from their cpu.stat (`throttled_usec`): the group's time, not its threads'. Where the kernel does not say what of the threads' waits a limit caused (`runq_cpu_limit_ns` null), this is what says a limit was hit. null if no such figure could be read.",
            },
            "health": {
                "about": "How complete the other records are.",
                "scope": "`window`: written with each window's summaries. `total`: last record of the run. Counts are since the start in both.",
                "window_s": "As in `service`.",
                "requests": "{started, finished, reset, aborted, in_flight}: started = finished + reset + aborted + in_flight. `aborted`: the connection closed, or its parsing was lost, before the request ended; these are in no summary.",
                "calls_slow": "Requests that took at least `threshold_ns`, so far.",
                "lost": "Counters that mean data was lost or degraded, by name, only those that are not zero. Empty: nothing was lost. `ringbuf_full`: records were dropped, so summaries are short by up to that many and some calls lost their names.",
                "counters": "Every counter of the kernel side, by name, zero or not: those of `lost` and the others (requests started and finished, connections upgraded, HTTP/2 streams followed and the like).",
                "agent": "`total` only: {cpu_percent of one core, rss_bytes} of the agent itself.",
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::methods::Methods;
    use crate::wire::{PARKED, REQ_B_HANDLER_RUNNABLE, REQ_B_IN_FLIGHT, REQ_F_TRACE};

    fn event(flags: u8) -> RequestEvent {
        // SAFETY: plain integers and bytes; all zeroes is a valid value.
        let mut e: RequestEvent = unsafe { std::mem::zeroed() };
        e.hdr.ts_boot_ns = 5_000_000_000;
        e.hdr.pid = 812;
        e.end_boot_ns = 5_020_000_000;
        e.ready_boot_ns = 4_999_900_000;
        e.flags = flags;
        e.first_unit.kind = UNIT_GOROUTINE;
        e.first_unit.id = 36;
        e.stream_id = 7;
        e.lport = 9090;
        e.rport = 51234;
        e
    }

    /// Every key a record can carry, as `type.key` (nested: `type.key.key`).
    fn keys(record: &Value, out: &mut Vec<String>) {
        let kind = record["type"].as_str().unwrap().to_string();
        fn walk(prefix: &str, value: &Value, out: &mut Vec<String>) {
            if let Some(object) = value.as_object() {
                for (key, value) in object {
                    let path = format!("{prefix}.{key}");
                    out.push(path.clone());
                    walk(&path, value, out);
                }
            }
        }
        walk(&kind, record, out);
    }

    #[test]
    fn timestamps_are_utc_dates() {
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00.000000Z"));
        assert_eq!(
            rfc3339(1_794_565_499_414_123_456).as_deref(),
            Some("2026-11-13T10:24:59.414123Z")
        );
        // A leap day, and the day after.
        assert_eq!(
            rfc3339(1_709_164_800_000_000_000).as_deref(),
            Some("2024-02-29T00:00:00.000000Z")
        );
        assert_eq!(
            rfc3339(1_709_251_200_000_000_000).as_deref(),
            Some("2024-03-01T00:00:00.000000Z")
        );
        assert_eq!(rfc3339(-1), None);
    }

    #[test]
    fn a_call_in_flight_has_its_open_wait_apart_from_what_nothing_saw() {
        let mut e = event(0);
        e.bits = REQ_B_IN_FLIGHT;
        e.cpu_ns = 3_000_000;
        e.observed_ns = 3_000_000;
        e.open = 4;
        e.open_why = 2;
        e.open_at.ns = 16_000_000;
        let call = call(&e, None, None, 0);
        assert_eq!(call["type"], "call_in_flight");
        assert!(call["outcome"].is_null());
        assert_eq!(call["time"]["off_thread_ns"], 17_000_000);
        assert_eq!(call["time"]["not_seen_ns"], 1_000_000);
        assert_eq!(
            call["time"]["open"],
            json!({"state": "off_thread", "why": PARKED[2], "ns": 16_000_000})
        );
        // With what it waited before, and before its handler ran: they and
        // the wait it is in are all of its time off a thread.
        let mut parts = e;
        parts.flags |= REQ_F_HANDLER_TIMED;
        parts.before_handler_ns = 300_000;
        parts.parked_ns[1] = 200_000;
        let time = &call_of(&parts)["time"];
        let by_why: u64 = time["off_thread_by_why"]
            .as_object()
            .unwrap()
            .values()
            .map(|ns| ns.as_u64().unwrap())
            .sum();
        assert_eq!(by_why, 200_000);
        assert_eq!(time["not_seen_ns"], 500_000);
        assert_eq!(
            time["before_handler_ns"].as_u64().unwrap()
                + time["after_handler_ns"].as_u64().unwrap()
                + by_why
                + time["not_seen_ns"].as_u64().unwrap()
                + time["open"]["ns"].as_u64().unwrap(),
            time["off_thread_ns"].as_u64().unwrap()
        );
        // A tokio task that has not been woken says nothing of why.
        e.open_why = 0xff;
        assert!(call_of(&e)["time"]["open"]["why"].is_null());
        // One that ended has no such field.
        e.bits = 0;
        assert!(call_of(&e)["time"].get("open").is_none());
    }

    fn call_of(e: &RequestEvent) -> Value {
        call(e, None, None, 0)
    }

    #[test]
    fn a_grpc_call_carries_what_is_known_and_null_for_what_is_not() {
        let mut e = event(REQ_F_HTTP2);
        e.cpu_ns = 3_000_000;
        e.runq_ns = 1_000_000;
        e.blocked_fsvc_ns = 6_000_000;
        e.observed_ns = 4_000_000;
        let what = Meta {
            path: Some("/order.Orders/Create".into()),
            trace: None,
            grpc_status: Some(5),
            ..Meta::default()
        };
        let call = call(
            &e,
            Some(&what),
            Some("shop.service"),
            1_794_565_494_414_123_456,
        );
        assert_eq!(call["start"], "2026-11-13T10:24:59.414123Z");
        assert_eq!(call["duration_ns"], 20_000_000);
        assert_eq!(call["protocol"], "http2");
        assert_eq!(call["outcome"], "answered");
        assert_eq!(call["method"], "/order.Orders/Create");
        assert_eq!(call["grpc_status"], 5);
        assert!(call["trace_id"].is_null());
        assert_eq!(call["queued_ns"], 100_000);
        assert_eq!(call["handler"], json!({"kind": "goroutine", "id": 36}));
        assert_eq!(call["time"]["on_cpu_ns"], 3_000_000);
        assert_eq!(call["time"]["blocked_file_service_ns"], 6_000_000);
        assert_eq!(call["time"]["blocked_file_service_lock_ns"], 0);
        assert_eq!(call["time"]["off_thread_ns"], 10_000_000);
        assert!(call["time"]["off_thread_by_why"].is_null());
        // Not known: absent, not 0.
        assert!(call["time"].get("before_handler_ns").is_none());
        e.flags |= REQ_F_HANDLER_TIMED;
        e.before_handler_ns = 2_000_000;
        e.after_handler_ns = 500_000;
        let timed = super::call(&e, Some(&what), None, 0);
        assert_eq!(timed["time"]["before_handler_ns"], 2_000_000);
        assert_eq!(timed["time"]["after_handler_ns"], 500_000);
        // Its waits for a thread in that: only where they were seen.
        assert!(timed["time"].get("before_handler_runnable_ns").is_none());
        e.bits |= REQ_B_HANDLER_RUNNABLE;
        e.before_handler_runnable_ns = 1_500_000;
        let split = super::call(&e, Some(&what), None, 0);
        assert_eq!(split["time"]["before_handler_runnable_ns"], 1_500_000);
        e.parked_ns[1] = 7_000_000;
        let call = super::call(&e, Some(&what), None, 0);
        assert_eq!(call["time"]["off_thread_by_why"]["channel_ns"], 7_000_000);
        assert_eq!(call["time"]["off_thread_by_why"]["runnable_ns"], 0);
        // One line, no newline inside.
        assert!(!call.to_string().contains('\n'));
    }

    #[test]
    fn a_call_without_a_followed_handler_has_no_time_and_a_reset_one_no_status() {
        let e = event(REQ_F_HTTP2 | REQ_F_RESET_CLIENT);
        let call = call(&e, None, None, 0);
        assert_eq!(call["outcome"], "reset_by_client");
        assert!(call["time"].is_null() && call["handler"].is_null());
        assert!(call["method"].is_null() && call["service"].is_null());
        // Absent, not null: a reset call has no status to know.
        assert!(call.get("grpc_status").is_none());
        assert!(call.get("request").is_none());
    }

    #[test]
    fn an_http1_request_has_its_line_and_status() {
        let mut e = event(0);
        e.status = 200;
        e.line_len = 6;
        e.line[..6].copy_from_slice(b"GET /a");
        e.first_unit.kind = UNIT_THREAD;
        e.observed_ns = 1;
        e.down_calls = 2;
        let call = call(&e, None, Some("web"), 0);
        assert_eq!(call["protocol"], "http1");
        assert_eq!(call["request"], "GET /a");
        assert_eq!(call["http_status"], 200);
        assert_eq!(call["downstream"]["calls"], 2);
        assert!(call.get("method").is_none() && call.get("stream").is_none());
        // Its traceparent's trace id, when it had one.
        assert!(call["trace_id"].is_null());
        e.flags |= REQ_F_TRACE;
        e.trace = [
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e,
            0x47, 0x36,
        ];
        let call = super::call(&e, None, Some("web"), 0);
        assert_eq!(call["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    }

    #[test]
    fn an_http2_request_has_its_downstream_calls_too() {
        let mut e = event(REQ_F_HTTP2);
        e.observed_ns = 1;
        assert!(call(&e, None, None, 0).get("downstream").is_none());
        e.down_calls = 3;
        e.down_wait_ns = 7;
        let call = call(&e, None, None, 0);
        assert_eq!(call["protocol"], "http2");
        assert_eq!(call["downstream"]["calls"], 3);
        assert_eq!(call["downstream"]["wait_ns"], 7);
    }

    #[test]
    fn every_field_written_is_described() {
        let described = fields();
        let mut written = Vec::new();
        let mut e = event(REQ_F_HTTP2);
        e.observed_ns = 1;
        keys(&call(&e, None, None, 0), &mut written);
        let mut http1 = event(0);
        http1.down_calls = 1;
        keys(&call(&http1, None, None, 0), &mut written);
        keys(&start(1, 10, 1), &mut written);
        keys(
            &process(1, "goroutine", true, Some("x"), &["y".to_string()]),
            &mut written,
        );
        keys(
            &service(
                Some(10),
                10_000_000_000,
                Some("s"),
                &crate::hist::summary(&[0; crate::wire::RUNQ_BUCKETS as usize]),
            ),
            &mut written,
        );
        let mut methods = Methods::default();
        methods.add(&e, None);
        let rows = crate::methods::rows(methods.total(), |_| "s".to_string());
        keys(&method(None, 1, Some("s"), &rows[0]), &mut written);
        let counters = Counters::zero();
        keys(&health(None, &counters, 1, Some((1.0, 2))), &mut written);
        for key in written {
            let (kind, field) = key.split_once('.').unwrap();
            if field == "type" {
                continue;
            }
            let record = &described["records"][kind];
            // Nested objects are described by their parent, except `time`.
            let top = field.split('.').next().unwrap();
            assert!(
                record.get(field).is_some() || (record.get(top).is_some() && top != "time"),
                "`{key}` is written but not described"
            );
        }
    }
}
