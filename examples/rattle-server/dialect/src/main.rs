// An HTTP/1.1 server in Rattle, one thread per connection: what blame tells
// about a service in a language it has never heard of. The same file is Rust
// (a `.rs` file is Rattle's Rust dialect), so `rustc` builds it too. In the
// dialect a bad index or an overflow ends the whole program (in Rust, the
// thread); ../native has the server in plain Rattle, where each has a proof
// instead.
//
//   server -role front   -addr PORT -backend PORT -file PATH -log FILE
//   server -role backend -addr PORT -log FILE
//
// front:
//   GET  /compute   2 ms of computing
//   GET  /lock      waits for a mutex, then computes 1 ms holding it
//   POST /save      writes 16 KB to PATH and flushes it (fsync)
//                   (its body may be chunked: the decoder is hyper's, see below)
//   GET  /backend   asks the backend (GET /sleep) over a connection of its own
// backend:
//   GET  /sleep     sleeps 5 ms
// both:
//   GET  /quit      writes what the server measured to FILE, and ends it
//
// Each request's traceparent is passed on. What a server measured itself is one
// line per request, as the thread-server example writes it:
//
//   T <trace id> <route> wall=<ns> cpu=<ns> runq=<ns> [lock=<ns>] [save=<ns>] [backend=<ns>] [sleep=<ns>]
//
// wall is from the request read to the answer about to be written; cpu is the
// handling thread's own CPU time in it (CLOCK_THREAD_CPUTIME_ID), runq its time
// waiting for a CPU (the second field of /proc/thread-self/schedstat). What is
// left, wall - cpu - runq, the thread was asleep.

use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Shared {
    front: bool,
    backend_port: u16,
    save_path: String,
    log_path: String,
    hot: Mutex<u64>,
    records: Mutex<Vec<String>>,
}

fn compute(ns: u128) {
    let start = Instant::now();
    while start.elapsed().as_nanos() < ns {}
}

fn number(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for &b in bytes {
        if b < b'0' || b > b'9' {
            break;
        }
        value = value * 10 + (b - b'0') as u64;
    }
    value
}

const CLOCK_THREAD_CPUTIME_ID: u32 = 3;

/// The thread's CPU time, in ns. Rattle has no libc and makes the system call
/// itself; built by rustc (whose target_env is never empty) it is libc's.
#[cfg(target_env = "")]
fn thread_cpu() -> u64 {
    let mut time = [0u8; 16];
    std::os::linux::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut time);
    let mut seconds = [0u8; 8];
    let mut nanos = [0u8; 8];
    seconds.copy_from_slice(&time[..8]);
    nanos.copy_from_slice(&time[8..]);
    u64::from_le_bytes(seconds) * 1_000_000_000 + u64::from_le_bytes(nanos)
}

#[cfg(not(target_env = ""))]
fn thread_cpu() -> u64 {
    unsafe extern "C" {
        fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
    }
    let mut time = [0i64; 2];
    unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID as i32, &mut time) };
    time[0] as u64 * 1_000_000_000 + time[1] as u64
}

/// The thread's time waiting for a CPU, in ns.
fn run_queue() -> u64 {
    let mut text = [0u8; 96];
    let mut n = 0;
    if let Ok(mut file) = File::open("/proc/thread-self/schedstat") {
        n = file.read(&mut text).unwrap_or(0);
    }
    let mut space = 0;
    while space < n && text[space] != b' ' {
        space += 1;
    }
    if space + 1 >= n {
        return 0;
    }
    number(&text[space + 1..n])
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// A header's value, without the spaces before it. Names are matched as written.
fn header<'a>(head: &'a [u8], name: &[u8]) -> &'a [u8] {
    match find(head, name) {
        None => &head[..0],
        Some(at) => {
            let mut from = at + name.len();
            while from < head.len() && head[from] == b' ' {
                from += 1;
            }
            let mut to = from;
            while to < head.len() && head[to] != b'\r' {
                to += 1;
            }
            &head[from..to]
        }
    }
}

// The chunked body decoder of hyper 0.14.9 (src/proto/h1/decode.rs), as it was
// before the fix for CVE-2021-32714: a chunk size of more than 16 hex digits
// overflows `size`. The states, the matches and the arithmetic are hyper's; its
// asynchronous reader is a slice and a position here, and its io::Error a text.
// hyper is Copyright (c) 2014-2021 Sean McArthur, under the MIT licence in
// ../../LICENSE-hyper. Not for use: ../../native has it with the fix.

#[derive(Clone, Copy, PartialEq)]
enum ChunkedState {
    Size,
    SizeLws,
    Extension,
    SizeLf,
    Body,
    BodyCr,
    BodyLf,
    Trailer,
    TrailerLf,
    EndCr,
    EndLf,
    End,
}

const EOF: &str = "unexpected EOF during chunk size line";

fn byte(input: &[u8], at: &mut usize) -> Option<u8> {
    if *at < input.len() {
        let b = input[*at];
        *at += 1;
        Some(b)
    } else {
        None
    }
}

fn read_size(input: &[u8], at: &mut usize, size: &mut u64) -> Result<ChunkedState, &'static str> {
    let radix = 16;
    let b = match byte(input, at) {
        Some(b) => b,
        None => return Err(EOF),
    };
    match b {
        b'0'..=b'9' => {
            *size *= radix;
            *size += (b - b'0') as u64;
        }
        b'a'..=b'f' => {
            *size *= radix;
            *size += (b + 10 - b'a') as u64;
        }
        b'A'..=b'F' => {
            *size *= radix;
            *size += (b + 10 - b'A') as u64;
        }
        b'\t' | b' ' => return Ok(ChunkedState::SizeLws),
        b';' => return Ok(ChunkedState::Extension),
        b'\r' => return Ok(ChunkedState::SizeLf),
        _ => return Err("Invalid chunk size line: Invalid Size"),
    }
    Ok(ChunkedState::Size)
}

fn read_size_lws(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\t') | Some(b' ') => Ok(ChunkedState::SizeLws),
        Some(b';') => Ok(ChunkedState::Extension),
        Some(b'\r') => Ok(ChunkedState::SizeLf),
        Some(_) => Err("Invalid chunk size linear white space"),
    }
}

fn read_extension(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::SizeLf),
        Some(_) => Ok(ChunkedState::Extension),
    }
}

fn read_size_lf(input: &[u8], at: &mut usize, size: u64) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => {
            if size == 0 {
                Ok(ChunkedState::EndCr)
            } else {
                Ok(ChunkedState::Body)
            }
        }
        Some(_) => Err("Invalid chunk size LF"),
    }
}

fn read_body(
    input: &[u8],
    at: &mut usize,
    rem: &mut u64,
    body: &mut Vec<u8>,
) -> Result<ChunkedState, &'static str> {
    // cap remaining bytes at the max capacity of usize
    let rem_cap = if *rem > usize::MAX as u64 { usize::MAX } else { *rem as usize };

    let to_read = rem_cap;
    let left = input.len() - *at;
    let count = if to_read < left { to_read } else { left };

    if count == 0 {
        *rem = 0;
        return Err("end of file before message length reached");
    }
    body.extend_from_slice(&input[*at..*at + count]);
    *at += count;
    *rem -= count as u64;

    if *rem > 0 {
        Ok(ChunkedState::Body)
    } else {
        Ok(ChunkedState::BodyCr)
    }
}

fn read_body_cr(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::BodyLf),
        Some(_) => Err("Invalid chunk body CR"),
    }
}

fn read_body_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::Size),
        Some(_) => Err("Invalid chunk body LF"),
    }
}

fn read_trailer(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::TrailerLf),
        Some(_) => Ok(ChunkedState::Trailer),
    }
}

fn read_trailer_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::EndCr),
        Some(_) => Err("Invalid trailer end LF"),
    }
}

fn read_end_cr(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::EndLf),
        Some(_) => Ok(ChunkedState::Trailer),
    }
}

fn read_end_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::End),
        Some(_) => Err("Invalid chunk end LF"),
    }
}

fn step(
    state: ChunkedState,
    input: &[u8],
    at: &mut usize,
    size: &mut u64,
    body: &mut Vec<u8>,
) -> Result<ChunkedState, &'static str> {
    match state {
        ChunkedState::Size => read_size(input, at, size),
        ChunkedState::SizeLws => read_size_lws(input, at),
        ChunkedState::Extension => read_extension(input, at),
        ChunkedState::SizeLf => read_size_lf(input, at, *size),
        ChunkedState::Body => read_body(input, at, size, body),
        ChunkedState::BodyCr => read_body_cr(input, at),
        ChunkedState::BodyLf => read_body_lf(input, at),
        ChunkedState::Trailer => read_trailer(input, at),
        ChunkedState::TrailerLf => read_trailer_lf(input, at),
        ChunkedState::EndCr => read_end_cr(input, at),
        ChunkedState::EndLf => read_end_lf(input, at),
        ChunkedState::End => Ok(ChunkedState::End),
    }
}

/// Decodes a chunked body that starts at `from` in `pending`, reading more of the stream as the decoder comes
/// to the end of what is there. Returns where the body ends; None if the body is wrong or the stream ends in it.
fn read_chunked(stream: &mut TcpStream, pending: &mut Vec<u8>, from: usize) -> Option<usize> {
    let mut chunk = [0u8; 4096];
    let mut state = ChunkedState::Size;
    let mut size = 0u64;
    let mut at = from;
    let mut body: Vec<u8> = Vec::new();
    while state != ChunkedState::End {
        if at >= pending.len() {
            // hyper's reader would wait here; an end of the stream is left for the decoder to refuse.
            let n = stream.read(&mut chunk).unwrap_or(0);
            pending.extend_from_slice(&chunk[..n]);
        }
        match step(state, pending, &mut at, &mut size, &mut body) {
            Ok(next) => state = next,
            Err(_) => return None,
        }
    }
    Some(at)
}

/// Reads one message with its body into `pending`, and returns its head. None at the end of the stream.
fn read_message(stream: &mut TcpStream, pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find(pending, b"\r\n\r\n") {
            let head: Vec<u8> = pending[..end + 4].to_vec();
            if find(header(&head, b"Transfer-Encoding:"), b"chunked").is_some() {
                let at = read_chunked(stream, pending, end + 4)?;
                let rest: Vec<u8> = pending[at..].to_vec();
                *pending = rest;
                return Some(head);
            }
            let length = number(header(&head, b"Content-Length:")) as usize;
            while pending.len() < end + 4 + length {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    return None;
                }
                pending.extend_from_slice(&chunk[..n]);
            }
            let rest: Vec<u8> = pending[end + 4 + length..].to_vec();
            *pending = rest;
            return Some(head);
        }
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            return None;
        }
        pending.extend_from_slice(&chunk[..n]);
    }
}

fn text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        out.push(b as char);
    }
    out
}

fn write_records(shared: &Shared) {
    let records = shared.records.lock().unwrap();
    if let Ok(mut file) = File::create(&shared.log_path) {
        for line in records.iter() {
            let _ = file.write_all(line.as_bytes());
        }
        let _ = file.sync_all();
    }
}

fn serve(mut stream: TcpStream, shared: Arc<Shared>) {
    let _ = stream.set_nodelay(true);
    let mut pending: Vec<u8> = Vec::new();
    let mut backend: Option<TcpStream> = None;
    let mut backend_pending: Vec<u8> = Vec::new();
    let block = [b'x'; 16 << 10];
    loop {
        let head = match read_message(&mut stream, &mut pending) {
            Some(head) => head,
            None => return,
        };
        let start = Instant::now();
        let (cpu0, runq0) = (thread_cpu(), run_queue());
        let line_end = find(&head, b" HTTP/").unwrap_or(0);
        let route_start = find(&head, b" ").unwrap_or(0) + 1;
        let route = text(&head[route_start.min(line_end)..line_end]);
        let traceparent = text(header(&head, b"traceparent:"));
        let trace = if traceparent.len() >= 35 { text(&traceparent.as_bytes()[3..35]) } else { String::from("-") };
        let mut extra = String::new();
        let mut status = "200 OK";

        if route == "/quit" {
            // The answer comes last: whoever asked may end the server once it has it.
            write_records(&shared);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            process::exit(0);
        } else if shared.front && route == "/compute" {
            compute(2_000_000);
        } else if shared.front && route == "/lock" {
            let waited = Instant::now();
            let mut held = shared.hot.lock().unwrap();
            extra = format!(" lock={}", waited.elapsed().as_nanos());
            compute(1_000_000);
            *held += 1;
        } else if shared.front && route == "/save" {
            let began = Instant::now();
            if let Ok(mut file) = File::create(&shared.save_path) {
                let _ = file.write_all(&block);
                let _ = file.sync_all();
            } else {
                status = "500 Internal Server Error";
            }
            extra = format!(" save={}", began.elapsed().as_nanos());
        } else if shared.front && route == "/backend" {
            let began = Instant::now();
            if backend.is_none() {
                if let Ok(conn) = TcpStream::connect(("127.0.0.1", shared.backend_port)) {
                    let _ = conn.set_nodelay(true);
                    backend = Some(conn);
                }
            }
            let mut answered = false;
            if let Some(conn) = backend.as_mut() {
                let ask = format!("GET /sleep HTTP/1.1\r\nHost: backend\r\ntraceparent: {}\r\n\r\n", traceparent);
                if conn.write_all(ask.as_bytes()).is_ok() {
                    answered = read_message(conn, &mut backend_pending).is_some();
                }
            }
            if !answered {
                backend = None;
                status = "502 Bad Gateway";
            }
            extra = format!(" backend={}", began.elapsed().as_nanos());
        } else if !shared.front && route == "/sleep" {
            let began = Instant::now();
            thread::sleep(Duration::from_millis(5));
            extra = format!(" sleep={}", began.elapsed().as_nanos());
        } else {
            status = "404 Not Found";
        }

        let (cpu1, runq1) = (thread_cpu(), run_queue());
        let wall = start.elapsed().as_nanos();
        let record = format!("T {} {} wall={} cpu={} runq={}{}\n", trace, route, wall, cpu1 - cpu0, runq1 - runq0, extra);
        shared.records.lock().unwrap().push(record);
        let answer = format!("HTTP/1.1 {}\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\nok\n", status);
        if stream.write_all(answer.as_bytes()).is_err() {
            return;
        }
    }
}

fn main() {
    let mut role = String::new();
    let mut port = 0u16;
    let mut backend_port = 0u16;
    let mut save_path = String::new();
    let mut log_path = String::new();
    let arguments: Vec<String> = env::args().collect();
    let mut i = 1;
    while i + 1 < arguments.len() {
        let value = arguments[i + 1].clone();
        if arguments[i] == "-role" {
            role = value;
        } else if arguments[i] == "-addr" {
            port = number(value.as_bytes()) as u16;
        } else if arguments[i] == "-backend" {
            backend_port = number(value.as_bytes()) as u16;
        } else if arguments[i] == "-file" {
            save_path = value;
        } else if arguments[i] == "-log" {
            log_path = value;
        }
        i += 2;
    }
    if (role != "front" && role != "backend") || port == 0 || log_path.is_empty() {
        eprintln!("server -role front|backend -addr PORT [-backend PORT -file PATH] -log FILE");
        process::exit(2);
    }
    let shared = Arc::new(Shared {
        front: role == "front",
        backend_port,
        save_path,
        log_path,
        hot: Mutex::new(0),
        records: Mutex::new(Vec::new()),
    });
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => listener,
        Err(_) => {
            eprintln!("cannot listen on port {}", port);
            process::exit(1);
        }
    };
    loop {
        if let Ok((stream, _)) = listener.accept() {
            let shared = shared.clone();
            thread::spawn(move || serve(stream, shared));
        }
    }
}
