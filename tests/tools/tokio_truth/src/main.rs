//! An HTTP/1.1 server on tokio that knows the answer, for the tokio runtime
//! adapter: it writes the same log as http_truth.c (one record per request:
//! first byte read, last byte written, time spent computing, time parked), so
//! `blame` can be checked against it with http_check.py.
//!
//!     tokio_truth PORT LOGFILE [-b BACKEND_PORT] [-p WORKER_THREADS] [-t US]
//!
//! `-p 0`: the current-thread runtime instead of the multi-thread one.
//! `-t US`: the worker kept apart (wpin=1, below) also calls the backend
//! whenever it has had no job for US, for no request.
//!
//! One task per connection reads, handles and answers its requests, as hyper
//! does. Query parameters: size=N body bytes, cpu=US spin, sleep=US (the task
//! parks on a timer, its thread goes on to other tasks), d=US (a call to the
//! backend, an http_truth server, on a connection of the task's own), dp=US
//! (the same call on a pooled connection, as hyper's client makes it: a task
//! of its own has the connection, is sent the call and hands the answer
//! back, and is told when the answer is let go of), cpu2=US spin after
//! those, in that order. yields=N, after the first spin: the task gives its
//! thread up N times (tokio::task::yield_now), to be run again after the
//! others that wait for one. swakes=N, after those: N times the task wakes
//! itself and returns Pending, as yield_now does outside tokio
//! (futures-lite's): woken while it runs, it is scheduled again when the
//! poll is over.
//!
//! Spawned tasks, before cpu2: rtkids=N tasks on a runtime the request
//! builds on the blocking pool, polled once and let go of when it drops
//! that runtime; dkids=N tasks let go of as they are spawned,
//! each spinning kcpu=US; kids=N tasks (tokio::spawn), each spinning
//! kcpu=US and, with kfsync=KB, appending KB to a file and flushing it to
//! disk (blocking its thread); with knest=1 each spawns one more that does
//! the same. The handler waits for them all. blk=N closures run on the
//! blocking pool (tokio::task::spawn_blocking), each spinning bcpu=US and,
//! with bfsync=KB, appending and flushing as above; the handler waits for
//! them too. bg=US spawns one more that
//! waits 5 ms, then spins US: after the response, so none of it is the
//! request's, unless the handler was kept from answering that long: what
//! that task had computed when the response was written is counted with the
//! spawned tasks' CPU, as it happened. For such requests a second record (type 3) holds what the
//! spawned tasks did: the CPU of their spins, their write-and-flush time,
//! and how many were spawned. For requests that wait on something, a record
//! (type 5) holds how long the handler's task waited on each kind: tasks it
//! spawned (their join handles), the blocking pool, a timer, the backend.
//!
//! Work behind a channel, after the blocking pool: wsleep=US, wdisk=KB,
//! wdown=US hand a job to one of the tasks started with the server (not by
//! the request) and await its answer; that task sleeps US, has the blocking
//! pool append KB to a file and flush it to disk, or calls the backend for US
//! on a connection of its own. The handler's wait is a wait on a task (in
//! the type 5 record); a record of type 7 holds how long the task it waited
//! for was waiting for the write and the flush, asleep and waiting for the
//! backend. wpin=1: the job goes to one task kept apart from the others, the
//! same one for every request that says so. wreuse=US, before those: that
//! task is handed a job of making a channel, waiting on it until its sender
//! goes and dropping it; then the handler makes a channel of the same kind
//! (where that one was: the allocator hands back what was just freed), has a
//! task of its own receive on it, sends before that task was polled, and
//! sleeps US. The task kept apart did nothing for this request after its
//! answer; a call it makes meanwhile is for whoever handed it that job.
//!
//! The CPU logged for a request that spins is all its connection's task took
//! from the request's first data to the response's last write, not the spins
//! alone (see `Metered`); 0 for a request that does not spin.
//!
//! Wall clock readings go through the vDSO and a thread's CPU clock is read
//! without waiting, so the server makes no blocking system calls beyond its
//! socket calls. The log is written on SIGTERM or SIGINT.

use std::{
    future::Future,
    io::Write as _,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    signal::unix::{signal, SignalKind},
};

const REC_REQ: u8 = 1;
const REC_HELP: u8 = 3;
const REC_WAIT: u8 = 5;
/// What the task the handler waited for was itself waiting for.
const REC_BEHIND: u8 = 7;
const F_DOWN: u16 = 8;

/// `struct rec` of http_truth.c.
#[derive(Default)]
struct Rec {
    flags: u16,
    t0: u64,
    t1: u64,
    port: u32,
    seq: u32,
    cpu: u64,
    blk: u64,
    tdeq: u64,
    tdown: u64,
    /// What the tasks it spawned did; `spawned` 0: none.
    help_cpu: u64,
    help_io: u64,
    spawned: u64,
    /// How long the handler's task waited: on the tasks it spawned, on the
    /// blocking pool, on a timer, on the backend.
    wait_task: u64,
    wait_blocking: u64,
    wait_sleep: u64,
    wait_net: u64,
    /// What the worker it waited for waited for: the disk, a timer, the backend.
    behind: Option<[u64; 3]>,
}

impl Rec {
    fn write(&self, out: &mut Vec<u8>) {
        self.write_as(out, REC_REQ, [self.cpu, self.blk, self.tdeq, self.tdown]);
        if self.spawned > 0 {
            self.write_as(
                out,
                REC_HELP,
                [self.help_cpu, self.help_io, self.spawned, 0],
            );
        }
        let waits = [
            self.wait_task,
            self.wait_blocking,
            self.wait_sleep,
            self.wait_net,
        ];
        if waits.iter().any(|&w| w > 0) {
            self.write_as(out, REC_WAIT, waits);
        }
        if let Some([disk, sleep, down]) = self.behind {
            self.write_as(out, REC_BEHIND, [disk, sleep, down, 0]);
        }
    }

    fn write_as(&self, out: &mut Vec<u8>, kind: u8, values: [u64; 4]) {
        out.extend([kind, 0]);
        out.extend(self.flags.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        for value in [self.t0, self.t1] {
            out.extend(value.to_le_bytes());
        }
        out.extend(self.port.to_le_bytes());
        out.extend(self.seq.to_le_bytes());
        for value in values {
            out.extend(value.to_le_bytes());
        }
        out.extend(0u64.to_le_bytes());
    }
}

static LOG: Mutex<Vec<Rec>> = Mutex::new(Vec::new());

/// CLOCK_BOOTTIME, the clock the kernel side stamps events with.
fn now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec to write to.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// CPU time this thread has used, in ns.
fn thread_cpu_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec to write.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Compute for `us` microseconds of this thread's CPU, without a system call
/// in between; the CPU it took. Timed by the thread's CPU clock, not the wall
/// clock: time the thread was preempted is not computing, and counting it
/// would make a run-queue wait read as CPU.
fn spin(us: i64) -> u64 {
    spin_into(us, None)
}

/// The same, saying in `done` how far it has come (ns of CPU), for whoever
/// wants to know while it runs.
fn spin_into(us: i64, done: Option<&AtomicU64>) -> u64 {
    if us <= 0 {
        return 0;
    }
    let want = us as u64 * 1000;
    let start = thread_cpu_ns();
    loop {
        let did = thread_cpu_ns() - start;
        if let Some(done) = done {
            done.store(did, Ordering::Relaxed);
        }
        if did >= want {
            return did;
        }
        std::hint::spin_loop();
    }
}

/// Files to append to and flush, one per spawned task at a time.
static SYNC_FILES: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
static SYNC_DIR: Mutex<String> = Mutex::new(String::new());

/// Append `kb` to a file and flush it to disk: the time it took, and the CPU
/// it took (in the kernel: on a virtual machine's disk 100 to 250 us for 4
/// KiB, which the agent counts, rightly, as the task's CPU). On one thread
/// throughout: nothing in it awaits.
fn write_and_flush(kb: i64) -> (u64, u64) {
    if kb <= 0 {
        return (0, 0);
    }
    let pooled = SYNC_FILES.lock().unwrap().pop();
    let mut file = pooled.unwrap_or_else(|| {
        let n = now();
        let path = format!("{}.sync{n}", SYNC_DIR.lock().unwrap());
        let file = std::fs::File::create(&path).expect("sync file");
        let _ = std::fs::remove_file(&path);
        file
    });
    let data = vec![b'x'; kb as usize * 1024];
    let start = Instant::now();
    let cpu = thread_cpu_ns();
    let _ = file.write_all(&data);
    let _ = file.sync_all();
    let used = thread_cpu_ns() - cpu;
    let took = start.elapsed().as_nanos() as u64;
    SYNC_FILES.lock().unwrap().push(file);
    (took, used)
}

/// Work for one of the tasks started with the server, and where its answer
/// goes: how long it waited for the flush, was asleep, waited for the backend.
struct Job {
    reuse: bool,
    sleep_us: i64,
    disk_kb: i64,
    down_us: i64,
    reply: tokio::sync::oneshot::Sender<[u64; 3]>,
}

/// The workers that have no job: more than the load has connections, so a job
/// never waits for one.
static WORKERS: Mutex<Vec<tokio::sync::mpsc::UnboundedSender<Job>>> = Mutex::new(Vec::new());
const WORKER_TASKS: usize = 64;
/// The worker kept apart (wpin=1).
static PINNED: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Job>>> = Mutex::new(None);

async fn worker(
    mut jobs: tokio::sync::mpsc::UnboundedReceiver<Job>,
    backend: Option<u16>,
    tick: Option<Duration>,
) {
    let mut down = None;
    loop {
        let job = match tick {
            Some(every) => match tokio::time::timeout(every, jobs.recv()).await {
                Ok(job) => job,
                Err(_) => {
                    if let Some(backend) = backend {
                        call(&mut down, backend, 1000).await;
                    }
                    continue;
                }
            },
            None => jobs.recv().await,
        };
        let Some(job) = job else { break };
        let mut did = [0u64; 3];
        if job.reuse {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                drop(tx);
            });
            let _ = rx.recv().await;
            drop(rx);
        }
        if job.disk_kb > 0 {
            let kb = job.disk_kb;
            did[0] = tokio::task::spawn_blocking(move || write_and_flush(kb).0)
                .await
                .unwrap_or(0);
        }
        if job.sleep_us > 0 {
            let before = Instant::now();
            tokio::time::sleep(Duration::from_micros(job.sleep_us as u64)).await;
            did[1] = before.elapsed().as_nanos() as u64;
        }
        if let (true, Some(backend)) = (job.down_us > 0, backend) {
            let before = Instant::now();
            if call(&mut down, backend, job.down_us).await {
                did[2] = before.elapsed().as_nanos() as u64;
            }
        }
        let _ = job.reply.send(did);
    }
}

/// What a spawned task did: (CPU, write-and-flush time, tasks it spawned).
fn kid(
    cpu: i64,
    fsync_kb: i64,
    nest: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = (u64, u64, u64)> + Send>> {
    Box::pin(async move {
        let child = nest.then(|| tokio::spawn(kid(cpu, fsync_kb, false)));
        let c = spin(cpu);
        let (io, in_kernel) = write_and_flush(fsync_kb);
        let mut did = (c + in_kernel, io, u64::from(nest));
        if let Some(child) = child {
            let (c, io, n) = child.await.unwrap_or_default();
            did = (did.0 + c, did.1 + io, did.2 + n);
        }
        did
    })
}

fn param(path: &str, name: &str) -> i64 {
    path.split_once('?')
        .and_then(|(_, query)| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| *key == name)
        })
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(-1)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// What the task that has a pooled connection is sent.
enum Pooled {
    /// The call, and where its answer goes: when the call was written and
    /// when its answer was read, as the task saw it.
    Call(i64, tokio::sync::oneshot::Sender<Option<(u64, u64)>>),
    /// The answer was let go of: nothing to do, but the task is woken.
    Idle,
}

/// The pooled connections no request has.
static POOL: Mutex<Vec<tokio::sync::mpsc::UnboundedSender<Pooled>>> = Mutex::new(Vec::new());

async fn pooled_conn(mut calls: tokio::sync::mpsc::UnboundedReceiver<Pooled>, backend: u16) {
    let mut down = None;
    while let Some(sent) = calls.recv().await {
        if let Pooled::Call(us, reply) = sent {
            let sent = now();
            let ok = call(&mut down, backend, us).await;
            let _ = reply.send(ok.then(|| (sent, now())));
        }
    }
}

/// One call to the backend on a pooled connection: when it was written and
/// answered (the handler's own wait is longer, by what the two tasks waited
/// to be run); `None` if it failed. The
/// request that finds none free starts one, whose task outlives it. The
/// task is woken twice between two calls, by the request that lets go of
/// the answer and by the next that sends its call: a runtime that schedules
/// it once for both says only who woke it first.
async fn pooled_call(backend: u16, us: i64) -> Option<(u64, u64)> {
    let free = POOL.lock().unwrap().pop();
    let conn = free.unwrap_or_else(|| {
        let (to, calls) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(pooled_conn(calls, backend));
        to
    });
    let (reply, answer) = tokio::sync::oneshot::channel();
    if conn.send(Pooled::Call(us, reply)).is_err() {
        return None;
    }
    let times = answer.await.ok().flatten();
    let _ = conn.send(Pooled::Idle);
    POOL.lock().unwrap().push(conn);
    times
}

/// One call to the backend on the task's own connection; false if it failed.
async fn call(down: &mut Option<TcpStream>, backend: u16, us: i64) -> bool {
    if down.is_none() {
        match TcpStream::connect(("127.0.0.1", backend)).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                *down = Some(stream);
            }
            Err(_) => return false,
        }
    }
    let stream = down.as_mut().unwrap();
    let query = format!("GET /x?sleep={us}&size=100 HTTP/1.1\r\nHost: b\r\n\r\n");
    if stream.write_all(query.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return false,
        }
        let Some(head) = find(&buf, b"\r\n\r\n") else {
            continue;
        };
        let length = find(&buf[..head], b"Content-Length: ")
            .map(|at| &buf[at + 16..head])
            .map(|rest| &rest[..find(rest, b"\r").unwrap_or(rest.len())])
            .and_then(|digits| {
                std::str::from_utf8(digits)
                    .ok()?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
            .unwrap_or(0);
        if buf.len() >= head + 4 + length {
            return true;
        }
    }
}

/// The CPU a task has taken: what its polls took, each by the CPU clock of
/// the thread it ran on (a poll runs on one thread from start to end, and the
/// thread runs nothing else meanwhile).
#[derive(Default)]
struct TaskCpu {
    /// Of the polls that are over.
    total: AtomicU64,
    /// The thread's CPU clock when the poll under way started.
    poll_start: AtomicU64,
}

impl TaskCpu {
    /// Up to now; asked from inside the task.
    fn so_far(&self) -> u64 {
        self.total.load(Ordering::Relaxed) + thread_cpu_ns()
            - self.poll_start.load(Ordering::Relaxed)
    }
}

/// A task whose CPU is counted in `cpu`: all of it, with its calls into the
/// kernel and what the runtime does for it inside its polls, which are the
/// request's CPU as much as its spins (some 60 to 100 us a request).
struct Metered<F> {
    inner: Pin<Box<F>>,
    cpu: Arc<TaskCpu>,
}

impl<F: Future> Future for Metered<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let start = thread_cpu_ns();
        self.cpu.poll_start.store(start, Ordering::Relaxed);
        let out = self.inner.as_mut().poll(cx);
        self.cpu
            .total
            .fetch_add(thread_cpu_ns() - start, Ordering::Relaxed);
        out
    }
}

/// A connection accepted: over TLS when the server has a certificate.
async fn accepted(stream: TcpStream, backend: Option<u16>, cpu: Arc<TaskCpu>) {
    let port = stream.peer_addr().map_or(0, |addr| u32::from(addr.port()));
    let _ = stream.set_nodelay(true);
    #[cfg(feature = "tls")]
    if let Some(acceptor) = tls::acceptor() {
        if let Ok(stream) = acceptor.accept(stream).await {
            serve(stream, port, backend, true, cpu).await;
        }
        return;
    }
    serve(stream, port, backend, false, cpu).await;
}

/// All of `head` then `body`, handed over as a list of buffers (a vectored
/// write) as far as the stream takes them: the head cut into `pieces` of
/// them (1: whole), then the body.
async fn write_all_vectored<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
    pieces: usize,
) -> bool {
    let each = head.len().div_ceil(pieces.clamp(1, 60)).max(1);
    let mut parts: Vec<&[u8]> = head.chunks(each).collect();
    parts.push(body);
    let mut first = 0;
    while first < parts.len() {
        let slices: Vec<_> = parts[first..]
            .iter()
            .map(|part| std::io::IoSlice::new(part))
            .collect();
        let mut n = match stream.write_vectored(&slices).await {
            Ok(n) if n > 0 => n,
            _ => return false,
        };
        while first < parts.len() && n >= parts[first].len() {
            n -= parts[first].len();
            first += 1;
        }
        if first < parts.len() {
            parts[first] = &parts[first][n..];
        }
    }
    stream.flush().await.is_ok()
}

/// With the `tls` feature and TLS_CERT and TLS_KEY set (PEM files), the
/// server speaks HTTPS through rustls (tokio-rustls). A request starts when
/// its plaintext is read and ends when its answer is handed to TLS, as
/// without TLS.
#[cfg(feature = "tls")]
mod tls {
    use std::sync::{Arc, OnceLock};

    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use tokio_rustls::{rustls::ServerConfig, TlsAcceptor};

    pub fn acceptor() -> Option<TlsAcceptor> {
        static ACCEPTOR: OnceLock<Option<TlsAcceptor>> = OnceLock::new();
        ACCEPTOR
            .get_or_init(|| {
                let cert = std::env::var("TLS_CERT").ok()?;
                let key = std::env::var("TLS_KEY").ok()?;
                let certs = CertificateDer::pem_file_iter(cert)
                    .expect("TLS_CERT")
                    .map(|c| c.expect("certificate"))
                    .collect();
                let key = PrivateKeyDer::from_pem_file(key).expect("TLS_KEY");
                let config = ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .expect("certificate and key");
                Some(TlsAcceptor::from(Arc::new(config)))
            })
            .clone()
    }
}

/// The bytes answers are cut from.
static BODY: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| vec![b'x'; 1 << 20]);

/// `vectored`: answer with the head and the body as two buffers of one write
/// (over TLS: rustls is then handed a list of them), not as one.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    port: u32,
    backend: Option<u16>,
    vectored: bool,
    cpu: Arc<TaskCpu>,
) {
    let mut down = None;
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let body: &[u8] = &BODY;
    let mut seq = 0u32;
    loop {
        // A request starts at the read that brings its first byte.
        let mut start = 0;
        let mut cpu_start = 0;
        let head = loop {
            if let Some(end) = find(&buf, b"\r\n\r\n") {
                break end + 4;
            }
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => {
                    if buf.is_empty() {
                        start = now();
                        cpu_start = cpu.so_far();
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                _ => return,
            }
        };
        let line = String::from_utf8_lossy(&buf[..head]).into_owned();
        buf.drain(..head);
        let path = line.split(' ').nth(1).unwrap_or("/");

        let mut rec = Rec {
            t0: start,
            port,
            seq,
            ..Rec::default()
        };
        let mut computes = spin(param(path, "cpu")) > 0;
        for _ in 0..param(path, "yields") {
            tokio::task::yield_now().await;
        }
        for _ in 0..param(path, "swakes") {
            let mut woke = false;
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut woke, true) {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
        }
        let us = param(path, "sleep");
        if us > 0 {
            let before = Instant::now();
            tokio::time::sleep(Duration::from_micros(us as u64)).await;
            rec.blk += before.elapsed().as_nanos() as u64;
            rec.wait_sleep += before.elapsed().as_nanos() as u64;
        }
        let us = param(path, "d");
        if let (true, Some(backend)) = (us >= 0, backend) {
            rec.flags = F_DOWN;
            rec.tdeq = now();
            if call(&mut down, backend, us).await {
                rec.tdown = now();
                rec.blk += rec.tdown - rec.tdeq;
                rec.wait_net += rec.tdown - rec.tdeq;
            }
        }
        let us = param(path, "dp");
        if let (true, Some(backend)) = (us >= 0, backend) {
            rec.flags = F_DOWN;
            let before = now();
            if let Some((sent, answered)) = pooled_call(backend, us).await {
                rec.tdeq = sent;
                rec.tdown = answered;
                rec.blk += now() - before;
            }
        }
        // dkids=N: N tasks spawned and let go of (their join handles
        // dropped), each spinning kcpu=US; nobody waits for them, and tokio
        // frees each one inside its last poll.
        let detached = param(path, "dkids");
        if detached > 0 {
            let cpu = param(path, "kcpu");
            for _ in 0..detached {
                drop(tokio::spawn(async move {
                    spin(cpu);
                }));
            }
            rec.spawned += detached as u64;
        }
        // rtkids=N: a runtime of the request's own, on the blocking pool,
        // with N tasks that wait for ever; each is polled once, then the
        // runtime is dropped, and its shutdown lets go of them outside any
        // poll of theirs.
        let rt_kids = param(path, "rtkids");
        if rt_kids > 0 {
            let _ = tokio::task::spawn_blocking(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                for _ in 0..rt_kids {
                    drop(rt.spawn(std::future::pending::<()>()));
                }
                rt.block_on(async {
                    for _ in 0..2 {
                        tokio::task::yield_now().await;
                    }
                });
            })
            .await;
            rec.spawned += rt_kids as u64;
        }
        let kids = param(path, "kids");
        if kids > 0 {
            let (cpu, fsync_kb, nest) = (
                param(path, "kcpu"),
                param(path, "kfsync"),
                param(path, "knest") > 0,
            );
            let handles: Vec<_> = (0..kids)
                .map(|_| tokio::spawn(kid(cpu, fsync_kb, nest)))
                .collect();
            rec.spawned += kids as u64;
            let waiting = Instant::now();
            for handle in handles {
                let (c, io, n) = handle.await.unwrap_or_default();
                rec.help_cpu += c;
                rec.help_io += io;
                rec.spawned += n;
            }
            rec.wait_task += waiting.elapsed().as_nanos() as u64;
        }
        let blocking = param(path, "blk");
        if blocking > 0 {
            let (cpu, fsync_kb) = (param(path, "bcpu"), param(path, "bfsync"));
            let handles: Vec<_> = (0..blocking)
                .map(|_| {
                    tokio::task::spawn_blocking(move || {
                        let c = spin(cpu);
                        let (io, in_kernel) = write_and_flush(fsync_kb);
                        (c + in_kernel, io)
                    })
                })
                .collect();
            rec.spawned += blocking as u64;
            let waiting = Instant::now();
            for handle in handles {
                let (c, io) = handle.await.unwrap_or_default();
                rec.help_cpu += c;
                rec.help_io += io;
            }
            rec.wait_blocking += waiting.elapsed().as_nanos() as u64;
        }
        let (sleep_us, disk_kb, down_us) = (
            param(path, "wsleep"),
            param(path, "wdisk"),
            param(path, "wdown"),
        );
        let (pinned, reuse_us) = (param(path, "wpin") > 0, param(path, "wreuse"));
        let jobs = [(reuse_us > 0, 0, 0, 0), (false, sleep_us, disk_kb, down_us)];
        for (reuse, sleep_us, disk_kb, down_us) in jobs {
            if !reuse && sleep_us <= 0 && disk_kb <= 0 && down_us <= 0 {
                continue;
            }
            let free = if pinned {
                PINNED.lock().unwrap().clone()
            } else {
                WORKERS.lock().unwrap().pop()
            };
            if let Some(to) = free {
                let (reply, answer) = tokio::sync::oneshot::channel();
                let waiting = Instant::now();
                let _ = to.send(Job {
                    reuse,
                    sleep_us,
                    disk_kb,
                    down_us,
                    reply,
                });
                if let Ok(did) = answer.await {
                    rec.wait_task += waiting.elapsed().as_nanos() as u64;
                    if !reuse {
                        rec.behind = Some(did);
                    }
                }
                if !pinned {
                    WORKERS.lock().unwrap().push(to);
                }
            }
            if reuse {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
                let receiver = tokio::spawn(async move { rx.recv().await.unwrap_or(0) });
                let _ = tx.send(1);
                let _ = receiver.await;
                let before = Instant::now();
                tokio::time::sleep(Duration::from_micros(reuse_us as u64)).await;
                rec.wait_sleep += before.elapsed().as_nanos() as u64;
            }
        }
        let us = param(path, "bg");
        let left_behind = (us > 0).then(|| Arc::new(AtomicU64::new(0)));
        if let Some(came) = left_behind.clone() {
            rec.spawned += 1;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                spin_into(us, Some(&came));
            });
        }
        computes |= spin(param(path, "cpu2")) > 0;
        let size = match param(path, "size") {
            n if n < 0 => 64,
            n => (n as usize).min(body.len()),
        };
        let head = format!("HTTP/1.1 200 OK\r\nServer: tt\r\nContent-Length: {size}\r\n\r\n");
        // pieces=N: the head in N buffers of one write, whatever the stream.
        let pieces = param(path, "pieces").max(0) as usize;
        if vectored || pieces > 0 {
            if !write_all_vectored(&mut stream, head.as_bytes(), &body[..size], pieces).await {
                return;
            }
        } else {
            let mut response = head.into_bytes();
            response.extend_from_slice(&body[..size]);
            if stream.write_all(&response).await.is_err() {
                return;
            }
        }
        // What the task left behind had computed by now was the request's.
        if let Some(came) = left_behind {
            rec.help_cpu += came.load(Ordering::Relaxed);
        }
        if computes {
            rec.cpu = cpu.so_far() - cpu_start;
        }
        rec.t1 = now();
        LOG.lock().unwrap().push(rec);
        seq += 1;
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: tokio_truth PORT LOGFILE [-b BACKEND_PORT] [-p WORKER_THREADS] [-t US]");
        std::process::exit(2);
    }
    let port: u16 = args[1].parse().expect("PORT");
    let log_path = args[2].clone();
    *SYNC_DIR.lock().unwrap() = log_path.clone();
    let mut backend = None;
    let mut workers = None;
    let mut tick = None;
    for pair in args[3..].chunks(2) {
        match (pair[0].as_str(), pair.get(1)) {
            ("-b", Some(value)) => backend = value.parse().ok(),
            ("-p", Some(value)) => workers = value.parse().ok(),
            ("-t", Some(value)) => tick = value.parse().ok().map(Duration::from_micros),
            _ => {}
        }
    }
    // -p 0: the current-thread runtime, all tasks on the main thread.
    let mut builder = if workers == Some(0) {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    builder.enable_all();
    if let Some(workers) = workers.filter(|&n| n > 0) {
        builder.worker_threads(workers);
    }
    let runtime = builder.build().expect("runtime");
    runtime.block_on(async move {
        for kind in [SignalKind::terminate(), SignalKind::interrupt()] {
            let log_path = log_path.clone();
            tokio::spawn(async move {
                signal(kind).expect("signal handler").recv().await;
                let mut out = Vec::new();
                for rec in LOG.lock().unwrap().iter() {
                    rec.write(&mut out);
                }
                let _ = std::fs::File::create(&log_path).and_then(|mut file| file.write_all(&out));
                std::process::exit(0);
            });
        }
        for _ in 0..WORKER_TASKS {
            let (to, jobs) = tokio::sync::mpsc::unbounded_channel();
            WORKERS.lock().unwrap().push(to);
            tokio::spawn(worker(jobs, backend, None));
        }
        let (to, jobs) = tokio::sync::mpsc::unbounded_channel();
        *PINNED.lock().unwrap() = Some(to);
        tokio::spawn(worker(jobs, backend, tick));
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("listen");
        loop {
            if let Ok((stream, _)) = listener.accept().await {
                let cpu = Arc::new(TaskCpu::default());
                tokio::spawn(Metered {
                    inner: Box::pin(accepted(stream, backend, cpu.clone())),
                    cpu,
                });
            }
        }
    });
}
