//! `tonic_truth front PORT BACKEND_PORT LOGFILE [WORKERS]`: an HTTP/1 server
//! whose requests call out, and say how long the call took.
//!
//! GET /c?d=US calls /x.S/U of the backend (a tonic_truth), which answers
//! after US, over one channel all requests share: one HTTP/2 connection, whose
//! task hyper wakes for every call to send and for every answer.
//!
//! GET /c2?d=US the same, of a second backend on BACKEND2 (the environment;
//! BACKEND_PORT when unset), over a channel of its own.
//!
//! GET /k?pre=US&d=US has a task spawned for the request compute for `pre`,
//! then ask the front's own listener on PORT + 1 (a line "US", answered after
//! that long) over a connection of its own, which that very task reads and
//! keeps until it has woken the handler; the handler waits on a channel.
//!
//! GET /a?d=US the call of /c, then a line appended to the file AUDIT_FILE
//! names (the environment) and flushed with `tokio::fs`, every step on the
//! blocking pool; `pre` is how long that took.
//!
//! One line per request when it is over, the trace id from its traceparent:
//!
//!     F <trace id> <path> <call ns> <pre ns>
use std::time::{Duration, Instant};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
use tonic::{client::Grpc, codegen::http::uri::PathAndQuery, transport::Channel, Request};

use crate::{spin, streams::Raw, LOG};

pub async fn serve(port: u16, backend: u16) {
    let channel = Channel::from_shared(format!("http://127.0.0.1:{backend}"))
        .unwrap()
        .connect_lazy();
    let second = std::env::var("BACKEND2")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(backend);
    let other = Channel::from_shared(format!("http://127.0.0.1:{second}"))
        .unwrap()
        .connect_lazy();
    let delay = TcpListener::bind(("127.0.0.1", port + 1)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = delay.accept().await else {
                continue;
            };
            tokio::spawn(answer_late(stream));
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(connection(stream, channel.clone(), other.clone(), port));
    }
}

/// The listener on PORT + 1: each line "US" is answered after that long.
async fn answer_late(mut stream: TcpStream) {
    let mut line = [0u8; 32];
    while let Ok(n) = stream.read(&mut line).await {
        if n == 0 {
            break;
        }
        let us = std::str::from_utf8(&line[..n])
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        tokio::time::sleep(Duration::from_micros(us)).await;
        if stream.write_all(b"ok\n").await.is_err() {
            break;
        }
    }
}

async fn connection(mut stream: TcpStream, channel: Channel, other: Channel, port: u16) {
    let audit_file = std::env::var("AUDIT_FILE").unwrap_or_default();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end);
        let target = head.split(' ').nth(1).unwrap_or("/").to_string();
        let trace = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("traceparent")
                    .then(|| value.trim().split('-').nth(1).unwrap_or("-").to_string())
            })
            .unwrap_or_else(|| "-".into());
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let arg = |key: &str| {
            query
                .split('&')
                .find_map(|pair| {
                    let (name, value) = pair.split_once('=')?;
                    if name == key {
                        value.parse::<u64>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0)
        };
        let (call, pre) = match path {
            "/c" => (call_backend(&channel, arg("d")).await, 0),
            "/c2" => (call_backend(&other, arg("d")).await, 0),
            "/a" => {
                let call = call_backend(&channel, arg("d")).await;
                let start = Instant::now();
                let _ = audit(&audit_file, &trace).await;
                (call, start.elapsed().as_nanos() as u64)
            }
            "/k" => helper(arg("pre"), arg("d"), port).await,
            _ => (0, 0),
        };
        LOG.lock()
            .unwrap()
            .push(format!("F {trace} {path} {call} {pre}"));
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
        if stream.write_all(answer).await.is_err() {
            return;
        }
    }
}

/// A line appended to `file` and flushed.
async fn audit(file: &str, line: &str) -> std::io::Result<()> {
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .await?;
    f.write_all(line.as_bytes()).await?;
    f.sync_data().await
}

/// One call of the backend, answered after `us`; how long it took.
async fn call_backend(channel: &Channel, us: u64) -> u64 {
    let mut grpc = Grpc::new(channel.clone());
    let start = Instant::now();
    if grpc.ready().await.is_ok() {
        let message = format!("0,{us},0,0").into_bytes();
        let path = PathAndQuery::from_static("/x.S/U");
        let _ = grpc.unary(Request::new(message), path, Raw).await;
    }
    start.elapsed().as_nanos() as u64
}

/// A task of its own computes for `pre`, then calls out for `us`; how long
/// the call took, and the computing.
async fn helper(pre: u64, us: u64, port: u16) -> (u64, u64) {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let computed = spin(pre);
        let start = Instant::now();
        let mut stream = TcpStream::connect(("127.0.0.1", port + 1)).await.ok();
        if let Some(stream) = stream.as_mut() {
            let _ = stream.write_all(format!("{us}\n").as_bytes()).await;
            let mut answer = [0u8; 8];
            let _ = stream.read(&mut answer).await;
        }
        let _ = tx.send((start.elapsed().as_nanos() as u64, computed));
        // The connection outlives the wake, as one kept in a pool does.
        tokio::task::yield_now().await;
        drop(stream);
    });
    rx.await.unwrap_or((0, 0))
}
