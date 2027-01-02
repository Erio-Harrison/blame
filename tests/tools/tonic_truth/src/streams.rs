//! Service x.S: the calls of the grpc-go server (tests/tools/grpc_go_truth),
//! streaming ones too, without generated code: a message is raw bytes,
//! "cpu_us,sleep_us,cpu2_us,code[,bytes]" (compute, sleep, compute, then
//! end the call with that status code; answers of that many bytes, default
//! "ok").
//!
//! U answers its one message. SS answers its one message three times,
//! computing 50 us before each. CS reads messages until the client is done,
//! then answers once. BI answers each message as it comes. A streaming
//! call's answers are a stream the handler's own task is polled for, so the
//! work of a call is that task's from its first message to its last answer.
//! With BI_SPAWN set, BI is served as tonic's examples do it instead: a
//! task spawned for the call reads the messages and sends the answers
//! through a channel, and the handler returns at once.
//!
//! With BACKEND set (a port) and a sixth number in a message,
//! "cpu_us,sleep_us,cpu2_us,code,bytes,down_us", the handler then calls U of
//! the server there, which answers after down_us, over one channel all calls
//! share, the trace id passed on; how long that took is one more line,
//! `D <trace id> <call ns>`.
//!
//! One `T` line per call when it is over, as for SayHello: start is when
//! the handler was called, end when the call's last message was dealt with.
use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, BufMut};
use futures_util::stream::{self, Stream};
use tonic::{
    body::Body,
    codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder},
    codegen::{http, Service, StdError},
    server::{
        ClientStreamingService, Grpc, NamedService, ServerStreamingService, StreamingService,
        UnaryService,
    },
    Code, Request, Response, Status, Streaming,
};

use crate::{now, spin, trace_of, LOG};
use std::sync::OnceLock;
use tonic::transport::Channel;

type Bytes = Vec<u8>;
type Fut<T> = Pin<Box<dyn Future<Output = Result<Response<T>, Status>> + Send>>;
type Answers = Pin<Box<dyn Stream<Item = Result<Bytes, Status>> + Send>>;

/// Messages as they are: no protobuf.
#[derive(Default)]
pub struct Raw;

impl Codec for Raw {
    type Encode = Bytes;
    type Decode = Bytes;
    type Encoder = Raw;
    type Decoder = Raw;

    fn encoder(&mut self) -> Raw {
        Raw
    }

    fn decoder(&mut self) -> Raw {
        Raw
    }
}

impl Encoder for Raw {
    type Item = Bytes;
    type Error = Status;

    fn encode(&mut self, item: Bytes, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        dst.put_slice(&item);
        Ok(())
    }
}

impl Decoder for Raw {
    type Item = Bytes;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Bytes>, Status> {
        let mut message = vec![0; src.remaining()];
        src.copy_to_slice(&mut message);
        Ok(Some(message))
    }
}

/// A call under way: what its `T` line will say.
/// A channel to the server BACKEND names (the environment), if any.
fn backend() -> Option<&'static Channel> {
    static BACKEND: OnceLock<Option<Channel>> = OnceLock::new();
    BACKEND
        .get_or_init(|| {
            let port = std::env::var("BACKEND").ok()?;
            Some(
                Channel::from_shared(format!("http://127.0.0.1:{port}"))
                    .ok()?
                    .connect_lazy(),
            )
        })
        .as_ref()
}

struct Call {
    kind: &'static str,
    trace: String,
    port: u16,
    task: u64,
    t0: u64,
    cpu: u64,
    code: i32,
    /// Bytes of an answer; 0: "ok".
    bytes: usize,
}

impl Call {
    fn of<T>(kind: &'static str, request: &Request<T>) -> Self {
        Self {
            kind,
            trace: trace_of(request),
            port: request.remote_addr().map_or(0, |addr| addr.port()),
            task: tokio::task::id().to_string().parse().unwrap_or(0),
            t0: now(),
            cpu: 0,
            code: 0,
            bytes: 0,
        }
    }

    /// What one message asks for.
    async fn work(&mut self, message: &[u8]) {
        let p: Vec<u64> = String::from_utf8_lossy(message)
            .split(',')
            .map(|v| v.parse().unwrap_or(0))
            .collect();
        let at = |i: usize| p.get(i).copied().unwrap_or(0);
        self.cpu += spin(at(0));
        if at(1) > 0 {
            tokio::time::sleep(Duration::from_micros(at(1))).await;
        }
        self.cpu += spin(at(2));
        if at(3) != 0 {
            self.code = at(3) as i32;
        }
        self.bytes = at(4) as usize;
        if let (Some(backend), true) = (backend(), at(5) > 0) {
            let took = crate::front::call_backend(backend, at(5), 0, &self.trace).await;
            LOG.lock().unwrap().push(format!("D {} {took}", self.trace));
        }
    }

    /// The call is over: its line, and the status it ends with.
    fn end(&self) -> Result<(), Status> {
        let Self {
            kind,
            trace,
            port,
            task,
            t0,
            cpu,
            code,
            ..
        } = self;
        let t1 = now();
        LOG.lock().unwrap().push(format!(
            "T {trace} /x.S/{kind} {code} {task} {t0} {t1} {cpu} {port} 0"
        ));
        match *code {
            0 => Ok(()),
            code => Err(Status::new(Code::from(code), "as asked")),
        }
    }
}

impl Call {
    /// An answer, as the last message asked.
    fn answer(&self) -> Bytes {
        if self.bytes == 0 {
            return ok();
        }
        vec![b'a'; self.bytes].into()
    }
}

fn ok() -> Bytes {
    b"ok".to_vec()
}

struct Unary;

impl UnaryService<Bytes> for Unary {
    type Response = Bytes;
    type Future = Fut<Bytes>;

    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            let mut call = Call::of("U", &request);
            call.work(request.get_ref()).await;
            call.end().map(|()| Response::new(call.answer()))
        })
    }
}

struct ServerStream;

impl ServerStreamingService<Bytes> for ServerStream {
    type Response = Bytes;
    type ResponseStream = Answers;
    type Future = Fut<Answers>;

    fn call(&mut self, request: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            let call = Call::of("SS", &request);
            let message = request.into_inner();
            // The answers left to send; 4 before the message was worked on.
            let answers = stream::unfold(
                (call, message, 4u8),
                |(mut call, message, left)| async move {
                    match left {
                        0 => None,
                        1 => call
                            .end()
                            .err()
                            .map(|status| (Err(status), (call, message, 0))),
                        left => {
                            if left == 4 {
                                call.work(&message).await;
                            }
                            call.cpu += spin(50);
                            Some((
                                Ok(call.answer()),
                                (call, message, left.min(3) - 1 + u8::from(left == 4)),
                            ))
                        }
                    }
                },
            );
            Ok(Response::new(Box::pin(answers) as Answers))
        })
    }
}

struct ClientStream;

impl ClientStreamingService<Bytes> for ClientStream {
    type Response = Bytes;
    type Future = Fut<Bytes>;

    fn call(&mut self, request: Request<Streaming<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let mut call = Call::of("CS", &request);
            let mut messages = request.into_inner();
            while let Some(message) = messages.message().await? {
                call.work(&message).await;
            }
            call.end().map(|()| Response::new(call.answer()))
        })
    }
}

struct Both;

impl StreamingService<Bytes> for Both {
    type Response = Bytes;
    type ResponseStream = Answers;
    type Future = Fut<Answers>;

    fn call(&mut self, request: Request<Streaming<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let call = Call::of("BI", &request);
            let messages = request.into_inner();
            if std::env::var_os("BI_SPAWN").is_some() {
                return Ok(Response::new(spawned(call, messages)));
            }
            let answers = stream::unfold(Some((call, messages)), |state| async move {
                let (mut call, mut messages) = state?;
                match messages.message().await {
                    Ok(Some(message)) => {
                        call.work(&message).await;
                        let answer = call.answer();
                        Some((Ok(answer), Some((call, messages))))
                    }
                    Ok(None) => call.end().err().map(|status| (Err(status), None)),
                    Err(status) => Some((Err(status), None)),
                }
            });
            Ok(Response::new(Box::pin(answers) as Answers))
        })
    }
}

/// BI by a task of its own, its answers through a channel.
fn spawned(mut call: Call, mut messages: Streaming<Bytes>) -> Answers {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, Status>>(4);
    tokio::spawn(async move {
        while let Ok(Some(message)) = messages.message().await {
            call.work(&message).await;
            if tx.send(Ok(call.answer())).await.is_err() {
                return;
            }
        }
        if let Err(status) = call.end() {
            let _ = tx.send(Err(status)).await;
        }
    });
    Box::pin(stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|answer| (answer, rx))
    }))
}

/// Service x.S.
#[derive(Clone)]
pub struct Xs;

impl NamedService for Xs {
    const NAME: &'static str = "x.S";
}

impl<B> Service<http::Request<B>> for Xs
where
    B: tonic::codegen::Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let path = request.uri().path().to_string();
        let trace = request
            .headers()
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split('-').nth(1))
            .unwrap_or("-")
            .to_string();
        // Every call whose headers reached the server (see `heard`).
        LOG.lock().unwrap().push(format!("H {trace} {path}"));
        Box::pin(async move {
            let mut grpc = Grpc::new(Raw);
            Ok(match path.as_str() {
                "/x.S/U" => grpc.unary(Unary, request).await,
                "/x.S/SS" => grpc.server_streaming(ServerStream, request).await,
                "/x.S/CS" => grpc.client_streaming(ClientStream, request).await,
                "/x.S/BI" => grpc.streaming(Both, request).await,
                _ => Status::unimplemented("no such method").into_http(),
            })
        })
    }
}
