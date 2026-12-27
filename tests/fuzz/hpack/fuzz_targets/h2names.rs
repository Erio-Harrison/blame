//! What blame says an HTTP/2 stream is, from end to end: the kernel side's
//! frame parser (src/bpf/proto/http2.h, run by tests/fuzz/h2k.c as
//! src/bpf/request/http2.h drives it) gives the header block parts of a
//! connection's calls; the agent's reader (src/proto/h2meta.rs, with
//! src/proto/hpack.rs) names each stream from them. Against what the
//! streams were made of.
//!
//! The input is choices (hpack_fuzz::choose): a connection's streams, each a
//! request and most a response, their headers HPACK-coded by an encoder
//! whose every choice is the input's (hpack_fuzz::enc; when a check fails,
//! each block is first checked against fluke-hpack's decoder, so a fault of
//! the encoder's is told from blame's), in
//! frames of every kind a header block can be cut into (HEADERS, PADDED,
//! PRIORITY, CONTINUATION frames, empty ones), between other frames; bodies
//! that are frames themselves; table size settings and updates. Then how
//! the bytes go: writes cut into calls and reads that take several, a
//! call's bytes in buffers (vectored or given), a buffer not seen, a
//! connection joined late, header block parts the ring buffer had no room
//! for.
//!
//! Checked, for every stream whose request the kernel side ends:
//! - whatever blame names of it (method, path, trace id, gRPC or not,
//!   :status, grpc-status) is what it was: nothing is wrong;
//! - on a connection followed from its first byte with nothing lost, all of
//!   it is named.
#![no_main]
use hpack_fuzz::choose::Choose;
use hpack_fuzz::enc::Encoder;
use hpack_fuzz::h2meta::{H2Meta, Meta};
use hpack_fuzz::wire::H2Headers;
use libfuzzer_sys::fuzz_target;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIO: u8 = 0x20;
const ACK: u8 = 1;
const EV_OPEN: u32 = 1;
const EV_END: u32 = 2;
const FRAME_MAX: usize = 16384;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

type PartFn = extern "C" fn(*mut c_void, u32, u32, u32, u32, u32, u32, u32, u32, *const u8) -> i32;
type StreamFn = extern "C" fn(*mut c_void, u32, u32, u32);

unsafe extern "C" {
    fn h2k_conn_size() -> usize;
    fn h2k_conn_init(c: *mut u8, id: u64, fresh: i32);
    fn h2k_call(
        c: *mut u8,
        rx: i32,
        base: *const u64,
        len: *const u64,
        nseg: i32,
        vec: i32,
        total: u64,
        part: PartFn,
        stream: StreamFn,
        ctx: *mut c_void,
    ) -> i32;
}

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

/// What a stream was.
#[derive(Debug, Default, Clone)]
struct Truth {
    method: Vec<u8>,
    /// Without its query.
    path: Vec<u8>,
    trace: Option<[u8; 32]>,
    grpc: bool,
    /// Of the final response (not a 1xx one).
    status: Option<u16>,
    grpc_status: Option<u32>,
}

fn frame(out: &mut Vec<u8>, ty: u8, flags: u8, sid: u32, payload: &[u8]) {
    let n = payload.len();
    assert!(n <= FRAME_MAX);
    out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8, ty, flags]);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(payload);
}

/// A header block in frames: HEADERS (padded, with priority, or not), or
/// PUSH_PROMISE of the stream `promised` (padded or not), then
/// CONTINUATIONs, cut anywhere, empty ones too.
fn block_frames(
    out: &mut Vec<u8>,
    sid: u32,
    block: &[u8],
    end_stream: bool,
    promised: Option<u32>,
    ch: &mut Choose,
) {
    let mut cuts: Vec<usize> = (0..ch.below(4))
        .map(|_| ch.below(block.len() + 1))
        .collect();
    // No frame larger than a peer takes by default.
    let mut at = 0;
    while block.len() - at > FRAME_MAX - 300 {
        at += FRAME_MAX - 300;
        cuts.push(at);
    }
    cuts.sort_unstable();
    let mut from = 0;
    for (i, &to) in cuts.iter().chain(std::iter::once(&block.len())).enumerate() {
        let part = &block[from..to.max(from)];
        from = to.max(from);
        let last = from == block.len() && i == cuts.len();
        let end = if last { END_HEADERS } else { 0 };
        if i > 0 {
            frame(out, CONTINUATION, end, sid, part);
            continue;
        }
        let mut flags = end | if end_stream { END_STREAM } else { 0 };
        let mut payload = Vec::new();
        let pad = ch.chance(40).then(|| ch.below(40));
        if let Some(pad) = pad {
            flags |= PADDED;
            payload.push(pad as u8);
        }
        if let Some(promised) = promised {
            payload.extend_from_slice(&promised.to_be_bytes());
        } else if ch.chance(40) {
            flags |= PRIO;
            payload.extend_from_slice(&[0, 0, 0, ch.below(4) as u8, ch.byte()]);
        }
        payload.extend_from_slice(part);
        payload.extend(std::iter::repeat_n(0, pad.unwrap_or(0)));
        let ty = if promised.is_some() {
            PUSH_PROMISE
        } else {
            HEADERS
        };
        frame(out, ty, flags, sid, &payload);
    }
}

fn hex(ch: &mut Choose, n: usize) -> Vec<u8> {
    (0..n).map(|_| b"0123456789abcdef"[ch.below(16)]).collect()
}

fn text(ch: &mut Choose, n: usize) -> Vec<u8> {
    (0..n).map(|_| 0x20 + ch.below(0x5f) as u8).collect()
}

const PATHS: &[&[u8]] = &[
    b"/",
    b"/a/One",
    b"/b/Two",
    b"/pkg.Svc/Get",
    b"/pkg.Svc/List",
    b"/x/y/z",
];
const METHODS: &[&[u8]] = &[b"GET", b"POST", b"PUT", b"DELETE", b"PATCH", b"OPTIONS"];

/// A request's header fields and what they say. `traces`: ids used before
/// (the same trace across calls, as a table keeps it).
fn request(ch: &mut Choose, traces: &mut Vec<Vec<u8>>) -> (Fields, Truth) {
    let mut t = Truth {
        grpc: ch.chance(100),
        ..Truth::default()
    };
    t.method = if t.grpc {
        b"POST".to_vec()
    } else {
        ch.pick(METHODS).to_vec()
    };
    t.path = ch.pick(PATHS).to_vec();
    let mut path = t.path.clone();
    if ch.chance(60) {
        path.extend_from_slice(b"?q=");
        let n = 1 + ch.below(12);
        path.extend(hex(ch, n));
    }
    let mut pseudo: Fields = vec![
        (b":method".to_vec(), t.method.clone()),
        (
            b":scheme".to_vec(),
            ch.pick(&[&b"https"[..], b"http"]).to_vec(),
        ),
        (b":path".to_vec(), path),
        (
            b":authority".to_vec(),
            ch.pick(&[&b"svc:50051"[..], b"example.test"]).to_vec(),
        ),
    ];
    // Pseudo-headers come first, in an order of the encoder's.
    for i in (1..pseudo.len()).rev() {
        pseudo.swap(i, ch.below(i + 1));
    }
    let mut f = pseudo;
    if t.grpc {
        f.push((
            b"content-type".to_vec(),
            ch.pick(&[&b"application/grpc"[..], b"application/grpc+proto"])
                .to_vec(),
        ));
        f.push((b"te".to_vec(), b"trailers".to_vec()));
    } else if ch.chance(100) {
        f.push((b"content-type".to_vec(), b"application/json".to_vec()));
    }
    match ch.below(4) {
        0 => {}
        1 if !traces.is_empty() => {
            let id = ch.pick(traces).clone();
            t.trace = Some(id[..].try_into().unwrap());
            let mut v = b"00-".to_vec();
            v.extend(&id);
            v.extend(b"-");
            v.extend(hex(ch, 16));
            v.extend(b"-01");
            f.push((b"traceparent".to_vec(), v));
        }
        2 => {
            let n = ch.below(60);
            f.push((b"traceparent".to_vec(), text(ch, n)));
        }
        _ => {
            let id = hex(ch, 32);
            t.trace = Some(id[..].try_into().unwrap());
            traces.push(id.clone());
            let mut v = b"00-".to_vec();
            v.extend(&id);
            v.extend(b"-");
            v.extend(hex(ch, 16));
            v.extend(b"-01");
            f.push((b"traceparent".to_vec(), v));
        }
    }
    if t.trace.is_some_and(|id| id.iter().all(|&b| b == b'0')) {
        t.trace = None;
    }
    for i in 0..ch.below(4) {
        let n = [0, 8, 90, 300, 700][ch.below(5)];
        f.push((format!("x-h{}", i + ch.below(3)).into_bytes(), text(ch, n)));
    }
    (f, t)
}

/// One direction of the connection: its encoder, and a decoder that checks it.
struct Side {
    enc: Encoder,
    /// Which side: its blocks in [`BLOCKS`].
    at: usize,
}

/// A side's blocks, each with the fields it was made of.
type Blocks = Vec<(Vec<u8>, Fields)>;

thread_local! {
    /// Each side's blocks as coded and the fields they were made of, for
    /// the panic hook: the encoder is checked only when a check fails.
    static BLOCKS: std::cell::RefCell<[Blocks; 2]> = Default::default();
}

/// A failed check first asks whether the encoder said what it meant:
/// fluke-hpack's decoder, given each side's blocks in order, must give
/// their fields back, or the harness is what is wrong. Checking every
/// block as it is made costs most of a run's time.
fn check_the_encoder_on_failure() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let next = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            BLOCKS.with(|b| {
                for (d, blocks) in b.borrow().iter().enumerate() {
                    let mut check = fluke_hpack::Decoder::new();
                    check.set_max_allowed_table_size(1 << 20);
                    for (i, (block, fields)) in blocks.iter().enumerate() {
                        let hex: String = block.iter().map(|b| format!("{b:02x}")).collect();
                        match check.decode(block) {
                            Ok(back) if &back == fields => {}
                            Ok(back) => eprintln!("HARNESS: side {d} block {i} ({hex}) decodes to {back:?}, made of {fields:?}"),
                            Err(e) => eprintln!("HARNESS: side {d} block {i} ({hex}) refused by fluke-hpack: {e:?}"),
                        }
                    }
                }
            });
            next(info);
        }));
    });
}

impl Side {
    fn new(at: usize) -> Self {
        Self {
            enc: Encoder::new(),
            at,
        }
    }

    fn block(&mut self, fields: &Fields, ch: &mut Choose) -> Vec<u8> {
        let block = self.enc.block(fields, ch);
        if std::env::var_os("H2N_BLOCKS").is_some() {
            let hex: String = block.iter().map(|b| format!("{b:02x}")).collect();
            eprintln!("BLOCK {} {hex}", self.at);
        }
        BLOCKS.with(|b| b.borrow_mut()[self.at].push((block.clone(), fields.clone())));
        block
    }
}

/// What a connection carried: writes, in order, of either side.
struct Write {
    rx: bool,
    bytes: Vec<u8>,
}

/// What a stream sends: header blocks are coded when they go, in the
/// order they go (a table's entries are in that order), not when made.
enum Piece {
    Block(Fields, bool),
    /// A PUSH_PROMISE's block, of the stream promised.
    Push(Fields, u32),
    Bytes(Vec<u8>),
}

struct Stream {
    sid: u32,
    rx: Vec<Piece>,
    tx: Vec<Piece>,
}

fn control(ch: &mut Choose, sid: u32) -> Vec<u8> {
    let mut out = Vec::new();
    match ch.below(4) {
        0 => frame(&mut out, PING, 0, 0, &[ch.byte(); 8]),
        1 => frame(
            &mut out,
            WINDOW_UPDATE,
            0,
            if ch.chance(128) { 0 } else { sid },
            &[0, 0, 1, 0],
        ),
        2 => frame(&mut out, PRIORITY, 0, sid, &[0, 0, 0, 0, 16]),
        _ => frame(&mut out, SETTINGS, ACK, 0, &[]),
    }
    out
}

/// A body: bytes, or frames (a header block with a path that is no stream's).
fn body(ch: &mut Choose) -> Vec<u8> {
    if ch.chance(50) {
        let mut inner = Vec::new();
        let fields = vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":path".to_vec(), b"/decoy/Wrong".to_vec()),
        ];
        // Not through the side's encoder: it is no block of the connection.
        let mut e = Encoder::new();
        let block = e.block(&fields, ch);
        frame(
            &mut inner,
            HEADERS,
            END_HEADERS | END_STREAM,
            2 * ch.below(1000) as u32 + 1,
            &block,
        );
        if ch.chance(128) {
            let n = ch.below(30);
            frame(&mut inner, DATA, 0, 1, &text(ch, n));
        }
        return inner;
    }
    let n = [0, 5, 40, 500, 3000][ch.below(5)];
    text(ch, n)
}

/// The connection: its writes, and what each stream was.
fn connection(ch: &mut Choose) -> (Vec<Write>, HashMap<u32, Truth>) {
    BLOCKS.with(|b| *b.borrow_mut() = Default::default());
    let mut client = Side::new(0);
    let mut server = Side::new(1);
    let mut truth = HashMap::new();
    let mut traces = Vec::new();
    let mut writes = Vec::new();
    // Prefaces: the table sizes each side allows the other.
    let sizes = [4096usize, 0, 256, 4096, 65536];
    let (to_server, to_client) = (*ch.pick(&sizes), *ch.pick(&sizes));
    let mut c = PREFACE.to_vec();
    let mut settings = Vec::new();
    if to_server != 4096 || ch.chance(60) {
        settings.extend_from_slice(&[0, 1]);
        settings.extend_from_slice(&(to_server as u32).to_be_bytes());
    }
    frame(&mut c, SETTINGS, 0, 0, &settings);
    let mut s = Vec::new();
    let mut settings = Vec::new();
    if to_client != 4096 || ch.chance(60) {
        settings.extend_from_slice(&[0, 1]);
        settings.extend_from_slice(&(to_client as u32).to_be_bytes());
    }
    frame(&mut s, SETTINGS, 0, 0, &settings);
    // The client's encoder goes by what the server allows, and the other way.
    client.enc.peer_allows(to_client);
    server.enc.peer_allows(to_server);
    writes.push(Write { rx: true, bytes: c });
    writes.push(Write {
        rx: false,
        bytes: s,
    });

    let n = 1 + ch.below(14);
    let mut streams: Vec<Stream> = Vec::new();
    for i in 0..n {
        let sid = 2 * i as u32 + 1;
        let (fields, mut t) = request(ch, &mut traces);
        let has_body = t.grpc || ch.chance(80);
        let mut st = Stream {
            sid,
            rx: Vec::new(),
            tx: Vec::new(),
        };
        st.rx.push(Piece::Block(fields, !has_body));
        if has_body {
            let b = body(ch);
            let mut w = Vec::new();
            for (k, piece) in b.chunks(FRAME_MAX).enumerate() {
                let last = (k + 1) * FRAME_MAX >= b.len();
                frame(&mut w, DATA, if last { END_STREAM } else { 0 }, sid, piece);
            }
            if b.is_empty() {
                frame(&mut w, DATA, END_STREAM, sid, &[]);
            }
            st.rx.push(Piece::Bytes(w));
        }
        if ch.chance(14) {
            // Given up on by the client before an answer.
            let mut w = Vec::new();
            frame(&mut w, RST, 0, sid, &[0, 0, 0, 8]);
            st.rx.push(Piece::Bytes(w));
            truth.insert(sid, t);
            streams.push(st);
            continue;
        }
        if ch.chance(30) {
            let interim = vec![(b":status".to_vec(), b"100".to_vec())];
            st.tx.push(Piece::Block(interim, false));
        }
        if ch.chance(20) {
            // A request the server makes up: what it adds to its table is
            // what later blocks refer to.
            let push: Fields = vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":path".to_vec(), format!("/p{i}.css").into_bytes()),
                (b":scheme".to_vec(), b"https".to_vec()),
                (b":authority".to_vec(), b"svc:50051".to_vec()),
            ];
            st.tx.push(Piece::Push(push, 2 * i as u32 + 2));
        }
        let status = *ch.pick(&[200u16, 200, 204, 404, 500, 503]);
        let mut head: Fields = vec![(b":status".to_vec(), status.to_string().into_bytes())];
        if t.grpc {
            head.push((b"content-type".to_vec(), b"application/grpc".to_vec()));
        }
        for i in 0..ch.below(3) {
            let n = [3, 40, 400][ch.below(3)];
            head.push((format!("x-r{i}").into_bytes(), text(ch, n)));
        }
        t.status = Some(status);
        let grpc_status = if t.grpc {
            Some(*ch.pick(&[0u32, 0, 2, 4, 14, 16]))
        } else {
            None
        };
        let trailers_only = t.grpc && ch.chance(50);
        if trailers_only {
            head.push((
                b"grpc-status".to_vec(),
                grpc_status.unwrap().to_string().into_bytes(),
            ));
            t.grpc_status = grpc_status;
        }
        let ends_here = trailers_only || (!t.grpc && ch.chance(60));
        st.tx.push(Piece::Block(head, ends_here));
        if !ends_here {
            let b = body(ch);
            let mut w = Vec::new();
            let trailers = t.grpc;
            for (k, piece) in b.chunks(FRAME_MAX).enumerate() {
                let last = (k + 1) * FRAME_MAX >= b.len();
                frame(
                    &mut w,
                    DATA,
                    if last && !trailers { END_STREAM } else { 0 },
                    sid,
                    piece,
                );
            }
            if b.is_empty() && !trailers {
                frame(&mut w, DATA, END_STREAM, sid, &[]);
            }
            st.tx.push(Piece::Bytes(w));
            if trailers {
                let mut tr: Fields = vec![(
                    b"grpc-status".to_vec(),
                    grpc_status.unwrap().to_string().into_bytes(),
                )];
                if ch.chance(100) {
                    let n = ch.below(30);
                    tr.push((b"grpc-message".to_vec(), text(ch, n)));
                }
                t.grpc_status = grpc_status;
                st.tx.push(Piece::Block(tr, true));
            }
        }
        truth.insert(sid, t);
        streams.push(st);
    }
    // The order things go in: a stream opens (its request's first block
    // goes) after the one before it did, and is answered once its request
    // is all sent; a header block is one write (its frames go together).
    let send = |piece: &Piece, sid: u32, side: &mut Side, ch: &mut Choose| match piece {
        Piece::Bytes(b) => b.clone(),
        Piece::Block(fields, end) => {
            if std::env::var_os("H2N_DEBUG").is_some() {
                let f: Vec<String> = fields
                    .iter()
                    .map(|(n, v)| {
                        format!(
                            "{}={}",
                            String::from_utf8_lossy(n),
                            String::from_utf8_lossy(&v[..v.len().min(12)])
                        )
                    })
                    .collect();
                eprintln!("  block sid={sid} end_stream={end} {f:?}");
            }
            let mut w = Vec::new();
            block_frames(&mut w, sid, &side.block(fields, ch), *end, None, ch);
            w
        }
        Piece::Push(fields, promised) => {
            let mut w = Vec::new();
            block_frames(
                &mut w,
                sid,
                &side.block(fields, ch),
                false,
                Some(*promised),
                ch,
            );
            w
        }
    };
    let mut next = 0;
    let mut live: Vec<(usize, usize, usize)> = Vec::new(); // (stream, rx done, tx done)
    loop {
        if ch.chance(20) {
            let sid = streams.get(ch.below(streams.len())).map_or(0, |s| s.sid);
            let rx = ch.chance(128);
            writes.push(Write {
                rx,
                bytes: control(ch, sid),
            });
        }
        let can_open = next < streams.len();
        if live.is_empty() && !can_open {
            break;
        }
        if can_open && (live.is_empty() || ch.chance(90)) {
            let st = &streams[next];
            writes.push(Write {
                rx: true,
                bytes: send(&st.rx[0], st.sid, &mut client, ch),
            });
            live.push((next, 1, 0));
            next += 1;
            continue;
        }
        let k = ch.below(live.len());
        let (si, rx_done, tx_done) = live[k];
        let st = &streams[si];
        if rx_done < st.rx.len() {
            writes.push(Write {
                rx: true,
                bytes: send(&st.rx[rx_done], st.sid, &mut client, ch),
            });
            live[k].1 += 1;
        } else if tx_done < st.tx.len() {
            writes.push(Write {
                rx: false,
                bytes: send(&st.tx[tx_done], st.sid, &mut server, ch),
            });
            live[k].2 += 1;
        } else {
            live.swap_remove(k);
        }
    }
    (writes, truth)
}

/// A call: which side's bytes, and where they are.
struct Call {
    rx: bool,
    bytes: Vec<u8>,
    /// Where its buffers end (the last is the call's end).
    segs: Vec<usize>,
    /// Its last buffer is not seen.
    unseen: bool,
}

/// The calls the connection's writes come to: a write cut into several, or
/// read with the ones of the same side right after it.
fn calls(writes: &[Write], ch: &mut Choose, unseen_ok: bool, vec: [bool; 2]) -> Vec<Call> {
    let mut out: Vec<Call> = Vec::new();
    let mut i = 0;
    while i < writes.len() {
        let rx = writes[i].rx;
        let mut bytes = writes[i].bytes.clone();
        i += 1;
        while i < writes.len() && writes[i].rx == rx && ch.chance(50) {
            bytes.extend_from_slice(&writes[i].bytes);
            i += 1;
        }
        let mut cuts: Vec<usize> = (0..ch.below(3))
            .map(|_| (1 + ch.below(bytes.len().max(1))).min(bytes.len()))
            .collect();
        cuts.push(bytes.len());
        cuts.sort_unstable();
        cuts.dedup();
        let mut from = 0;
        for to in cuts {
            if to <= from {
                continue;
            }
            let piece = bytes[from..to].to_vec();
            from = to;
            let mut segs: Vec<usize> = (0..ch.below(4))
                .map(|_| 1 + ch.below(piece.len()))
                .collect();
            segs.push(piece.len());
            segs.sort_unstable();
            segs.dedup();
            segs.retain(|&s| s > 0);
            let unseen = unseen_ok && segs.len() > 1 && !vec[usize::from(rx)] && ch.chance(30);
            out.push(Call {
                rx,
                bytes: piece,
                segs,
                unseen,
            });
        }
    }
    out
}

/// What the kernel side said in a call, in the order it said it.
enum Said {
    Part(H2Headers, Vec<u8>),
    Stream(u32, bool, u32),
}

struct Ctx {
    said: Vec<Said>,
    /// A part was not sent.
    dropped: bool,
    /// Ring buffer full now and then: a part in `drop_every` is not sent.
    drop_every: u64,
    rng: u64,
}

extern "C" fn on_part(
    ctx: *mut c_void,
    seq: u32,
    sid: u32,
    tx: u32,
    frame_type: u32,
    frame_flags: u32,
    bits: u32,
    len: u32,
    left: u32,
    data: *const u8,
) -> i32 {
    let ctx = unsafe { &mut *(ctx as *mut Ctx) };
    if ctx.drop_every != 0 {
        ctx.rng ^= ctx.rng << 13;
        ctx.rng ^= ctx.rng >> 7;
        ctx.rng ^= ctx.rng << 17;
        if ctx.rng % ctx.drop_every == 0 {
            ctx.dropped = true;
            return 1;
        }
    }
    let mut head: H2Headers = unsafe { std::mem::zeroed() };
    head.conn = 1;
    head.seq = seq;
    head.sid = sid;
    head.tx = tx as u8;
    head.frame_type = frame_type as u8;
    head.frame_flags = frame_flags as u8;
    head.bits = bits as u8;
    head.len = len as u16;
    head.left = left as u16;
    let bytes = unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec();
    ctx.said.push(Said::Part(head, bytes));
    0
}

extern "C" fn on_stream(ctx: *mut c_void, kind: u32, tx: u32, sid: u32) {
    let ctx = unsafe { &mut *(ctx as *mut Ctx) };
    ctx.said.push(Said::Stream(kind, tx != 0, sid));
}

/// What blame named of a stream against what it was. `whole`: all of its
/// request must be named; `answered`: and all of its response, which went
/// by in full.
fn check(sid: u32, got: &Meta, t: &Truth, whole: bool, answered: bool) {
    let wrong =
        |what: &str| panic!("stream {sid}: {what} named wrongly: blame {got:?}, it was {t:?}");
    let missing = |what: &str| {
        panic!(
            "stream {sid}: {what} not named on a connection seen whole: blame {got:?}, it was {t:?}"
        )
    };
    if let Some(p) = &got.path {
        if p.as_bytes() != &t.path[..] {
            wrong("path");
        }
    } else if whole {
        missing("path");
    }
    if let Some(m) = &got.method {
        if m.as_bytes() != &t.method[..] {
            wrong("method");
        }
    } else if whole {
        missing("method");
    }
    if got.trace.is_some() && got.trace != t.trace {
        wrong("trace id");
    }
    if whole && got.trace != t.trace {
        missing("trace id");
    }
    match got.grpc {
        Some(g) if g != t.grpc => wrong("gRPC or not"),
        None if whole => missing("gRPC or not"),
        _ => {}
    }
    if got.http_status.is_some() && got.http_status != t.status {
        wrong(":status");
    }
    if got.grpc_status.is_some() && got.grpc_status != t.grpc_status {
        wrong("grpc-status");
    }
    if answered {
        if got.http_status != t.status {
            missing(":status");
        }
        if got.grpc_status != t.grpc_status {
            missing("grpc-status");
        }
    }
}

/// Whether a call's bytes are frames from first to last, 16 at most, in
/// one buffer or a vectored call's: what gets a direction in step.
fn is_chain(call: &Call, vectored: bool) -> bool {
    if call.segs.len() > 1 && !vectored || call.unseen {
        return false;
    }
    let b = &call.bytes;
    let mut at = 0;
    for _ in 0..16 {
        if at + 9 > b.len() {
            return false;
        }
        at += 9 + (usize::from(b[at]) << 16 | usize::from(b[at + 1]) << 8 | usize::from(b[at + 2]));
        if at == b.len() {
            return true;
        }
    }
    false
}

fuzz_target!(|data: &[u8]| {
    check_the_encoder_on_failure();
    let mut ch = Choose::new(data);
    let how = ch.byte();
    let unseen_ok = how & 1 != 0;
    let vec = [how & 2 != 0, how & 4 != 0];
    let drops = how & 8 != 0;
    let late = how & 16 != 0;
    let (writes, truth) = connection(&mut ch);
    let calls = calls(&writes, &mut ch, unseen_ok, vec);
    // Joined late: the calls before this one were not seen.
    let first = if late { ch.below(calls.len()) } else { 0 };
    let fresh = first == 0;
    let debug = std::env::var_os("H2N_DEBUG").is_some();
    if debug {
        eprintln!(
            "how={how:#x} calls={} first={first} fresh={fresh}",
            calls.len()
        );
        for w in &writes {
            eprintln!(
                "  write {} {:02x?}",
                if w.rx { "rx" } else { "tx" },
                &w.bytes[..w.bytes.len().min(48)]
            );
        }
    }

    let mut conn = vec![0u8; unsafe { h2k_conn_size() }];
    unsafe { h2k_conn_init(conn.as_mut_ptr(), 1, fresh as i32) };
    let mut ctx = Ctx {
        said: Vec::new(),
        dropped: false,
        drop_every: if drops {
            2 + u64::from(ch.byte() % 30)
        } else {
            0
        },
        rng: 0x9e37_79b9_7f4a_7c15 ^ u64::from(ch.byte()),
    };
    let mut meta = H2Meta::default();
    // Of each side (0: the client's), whether the kernel side follows it
    // from its first byte: the client's preface begins its first call's
    // first buffer, the server's first call is frames from first to last.
    let mut from_start = [false; 2];
    for d in [true, false] {
        if let Some(c) = calls[first..].iter().find(|c| c.rx == d) {
            let i = usize::from(!d);
            from_start[i] = fresh
                && if d {
                    c.segs[0] >= 4
                } else {
                    is_chain(c, vec[0])
                };
        }
    }
    // And whether it has all of it: nothing was lost, every part went by
    // in order.
    let mut whole = from_start;
    let mut next_seq = [0u32; 2];
    // No buffer of a call went by unseen so far.
    let mut all_seen = true;
    // Streams the kernel side has a request of; it ever had; it ended.
    let mut opened: HashSet<u32> = HashSet::new();
    let mut ever_opened: HashSet<u32> = HashSet::new();
    let mut ended: HashSet<u32> = HashSet::new();
    // Each side in step after the call before; the streams opened by a call
    // the client's side got in step at by the look of its bytes (a body may
    // be frames: they may not be the streams of those ids, whose answers
    // are not theirs to have).
    let mut in_step = [false; 2];
    let mut picked_opens: HashSet<u32> = HashSet::new();
    for call in &calls[first..] {
        let mut base = Vec::new();
        let mut len = Vec::new();
        let mut from = 0;
        for &to in &call.segs {
            base.push(call.bytes[from..].as_ptr() as u64);
            len.push((to - from) as u64);
            from = to;
        }
        let d = usize::from(!call.rx);
        if call.unseen {
            *base.last_mut().unwrap() = 0;
            // Of a header block, it is a part lost (counted, and not sent).
            whole[d] = false;
            all_seen = false;
        }
        ctx.said.clear();
        ctx.dropped = false;
        let r = unsafe {
            h2k_call(
                conn.as_mut_ptr(),
                call.rx as i32,
                base.as_ptr(),
                len.as_ptr(),
                base.len() as i32,
                vec[usize::from(call.rx)] as i32,
                call.bytes.len() as u64,
                on_part,
                on_stream,
                &mut ctx as *mut Ctx as *mut c_void,
            )
        };
        if debug {
            eprintln!(
                "call {} len={} segs={:?} unseen={} -> {r} dropped={}",
                if call.rx { "rx" } else { "tx" },
                call.bytes.len(),
                call.segs,
                call.unseen,
                ctx.dropped
            );
        }
        if ctx.dropped {
            whole[d] = false;
        }
        let picked_up = call.rx && !in_step[0] && r == 1 && !from_start[0];
        in_step[d] = r == 1;
        for said in ctx.said.drain(..) {
            match said {
                Said::Part(head, bytes) => {
                    let d = usize::from(head.tx);
                    if debug {
                        eprintln!(
                            "  part seq={} sid={} tx={} type={} flags={:#x} bits={} len={} left={} {:02x?}",
                            head.seq,
                            head.sid,
                            head.tx,
                            head.frame_type,
                            head.frame_flags,
                            head.bits,
                            head.len,
                            head.left,
                            &bytes[..]
                        );
                    }
                    // The kernel side says it followed the side from its first
                    // byte where it did: a block it cannot know the table of
                    // is not taken for one it can (it was, where bytes went
                    // by before it got in step: they were not counted).
                    let claims = head.bits & 2 != 0;
                    if claims != from_start[d] {
                        panic!(
                            "side {d}: followed from its first byte {}, the kernel side says {claims}",
                            from_start[d]
                        );
                    }
                    // Counted on over every stretch in step: never again.
                    if head.seq < next_seq[d] {
                        panic!("side {d}: part {} after part {}", head.seq, next_seq[d] - 1);
                    }
                    if head.seq != next_seq[d] {
                        whole[d] = false;
                    }
                    next_seq[d] = head.seq.wrapping_add(1);
                    meta.on_headers(&head, &bytes);
                }
                Said::Stream(kind, _, sid) if kind == EV_OPEN => {
                    opened.insert(sid);
                    ever_opened.insert(sid);
                    if picked_up {
                        picked_opens.insert(sid);
                    } else {
                        picked_opens.remove(&sid);
                    }
                }
                Said::Stream(kind, tx, sid) => {
                    if debug {
                        eprintln!("  stream kind={kind} tx={tx} sid={sid}");
                    }
                    if !opened.remove(&sid) {
                        continue;
                    }
                    ended.insert(sid);
                    let Some(t) = truth.get(&sid) else {
                        continue;
                    };
                    let got = meta.take(1, sid).unwrap_or_default();
                    let answered = whole[1] && kind == EV_END && tx && !picked_opens.contains(&sid);
                    check(sid, &got, t, whole[0], answered);
                }
            }
        }
        // Frames followed from the first byte, every byte seen, a call
        // far from the steps the kernel side takes for one: nothing to lose.
        if r == 2 && from_start[d] && all_seen {
            panic!("side {d}: lost, followed from its first byte and every byte seen");
        }
        if r == 2 {
            // Lost: every stream given up, and the tables with them.
            whole = [false; 2];
            from_start = [false; 2];
            in_step = [false; 2];
            opened.clear();
        }
    }
    // All of the connection went by, every byte seen: a side followed from
    // its first byte and never lost has every stream it carried. Every
    // request opens on the client's side; every stream ends, on the client's
    // (a reset) or the server's.
    if all_seen && from_start[0] {
        let mut sids: Vec<_> = truth.keys().copied().collect();
        sids.sort_unstable();
        for sid in sids {
            if !ever_opened.contains(&sid) {
                panic!(
                    "stream {sid}: not made a request of, on a side followed from its first byte"
                );
            }
            if from_start[1] && !ended.contains(&sid) {
                panic!("stream {sid}: not ended, on a connection followed from its first byte");
            }
        }
    }
});
