//! What an HTTP/2 request is: its method and path (for gRPC the path is the
//! method called), the trace it belongs to and the status it ended with
//! (`:status`, and for gRPC `grpc-status`).
//!
//! These are in the header blocks, compressed with HPACK against a table
//! that both ends build up over the life of the connection. The kernel side
//! passes every header block of a client-facing connection on, in order,
//! and one decoder per direction is kept here. A direction that was followed
//! from the connection's first byte, with no part of any block missed, is
//! decoded in full. One that was not (the connection is older than the
//! agent, or events were lost) is decoded from where it is picked up, by a
//! decoder that knows what it cannot know (`hpack::Decoder::joining`): the
//! fields it gives are right, and those it cannot give are left out. A
//! wrong table would give wrong names; nothing here guesses.
//!
//! What a joining decoder cannot give, the server process itself can: it has
//! decoded the headers. Probes in it (runtime/go_grpc.h, runtime/rust_h2.h)
//! send the trace id, the path and the status of each stream of such a
//! connection as `H2Fields` events, kept here until the stream's request is
//! shown. They fill in only what the header blocks did not give.
//!
//! A connection is named by the number the kernel side gave it, which no
//! other connection gets: a stream is its connection's number and its id,
//! and nothing here has to tell two connections at one socket address
//! apart. What is kept of a connection is let go when the kernel side says
//! it is closed.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    rc::Rc,
};

use crate::wire::{
    H2F_PATH_LEN, H2F_REQUEST, H2F_RESPONSE, H2Fields, H2H_FRAME_START, H2H_FROM_START,
    H2H_IN_STEP, H2H_PICKED_UP, H2Headers,
};

use super::hpack::{Decoder, Seen};

const FRAME_HEADERS: u8 = 1;
const FRAME_PUSH_PROMISE: u8 = 5;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

/// A peer may be told a larger table than the default; follow it up to this.
const TABLE_MAX: usize = 1 << 20;
/// Streams kept per connection whose end was never seen (reset streams).
const STREAMS_PER_CONN: usize = 4096;
/// Finished streams kept until their request is shown, or pushed out.
const FINISHED_MAX: usize = 16384;
/// Streams whose fields were read in the process and not yet shown.
const FIELDS_MAX: usize = 16384;
/// A status may be written this long after its request's end and still be
/// the one it ended with: the clocks are one, so this is only for the order
/// of two reads.
const FIELDS_SLACK_NS: u64 = 1_000_000;
/// Connections kept whose closing was not told (the record was dropped);
/// the least recently used go first.
const CONNS_MAX: usize = 8192;
/// Different paths kept as one string each; past that, each use has its own.
const PATHS_MAX: usize = 4096;

/// What the header blocks of one stream said. Every request on a decodable
/// connection gets one, shown or not, so it is cheap to make: paths are
/// shared, the trace id is held in place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// `:path`: `/package.Service/Method` for gRPC.
    pub path: Option<Rc<str>>,
    /// The trace id of a W3C `traceparent` header: 32 hex digits.
    pub trace: Option<[u8; 32]>,
    /// `grpc-status`.
    pub grpc_status: Option<u32>,
    /// `:method`.
    pub method: Option<Rc<str>>,
    /// Whether the request is gRPC (its `content-type` begins with
    /// `application/grpc`). `None`: not known, when the request's header
    /// block could not be read in full and what was read of it had no
    /// `content-type`.
    pub grpc: Option<bool>,
    /// `:status` of the response (not of an interim 1xx one).
    pub http_status: Option<u16>,
}

/// How a request was answered, as far as its statuses say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Ok,
    Error,
    NotKnown,
}

impl Meta {
    /// The method to show before the path: that of a request known not to
    /// be gRPC. A gRPC call is named by its path alone (its method is always
    /// POST), and so is a request that may be one.
    pub fn verb(&self) -> Option<&str> {
        match self.grpc {
            Some(false) => self.method.as_deref(),
            _ => None,
        }
    }

    /// `GET /path`, or the path alone (see `verb`), as it is.
    pub fn name(&self) -> Option<String> {
        let path = self.path.as_deref()?;
        Some(match self.verb() {
            Some(verb) => format!("{verb} {path}"),
            None => path.to_string(),
        })
    }

    /// The `grpc-status` says where there is one. Without it a 4xx or 5xx
    /// `:status` is an error whatever the request was; a lower one says the
    /// request was answered well only if it is known not to be gRPC, whose
    /// calls fail with `:status` 200.
    pub fn answer(&self) -> Answer {
        match (self.grpc_status, self.http_status, self.grpc) {
            (Some(0), _, _) => Answer::Ok,
            (Some(_), _, _) => Answer::Error,
            (None, Some(400..), _) => Answer::Error,
            (None, Some(_), Some(false)) => Answer::Ok,
            _ => Answer::NotKnown,
        }
    }

    pub fn trace(&self) -> Option<&str> {
        self.trace
            .as_ref()
            .and_then(|id| std::str::from_utf8(id).ok())
    }
}

/// What the process said of one stream (see `H2Meta::on_fields`).
struct Fields {
    /// Which `on_fields` made it: the queue of what to forget first names it.
    generation: u64,
    /// When the status was written: a handler goes on after a call it was
    /// given up on, and writes a status after the request is over, which is
    /// not what the request ended with.
    status_ns: Option<u64>,
    path: Option<Rc<str>>,
    trace: Option<[u8; 32]>,
    status: Option<u32>,
}

struct Dir {
    decoder: Decoder,
    next_seq: u32,
    /// Picked up in the middle of a block: wait for the next one to start.
    midway: bool,
    /// Payload of the frame being received.
    frame: Vec<u8>,
    /// Fragments of the block being received, and what its first frame said.
    block: Vec<u8>,
    block_sid: u32,
    /// The block being read is a PUSH_PROMISE's: a request the server
    /// makes up, whose fields are no stream's here; read for its table.
    block_push: bool,
    block_ends_stream: bool,
    /// A block has begun (its HEADERS frame) and not ended.
    block_open: bool,
}

impl Dir {
    /// `whole`: the direction is followed from the connection's first byte.
    fn new(whole: bool) -> Self {
        Self {
            decoder: if whole {
                Decoder::new(TABLE_MAX)
            } else {
                Decoder::joining(TABLE_MAX)
            },
            next_seq: 0,
            midway: !whole,
            frame: Vec::new(),
            block: Vec::new(),
            block_sid: 0,
            block_push: false,
            block_ends_stream: false,
            block_open: false,
        }
    }
}

struct Conn {
    rx: Dir,
    tx: Dir,
    streams: BTreeMap<u32, Meta>,
    used: u64,
}

#[derive(Default)]
pub struct H2Meta {
    conns: HashMap<u64, Conn>,
    /// Connections said to be closed, to be let go once the requests that
    /// came in with that word were shown.
    closed: Vec<u64>,
    /// Finished streams until their request is shown, and the last
    /// `FINISHED_MAX` of them in the order they finished, shown or not.
    finished: HashMap<(u64, u32), Meta>,
    order: VecDeque<(u64, u32)>,
    paths: HashMap<Box<[u8]>, Rc<str>>,
    fields: HashMap<(u64, u32), Fields>,
    fields_order: VecDeque<((u64, u32), u64)>,
    fields_generation: u64,
    clock: u64,
}

/// The trace id in `00-<32 hex>-<16 hex>-<2 hex>`; not one of zeros,
/// which says there is none (as HTTP/1's and the process's are taken).
fn trace_id(traceparent: &[u8]) -> Option<[u8; 32]> {
    let id: [u8; 32] = traceparent.get(3..35)?.try_into().ok()?;
    (traceparent.get(2) == Some(&b'-') && traceparent.get(35) == Some(&b'-') && valid_id(&id))
        .then_some(id)
}

/// A trace or span id as the header spells it: hex digits, not all zero.
fn valid_id(id: &[u8]) -> bool {
    id.iter().all(u8::is_ascii_hexdigit) && id.iter().any(|&b| b != b'0')
}

/// A method name: a token, and not longer than any in use.
fn method(value: &[u8]) -> Option<&[u8]> {
    let ok = (1..=24).contains(&value.len())
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b));
    ok.then_some(value)
}

/// A status code: three digits.
fn http_status(value: &[u8]) -> Option<u16> {
    let ok = value.len() == 3 && value.iter().all(u8::is_ascii_digit);
    ok.then(|| std::str::from_utf8(value).ok()?.parse().ok())
        .flatten()
}

/// One string per path: services have a handful of methods and call them
/// millions of times.
fn shared_path(paths: &mut HashMap<Box<[u8]>, Rc<str>>, path: &[u8]) -> Rc<str> {
    if let Some(known) = paths.get(path) {
        return Rc::clone(known);
    }
    let text: Rc<str> = Rc::from(String::from_utf8_lossy(path).as_ref());
    if paths.len() < PATHS_MAX {
        paths.insert(path.into(), Rc::clone(&text));
    }
    text
}

/// The header block fragment in a frame's payload.
fn fragment(frame_type: u8, flags: u8, payload: &[u8]) -> Option<&[u8]> {
    if frame_type != FRAME_HEADERS && frame_type != FRAME_PUSH_PROMISE {
        return Some(payload);
    }
    let mut rest = payload;
    if flags & FLAG_PADDED != 0 {
        let pad = usize::from(*rest.first()?);
        rest = rest.get(1..rest.len().checked_sub(pad)?)?;
    }
    if frame_type == FRAME_PUSH_PROMISE {
        // The promised stream's id.
        rest = rest.get(4..)?;
    } else if flags & FLAG_PRIORITY != 0 {
        rest = rest.get(5..)?;
    }
    Some(rest)
}

impl H2Meta {
    /// One part of a header block, as the kernel side sent it.
    pub fn on_headers(&mut self, head: &H2Headers, data: &[u8]) {
        self.clock += 1;
        if self.conns.len() >= CONNS_MAX && !self.conns.contains_key(&head.conn) {
            self.drop_idle();
        }
        let conn = self.conns.entry(head.conn).or_insert_with(|| Conn {
            rx: Dir::new(false),
            tx: Dir::new(false),
            streams: BTreeMap::new(),
            used: 0,
        });
        conn.used = self.clock;
        let tx = head.tx != 0;
        if head.bits & H2H_IN_STEP != 0 {
            // The direction got in step: a new connection, or one picked up
            // again after it was lost. The other gets in step on its own
            // and starts again then (its own first part): its table is not
            // this one's, and the server's may well be in step already, its
            // table known (it was dropped here, and every status after
            // that the table gave was lost with it). The parts are counted
            // on from the stretch before: one whose first parts went
            // missing is a gap, below, not the one before going on.
            if !tx {
                conn.streams.clear();
            }
            let dir = if tx { &mut conn.tx } else { &mut conn.rx };
            *dir = Dir::new(head.bits & H2H_FROM_START != 0);
            dir.next_seq = head.seq;
        }
        let dir = if tx { &mut conn.tx } else { &mut conn.rx };
        if head.seq != dir.next_seq {
            // Parts were lost: what they did to the table is not known.
            *dir = Dir::new(false);
        }
        dir.next_seq = head.seq.wrapping_add(1);
        let starts_frame = head.bits & H2H_FRAME_START != 0;
        if head.bits & H2H_PICKED_UP != 0 {
            // Of the call the direction got in step at by the look of its
            // bytes, which may be a body's (frames sent as data): a block
            // read from them may name a stream wrongly, and what it added
            // to the table the real one does not have. The table is picked
            // up from the next block after it, as from any block: what is
            // known of it from there on is right.
            let seq = dir.next_seq;
            *dir = Dir::new(false);
            dir.next_seq = seq;
            return;
        }
        let begins_block =
            head.frame_type == FRAME_HEADERS || head.frame_type == FRAME_PUSH_PROMISE;
        if dir.midway {
            // A block starts with a HEADERS or a PUSH_PROMISE frame.
            if !(starts_frame && begins_block) {
                return;
            }
            dir.midway = false;
        }
        if starts_frame {
            dir.frame.clear();
        }
        dir.frame.extend_from_slice(data);
        if head.left != 0 {
            return;
        }
        let Some(part) = fragment(head.frame_type, head.frame_flags, &dir.frame) else {
            let seq = dir.next_seq;
            *dir = Dir::new(false);
            dir.next_seq = seq;
            return;
        };
        if begins_block {
            dir.block.clear();
            dir.block_sid = head.sid;
            dir.block_push = head.frame_type == FRAME_PUSH_PROMISE;
            dir.block_ends_stream = !dir.block_push && head.frame_flags & FLAG_END_STREAM != 0;
            dir.block_open = true;
        } else if !dir.block_open {
            // The rest of a block whose start was not seen: what it did to
            // the table is not known.
            let seq = dir.next_seq;
            *dir = Dir::new(false);
            dir.next_seq = seq;
            return;
        }
        dir.block.extend_from_slice(part);
        if head.frame_flags & FLAG_END_HEADERS == 0 {
            return;
        }
        dir.block_open = false;
        if dir.block_push {
            // What it adds to the table is the server's, which later
            // blocks refer to; its fields name nothing here.
            if dir
                .decoder
                .decode_seen(&dir.block, |_, _| {}, |_| {})
                .is_err()
            {
                let seq = dir.next_seq;
                *dir = Dir::new(false);
                dir.next_seq = seq;
            }
            return;
        }
        let sid = dir.block_sid;
        let ends = tx && dir.block_ends_stream;
        let meta = conn.streams.entry(sid).or_default();
        let paths = &mut self.paths;
        // The block is a request's first: it has the method.
        let mut first = false;
        // A field whose name is not known may be the content-type, if its
        // value is one a gRPC request's has.
        let mut maybe_grpc = false;
        let decoded = dir.decoder.decode_seen(
            &dir.block,
            |name, value| match (tx, name) {
                (false, b":method") => {
                    first = true;
                    meta.method = method(value).map(|_| shared_path(paths, value));
                }
                (false, b"content-type") => {
                    meta.grpc = Some(value.starts_with(b"application/grpc"));
                }
                // The response's own: an interim one (100, 103) is followed
                // by it.
                (true, b":status") => {
                    if let Some(status) = http_status(value).filter(|s| *s >= 200) {
                        meta.http_status = Some(status);
                    }
                }
                // Without its query, as the kernel side leaves an HTTP/1
                // path: a query is not which method was called (each one
                // was a row of its own) and is not for showing (tokens).
                (false, b":path") => {
                    let end = value.iter().position(|&b| b == b'?');
                    meta.path = Some(shared_path(paths, &value[..end.unwrap_or(value.len())]));
                }
                (false, b"traceparent") => meta.trace = trace_id(value),
                (true, b"grpc-status") => {
                    meta.grpc_status = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                }
                _ => {}
            },
            |value| maybe_grpc |= value.starts_with(b"application/grpc"),
        );
        // All of a request's first block was read and it has no
        // content-type that says gRPC, under a name that is known or one
        // that is not: not gRPC.
        let read = match decoded {
            Ok(Seen::All) => true,
            Ok(Seen::Values) => !maybe_grpc,
            _ => false,
        };
        if read && first && meta.grpc.is_none() {
            meta.grpc = Some(false);
        }
        if decoded.is_err() {
            // What the block said before it broke is not to be trusted
            // either, nor the table after it: start over from the next block.
            conn.streams.remove(&sid);
            let seq = dir.next_seq;
            *dir = Dir::new(false);
            dir.next_seq = seq;
            return;
        }
        if ends {
            if let Some(meta) = conn.streams.remove(&sid) {
                self.finish(head.conn, sid, meta);
            }
        } else if conn.streams.len() > STREAMS_PER_CONN {
            conn.streams.pop_first();
        }
    }

    /// What the server process read of a stream's headers or its status.
    /// A request's fields start a stream's entry; a status joins it.
    pub fn on_fields(&mut self, e: &H2Fields) {
        let key = (e.conn, e.sid);
        let at = e.hdr.ts_boot_ns;
        let trace = (e.has_trace != 0)
            .then(|| <[u8; 32]>::try_from(&e.trace[..]).ok())
            .flatten()
            .filter(|id| valid_id(id));
        let path = (e.what == H2F_REQUEST && e.path_len != 0)
            .then(|| self.path_from_process(e.path_bytes()))
            .flatten();
        // gRPC status codes are 0 to 16.
        let status = (e.has_status != 0 && e.status <= 16).then_some(e.status);
        if e.what == H2F_REQUEST {
            self.fields.remove(&key);
        }
        let generation = self.fields_generation;
        let entry = self.fields.entry(key).or_insert_with(|| {
            self.fields_order.push_back((key, generation));
            Fields {
                generation,
                status_ns: None,
                path: None,
                trace: None,
                status: None,
            }
        });
        if e.what == H2F_REQUEST {
            entry.path = path;
            entry.trace = trace;
        } else if e.what == H2F_RESPONSE {
            entry.status_ns = Some(at);
            entry.status = status;
        }
        self.fields_generation += 1;
        while self.fields_order.len() > FIELDS_MAX {
            if let Some((old, generation)) = self.fields_order.pop_front()
                && self
                    .fields
                    .get(&old)
                    .is_some_and(|f| f.generation == generation)
            {
                self.fields.remove(&old);
            }
        }
    }

    /// `/package.Service/Method` as the process holds it, without a query,
    /// as the header blocks' path is taken. A path that fills the space for
    /// it may have been cut: not taken, unless its query began before that.
    fn path_from_process(&mut self, path: &[u8]) -> Option<Rc<str>> {
        let query = path.iter().position(|&b| b == b'?');
        let whole = query.is_some() || path.len() < H2F_PATH_LEN;
        let path = &path[..query.unwrap_or(path.len())];
        let ok =
            whole && path.first() == Some(&b'/') && path.iter().all(|b| (0x21..0x7f).contains(b));
        ok.then(|| shared_path(&mut self.paths, path))
    }

    fn finish(&mut self, conn: u64, sid: u32, meta: Meta) {
        self.finished.insert((conn, sid), meta);
        self.order.push_back((conn, sid));
        // One whose request is never shown goes when this many finished
        // after it.
        if self.order.len() > FINISHED_MAX
            && let Some(old) = self.order.pop_front()
        {
            self.finished.remove(&old);
        }
    }

    /// The kernel side says a connection is closed: every record of it has
    /// come in. Its requests among them are shown first (`forget_closed`).
    pub fn on_closed(&mut self, conn: u64) {
        self.closed.push(conn);
    }

    /// Let go of the connections that were closed. Without this, one kept
    /// per connection ever seen: 144 MiB after 60000 connections of one
    /// call each, where a server's are short-lived.
    pub fn forget_closed(&mut self) {
        for conn in self.closed.drain(..) {
            self.conns.remove(&conn);
        }
    }

    fn drop_idle(&mut self) {
        let mut ages: Vec<u64> = self.conns.values().map(|conn| conn.used).collect();
        ages.sort_unstable();
        let cut = ages[ages.len() / 4];
        self.conns.retain(|_, conn| conn.used > cut);
    }

    /// What is known about a stream whose request is being shown. `None`
    /// if none of its header blocks was seen.
    pub fn take(&mut self, conn: u64, sid: u32) -> Option<Meta> {
        if let Some(meta) = self.finished.remove(&(conn, sid)) {
            return Some(meta);
        }
        // Its last header block has not come by yet (it was cut across two
        // writes): what there is so far.
        self.conns.get_mut(&conn)?.streams.remove(&sid)
    }

    /// What is known so far about a stream whose request is in flight.
    pub fn so_far(&self, conn: u64, sid: u32) -> Option<Meta> {
        let mut meta = self
            .finished
            .get(&(conn, sid))
            .or_else(|| self.conns.get(&conn)?.streams.get(&sid))
            .cloned();
        if let Some(read) = self.fields.get(&(conn, sid)) {
            let meta = meta.get_or_insert_with(Meta::default);
            meta.path = meta.path.take().or_else(|| read.path.clone());
            meta.trace = meta.trace.or(read.trace);
        }
        meta
    }

    /// As `take`, with what the server process read of the stream added
    /// where the header blocks gave nothing. The status only if it was
    /// written by the request's end (`end_ns`, boot time).
    pub fn take_at(&mut self, conn: u64, sid: u32, end_ns: u64) -> Option<Meta> {
        let read = self.fields.remove(&(conn, sid));
        let mut meta = self.take(conn, sid);
        if let Some(read) = read {
            let meta = meta.get_or_insert_with(Meta::default);
            meta.path = meta.path.take().or(read.path);
            meta.trace = meta.trace.or(read.trace);
            if read
                .status_ns
                .is_some_and(|at| at <= end_ns + FIELDS_SLACK_NS)
            {
                meta.grpc_status = meta.grpc_status.or(read.status);
            }
        }
        meta
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::EventHeader;
    use fluke_hpack::Encoder;

    use super::super::hpack::TestEncoder;

    /// A part as the kernel side sends it; the first of a direction (seq 0)
    /// is where it got in step.
    fn head(conn: u64, seq: u32, sid: u32, tx: bool, flags: u8, bits: u8, left: u16) -> H2Headers {
        // SAFETY: plain integers; all zeroes is a valid value.
        let hdr: EventHeader = unsafe { std::mem::zeroed() };
        let bits = bits | if seq == 0 { H2H_IN_STEP } else { 0 };
        H2Headers {
            hdr,
            conn,
            seq,
            sid,
            tx: u8::from(tx),
            frame_type: FRAME_HEADERS,
            frame_flags: flags,
            bits,
            len: 0,
            left,
        }
    }

    const WHOLE: u8 = H2H_FRAME_START | H2H_FROM_START;

    #[test]
    fn a_request_and_its_trailers_give_path_trace_and_status() {
        let mut client = Encoder::new();
        let mut server = Encoder::new();
        let mut meta = H2Meta::default();
        for (seq, sid) in [(0u32, 1u32), (1, 3)] {
            let block = client.encode(vec![
                (&b":method"[..], &b"POST"[..]),
                (&b":path"[..], &b"/x.S/U"[..]),
                (&b"content-type"[..], &b"application/grpc+proto"[..]),
                (
                    &b"traceparent"[..],
                    &b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"[..],
                ),
            ]);
            // Cut in two parts, as a block longer than one event is.
            let (a, b) = block.split_at(block.len() / 2);
            meta.on_headers(
                &head(
                    7,
                    seq * 2,
                    sid,
                    false,
                    FLAG_END_HEADERS,
                    WHOLE,
                    b.len() as u16,
                ),
                a,
            );
            meta.on_headers(
                &head(
                    7,
                    seq * 2 + 1,
                    sid,
                    false,
                    FLAG_END_HEADERS,
                    H2H_FROM_START,
                    0,
                ),
                b,
            );
        }
        let trailers = server.encode(vec![(&b"grpc-status"[..], &b"5"[..])]);
        meta.on_headers(
            &head(7, 0, 3, true, FLAG_END_HEADERS | FLAG_END_STREAM, WHOLE, 0),
            &trailers,
        );
        assert_eq!(
            meta.take(7, 3),
            Some(Meta {
                path: Some("/x.S/U".into()),
                trace: Some(*b"4bf92f3577b34da6a3ce929d0e0e4736"),
                grpc_status: Some(5),
                method: Some("POST".into()),
                grpc: Some(true),
                http_status: None,
            })
        );
        // The other stream has not ended: what its request said.
        assert_eq!(meta.take(7, 1).and_then(|m| m.path), Some("/x.S/U".into()));
        assert_eq!(meta.take(7, 9), None);
    }

    fn fields_event(conn: u64, sid: u32, what: u8, at_ns: u64) -> H2Fields {
        // SAFETY: plain integers and bytes; all zeroes is a valid value.
        let mut e: H2Fields = unsafe { std::mem::zeroed() };
        e.hdr.ts_boot_ns = at_ns;
        e.conn = conn;
        e.sid = sid;
        e.what = what;
        e
    }

    fn request_fields(conn: u64, sid: u32, at_ns: u64, trace: &[u8; 32], path: &str) -> H2Fields {
        let mut e = fields_event(conn, sid, H2F_REQUEST, at_ns);
        e.has_trace = 1;
        e.trace = *trace;
        e.path[..path.len()].copy_from_slice(path.as_bytes());
        e.path_len = path.len() as u8;
        e
    }

    fn status_field(conn: u64, sid: u32, at_ns: u64, status: u32) -> H2Fields {
        let mut e = fields_event(conn, sid, H2F_RESPONSE, at_ns);
        e.has_status = 1;
        e.status = status;
        e
    }

    const TRACE: &[u8; 32] = b"4bf92f3577b34da6a3ce929d0e0e4736";

    #[test]
    fn a_stream_in_flight_is_named_without_being_taken() {
        let mut meta = H2Meta::default();
        meta.on_fields(&request_fields(7, 3, 1_000, TRACE, "/x.S/U"));
        let so_far = meta.so_far(7, 3).unwrap();
        assert_eq!(so_far.path.as_deref(), Some("/x.S/U"));
        assert_eq!(meta.so_far(7, 3).unwrap().path, so_far.path);
        assert!(meta.so_far(7, 5).is_none());
    }

    #[test]
    fn what_the_process_read_fills_in_what_the_blocks_could_not_give() {
        let mut meta = H2Meta::default();
        meta.on_fields(&request_fields(7, 3, 1_000, TRACE, "/x.S/U"));
        meta.on_fields(&status_field(7, 3, 1_900, 14));
        let got = meta.take_at(7, 3, 2_000).unwrap();
        assert_eq!(got.path.as_deref(), Some("/x.S/U"));
        assert_eq!(got.trace(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
        assert_eq!(got.grpc_status, Some(14));
        // Used once.
        assert_eq!(meta.take_at(7, 3, 2_000), None);
    }

    #[test]
    fn a_status_written_after_the_request_ended_does_not_take_its_trace_id() {
        // A call the client gave up on after 20 ms: the handler goes on and
        // writes a status 150 ms in, which comes in before the request is
        // shown when both are in one batch of events.
        let mut meta = H2Meta::default();
        meta.on_fields(&request_fields(7, 3, 1_000_000, TRACE, "/x.S/U"));
        meta.on_fields(&status_field(7, 3, 150_000_000, 4));
        let got = meta.take_at(7, 3, 20_000_000).unwrap();
        assert_eq!(got.trace(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
        assert_eq!(got.path.as_deref(), Some("/x.S/U"));
        // Not the request's: written after it was over.
        assert_eq!(got.grpc_status, None);
    }

    #[test]
    fn what_the_blocks_gave_is_kept() {
        let mut client = Encoder::new();
        let mut meta = H2Meta::default();
        let block = client.encode(vec![(&b":path"[..], &b"/from.Blocks/M"[..])]);
        meta.on_headers(&head(7, 0, 5, false, FLAG_END_HEADERS, WHOLE, 0), &block);
        meta.on_fields(&request_fields(7, 5, 1_000, TRACE, "/from.Process/M"));
        let got = meta.take_at(7, 5, 2_000).unwrap();
        assert_eq!(got.path.as_deref(), Some("/from.Blocks/M"));
        assert_eq!(got.trace(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));
    }

    #[test]
    fn what_was_read_of_a_stream_is_its_request_s_whenever_it_was_read() {
        // A stream opened and reset in one read is over before the process
        // has looked at its headers.
        let mut meta = H2Meta::default();
        meta.on_fields(&request_fields(7, 3, 5_200_000_000, TRACE, "/x.S/U"));
        let got = meta.take_at(7, 3, 5_100_000_000).unwrap();
        assert_eq!(got.path.as_deref(), Some("/x.S/U"));
        // The same stream id on another connection is another stream.
        meta.on_fields(&request_fields(7, 5, 1_000, TRACE, "/x.S/U"));
        assert_eq!(meta.take_at(8, 5, 2_000), None);
    }

    #[test]
    fn values_that_are_not_what_they_should_be_are_not_taken() {
        let mut meta = H2Meta::default();
        let mut e = request_fields(7, 3, 1_000, b"zzzz2f3577b34da6a3ce929d0e0e4736", "/x.S/U");
        meta.on_fields(&e);
        e.sid = 5;
        e.trace = [b'0'; 32];
        meta.on_fields(&e);
        meta.on_fields(&status_field(7, 3, 1_100, 17));
        let got = meta.take_at(7, 3, 2_000).unwrap();
        assert_eq!(got.path.as_deref(), Some("/x.S/U"));
        assert_eq!((got.trace, got.grpc_status), (None, None));
        assert_eq!(meta.take_at(7, 5, 2_000).unwrap().trace, None);
        // A path that fills the space may have been cut.
        let long = format!("/{}", "a".repeat(H2F_PATH_LEN - 1));
        let mut e = fields_event(7, 9, H2F_REQUEST, 1_000);
        e.path[..long.len()].copy_from_slice(long.as_bytes());
        e.path_len = long.len() as u8;
        meta.on_fields(&e);
        assert_eq!(meta.take_at(7, 9, 2_000).unwrap().path, None);
        // A query is left out, as it is of a path from the header blocks:
        // it is not which method was called. One that was cut says nothing
        // against the path before it.
        meta.on_fields(&request_fields(
            7,
            11,
            1_000,
            TRACE,
            "/items/list?token=abc&page=2",
        ));
        assert_eq!(
            meta.take_at(7, 11, 2_000).unwrap().path.as_deref(),
            Some("/items/list")
        );
        let cut = format!("/items?{}", "q".repeat(H2F_PATH_LEN));
        let mut e = fields_event(7, 13, H2F_REQUEST, 1_000);
        e.path.copy_from_slice(&cut.as_bytes()[..H2F_PATH_LEN]);
        e.path_len = H2F_PATH_LEN as u8;
        meta.on_fields(&e);
        assert_eq!(
            meta.take_at(7, 13, 2_000).unwrap().path.as_deref(),
            Some("/items")
        );
    }

    #[test]
    fn blocks_of_the_call_a_direction_got_in_step_at_are_not_believed() {
        // A body that is frames, read alone, got the direction in step:
        // its block names a stream and adds a path to the table.
        let mut fake = TestEncoder::new();
        let mut real = TestEncoder::new();
        let mut meta = H2Meta::default();
        let picked = H2H_FRAME_START | H2H_PICKED_UP;
        let block = fake.encode(&[(":path", "/decoy/Wrong")]);
        meta.on_headers(&head(7, 0, 1, false, FLAG_END_HEADERS, picked, 0), &block);
        // The real table had /a/One before; the next block adds /b/Two, and
        // the one after names /a/One by the table, where the decoy's went.
        let _ = real.encode(&[(":path", "/a/One")]);
        let block = real.encode(&[(":path", "/b/Two")]);
        meta.on_headers(
            &head(7, 1, 3, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &block,
        );
        let block = real.encode(&[(":path", "/a/One")]);
        meta.on_headers(
            &head(7, 2, 5, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &block,
        );
        assert_eq!(meta.take(7, 1).and_then(|m| m.path), None);
        assert_eq!(
            meta.take(7, 3).and_then(|m| m.path).as_deref(),
            Some("/b/Two")
        );
        assert_eq!(meta.take(7, 5).and_then(|m| m.path), None);
    }

    #[test]
    fn the_server_s_table_is_kept_when_the_client_s_side_gets_in_step() {
        let mut server = TestEncoder::new();
        let mut meta = H2Meta::default();
        let block = server.encode(&[(":status", "200"), ("grpc-status", "4")]);
        meta.on_headers(
            &head(7, 0, 1, true, FLAG_END_HEADERS | FLAG_END_STREAM, WHOLE, 0),
            &block,
        );
        // The client's side gets in step after the server's did.
        let block = TestEncoder::new().encode(&[(":path", "/x.S/U")]);
        meta.on_headers(
            &head(7, 0, 3, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &block,
        );
        // Named by the server's table.
        let block = server.encode(&[(":status", "200"), ("grpc-status", "4")]);
        meta.on_headers(
            &head(7, 1, 3, true, FLAG_END_HEADERS | FLAG_END_STREAM, WHOLE, 0),
            &block,
        );
        let got = meta.take(7, 3).unwrap();
        assert_eq!(
            (got.path.as_deref(), got.grpc_status),
            (Some("/x.S/U"), Some(4))
        );
    }

    #[test]
    fn a_trace_id_of_zeros_in_a_block_is_none() {
        let mut client = Encoder::new();
        let mut meta = H2Meta::default();
        let block = client.encode(vec![
            (&b":path"[..], &b"/x.S/U"[..]),
            (
                &b"traceparent"[..],
                &b"00-00000000000000000000000000000000-00f067aa0ba902b7-01"[..],
            ),
        ]);
        meta.on_headers(&head(7, 0, 1, false, FLAG_END_HEADERS, WHOLE, 0), &block);
        let got = meta.take(7, 1).unwrap();
        assert_eq!((got.path.as_deref(), got.trace), (Some("/x.S/U"), None));
    }

    #[test]
    fn what_was_read_and_never_shown_is_forgotten_oldest_first() {
        let mut meta = H2Meta::default();
        for sid in 0..(FIELDS_MAX as u32 + 10) {
            meta.on_fields(&request_fields(7, 2 * sid + 1, 1_000, TRACE, "/x.S/U"));
        }
        assert_eq!(meta.fields.len(), FIELDS_MAX);
        assert_eq!(meta.take_at(7, 1, 2_000), None);
        assert!(
            meta.take_at(7, 2 * (FIELDS_MAX as u32 + 9) + 1, 2_000)
                .is_some()
        );
    }

    #[test]
    fn a_connection_picked_up_late_is_named_as_far_as_can_be_known() {
        let mut client = TestEncoder::new();
        let mut meta = H2Meta::default();
        // A call before the agent: /a is in the client's table.
        client.encode(&[(":path", "/a"), ("te", "trailers")]);
        // Not followed from its first byte. /a comes as a reference to an
        // entry from before: not known. /b is new: spelled out.
        let old = client.encode(&[(":path", "/a")]);
        meta.on_headers(
            &head(1, 0, 7, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &old,
        );
        assert_eq!(meta.take(1, 7), Some(Meta::default()));
        let new = client.encode(&[(":path", "/b")]);
        meta.on_headers(
            &head(1, 1, 9, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &new,
        );
        assert_eq!(meta.take(1, 9).and_then(|m| m.path), Some("/b".into()));
        // ... and from then on it is in the part of the table that is known.
        let again = client.encode(&[(":path", "/b")]);
        assert_eq!(again.len(), 1);
        meta.on_headers(
            &head(1, 2, 11, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &again,
        );
        assert_eq!(meta.take(1, 11).and_then(|m| m.path), Some("/b".into()));
    }

    /// On a connection picked up late, a header sent with a new value each
    /// time keeps a name from before: its value still says it is not the
    /// content-type of a gRPC call, so the request has its method and its
    /// answer is known. Not when such a value could be that content-type.
    #[test]
    fn a_field_without_its_name_does_not_hide_what_a_request_is() {
        let mut client = TestEncoder::new();
        let mut server = TestEncoder::new();
        let mut meta = H2Meta::default();
        // Before the agent: the names are in the client's table.
        client.encode(&[
            (":method", "GET"),
            (":path", "/a"),
            (
                "traceparent",
                "00-11111111111111111111111111111111-1111111111111111-01",
            ),
            ("content-type", "text/plain"),
        ]);
        server.encode(&[(":status", "200")]);
        let late = H2H_FRAME_START;
        let mut seq = 0;
        let mut call = |meta: &mut H2Meta, sid: u32, fields: &[(&str, &str)]| {
            let block = client.encode(fields);
            meta.on_headers(&head(1, seq, sid, false, FLAG_END_HEADERS, late, 0), &block);
            let status = server.encode(&[(":status", "200")]);
            meta.on_headers(&head(1, seq, sid, true, FLAG_END_HEADERS, late, 0), &status);
            seq += 1;
            meta.take(1, sid).unwrap()
        };
        let got = call(
            &mut meta,
            3,
            &[
                (":method", "GET"),
                (":path", "/b"),
                (
                    "traceparent",
                    "00-22222222222222222222222222222222-2222222222222222-01",
                ),
            ],
        );
        // The trace id is under a name that is not known: not taken for one.
        assert_eq!(got.trace, None);
        assert_eq!(got.name().as_deref(), Some("GET /b"));
        assert_eq!(got.answer(), Answer::Ok);
        // A field of which nothing is known (/a, from before): may be anything.
        let got = call(&mut meta, 5, &[(":method", "GET"), (":path", "/a")]);
        assert_eq!(got.verb(), None);
        assert_eq!(got.answer(), Answer::NotKnown);
        // A value a gRPC call's content-type has, under a name not known
        // (that of the newest entry, the trace id of the first call here).
        let mut block = vec![0x83, 0x7e, 16];
        block.extend_from_slice(b"application/grpc");
        block.extend_from_slice(&[0x44, 2, b'/', b'c']);
        meta.on_headers(
            &head(1, 2, 7, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &block,
        );
        let got = meta.take(1, 7).unwrap();
        assert_eq!((got.path.as_deref(), got.verb()), (Some("/c"), None));
    }

    /// One request and its response on a connection followed from its start.
    fn answered(request: &[(&str, &str)], responses: &[&[(&str, &str)]]) -> Meta {
        let mut client = TestEncoder::new();
        let mut server = TestEncoder::new();
        let mut meta = H2Meta::default();
        meta.on_headers(
            &head(1, 0, 1, false, FLAG_END_HEADERS, WHOLE, 0),
            &client.encode(request),
        );
        for (seq, response) in responses.iter().enumerate() {
            meta.on_headers(
                &head(1, seq as u32, 1, true, FLAG_END_HEADERS, WHOLE, 0),
                &server.encode(response),
            );
        }
        meta.take(1, 1).unwrap()
    }

    #[test]
    fn a_request_that_is_not_grpc_has_its_method_and_the_response_s_status() {
        let get = [(":method", "GET"), (":path", "/users/7?full=1")];
        let got = answered(
            &get,
            &[&[(":status", "404"), ("content-type", "text/plain")]],
        );
        assert_eq!(got.name().as_deref(), Some("GET /users/7"));
        assert_eq!((got.http_status, got.answer()), (Some(404), Answer::Error));
        // An interim response is not the answer; a method the static table
        // does not have is spelled out.
        let put = [
            (":method", "PUT"),
            (":path", "/users/7"),
            ("content-type", "application/json"),
        ];
        let got = answered(&put, &[&[(":status", "103")], &[(":status", "201")]]);
        assert_eq!(got.name().as_deref(), Some("PUT /users/7"));
        assert_eq!((got.http_status, got.answer()), (Some(201), Answer::Ok));
        // Not a method, not a status: not taken.
        let odd = [(":method", "GE T"), (":path", "/x")];
        let got = answered(&odd, &[&[(":status", "20")]]);
        assert_eq!(got.name().as_deref(), Some("/x"));
        assert_eq!((got.http_status, got.answer()), (None, Answer::NotKnown));
    }

    #[test]
    fn a_grpc_call_is_named_by_its_path_and_judged_by_its_grpc_status() {
        let call = [
            (":method", "POST"),
            (":path", "/x.S/U"),
            ("content-type", "application/grpc"),
        ];
        // Failed with :status 200, as gRPC calls do.
        let got = answered(&call, &[&[(":status", "200")], &[("grpc-status", "13")]]);
        assert_eq!(got.name().as_deref(), Some("/x.S/U"));
        assert_eq!(got.answer(), Answer::Error);
        // 200 alone does not say it went well; a 503 from in front does say
        // it did not.
        assert_eq!(
            answered(&call, &[&[(":status", "200")]]).answer(),
            Answer::NotKnown
        );
        assert_eq!(
            answered(&call, &[&[(":status", "503")]]).answer(),
            Answer::Error
        );
    }

    #[test]
    fn a_request_that_may_be_grpc_is_not_given_a_method_nor_called_answered_well() {
        let mut client = TestEncoder::new();
        let mut server = TestEncoder::new();
        let mut meta = H2Meta::default();
        // Before the agent: the content-type is in the client's table.
        client.encode(&[(":path", "/x.S/U"), ("content-type", "application/grpc")]);
        let block = client.encode(&[
            (":method", "POST"),
            (":path", "/x.S/V"),
            ("content-type", "application/grpc"),
        ]);
        meta.on_headers(
            &head(1, 0, 3, false, FLAG_END_HEADERS, H2H_FRAME_START, 0),
            &block,
        );
        meta.on_headers(
            &head(1, 0, 3, true, FLAG_END_HEADERS, WHOLE, 0),
            &server.encode(&[(":status", "200")]),
        );
        let got = meta.take(1, 3).unwrap();
        assert_eq!((got.method.as_deref(), got.grpc), (Some("POST"), None));
        assert_eq!(got.name().as_deref(), Some("/x.S/V"));
        assert_eq!(got.answer(), Answer::NotKnown);
    }

    #[test]
    fn after_a_missed_part_nothing_is_taken_from_the_old_table() {
        let mut client = TestEncoder::new();
        let mut meta = H2Meta::default();
        let first = client.encode(&[(":path", "/a")]);
        meta.on_headers(&head(2, 0, 1, false, FLAG_END_HEADERS, WHOLE, 0), &first);
        assert_eq!(meta.take(2, 1).and_then(|m| m.path), Some("/a".into()));
        // A block the agent never got (seq 1) added /lost to the table.
        client.encode(&[(":path", "/lost")]);
        // The next one refers to /a, which is now one entry further back
        // than the agent's table says: with the old table it would come out
        // as /lost's neighbour. It must not come out as anything.
        let next = client.encode(&[(":path", "/a")]);
        assert_eq!(next.len(), 1);
        meta.on_headers(&head(2, 2, 5, false, FLAG_END_HEADERS, WHOLE, 0), &next);
        assert_eq!(meta.take(2, 5), Some(Meta::default()));
    }

    #[test]
    fn padding_and_priority_are_not_part_of_the_block() {
        let mut client = Encoder::new();
        let mut meta = H2Meta::default();
        let block = client.encode(vec![(&b":path"[..], &b"/p"[..])]);
        let mut payload = vec![3u8, 0, 0, 0, 0, 16];
        payload.extend(&block);
        payload.extend([0, 0, 0]);
        meta.on_headers(
            &head(
                1,
                0,
                1,
                false,
                FLAG_END_HEADERS | FLAG_PADDED | FLAG_PRIORITY,
                WHOLE,
                0,
            ),
            &payload,
        );
        assert_eq!(meta.take(1, 1).and_then(|m| m.path), Some("/p".into()));
    }

    #[test]
    fn finished_streams_are_kept_until_shown_and_no_more_than_the_limit() {
        let mut meta = H2Meta::default();
        for conn in 0..2 * FINISHED_MAX as u64 {
            meta.finish(100 + conn, 1, Meta::default());
        }
        assert_eq!(meta.finished.len(), FINISHED_MAX);
        assert_eq!(meta.order.len(), FINISHED_MAX);
        assert!(meta.take(100, 1).is_none());
        assert!(meta.take(100 + 2 * FINISHED_MAX as u64 - 1, 1).is_some());
        // Shown ones leave the queue as others finish: it does not grow.
        for conn in 0..3 * FINISHED_MAX as u64 {
            meta.finish(1_000_000 + conn, 1, Meta::default());
            assert!(meta.take(1_000_000 + conn, 1).is_some());
        }
        assert_eq!(meta.order.len(), FINISHED_MAX);
    }

    #[test]
    fn a_closed_connection_is_let_go_after_its_requests_were_shown() {
        let mut meta = H2Meta::default();
        let mut client = Encoder::new();
        let block = client.encode(vec![(&b":path"[..], &b"/x.S/U"[..])]);
        meta.on_headers(&head(7, 0, 1, false, FLAG_END_HEADERS, WHOLE, 0), &block);
        meta.on_closed(7);
        // The request's record came in with the closing: still named.
        assert_eq!(meta.take(7, 1).and_then(|m| m.path), Some("/x.S/U".into()));
        meta.forget_closed();
        assert!(meta.conns.is_empty());
    }

    #[test]
    fn a_path_is_kept_without_its_query() {
        let mut meta = H2Meta::default();
        let mut client = Encoder::new();
        let block = client.encode(vec![(&b":path"[..], &b"/items/5?token=SECRET"[..])]);
        let flags = FLAG_END_HEADERS | FLAG_END_STREAM;
        meta.on_headers(&head(7, 0, 1, false, flags, WHOLE, 0), &block);
        assert_eq!(
            meta.take(7, 1).and_then(|m| m.path),
            Some("/items/5".into())
        );
    }

    /// `:method GET`, `:scheme http` and `:path` given, added to the table.
    fn literal_path(path: &[u8]) -> Vec<u8> {
        let mut block = vec![0x82, 0x86, 0x44, path.len() as u8];
        block.extend_from_slice(path);
        block
    }

    fn part(seq: u32, sid: u32, frame_type: u8, flags: u8) -> H2Headers {
        let mut h = head(7, seq, sid, false, flags, WHOLE, 0);
        h.frame_type = frame_type;
        h
    }

    #[test]
    fn what_a_push_promise_adds_to_the_server_s_table_is_kept() {
        let mut meta = H2Meta::default();
        let both = FLAG_END_HEADERS | FLAG_END_STREAM;
        let tx = |seq, sid, frame_type, flags| {
            let mut h = head(7, seq, sid, true, flags, WHOLE, 0);
            h.frame_type = frame_type;
            h
        };
        for (seq, sid) in [(0, 1), (1, 3), (2, 5)] {
            meta.on_headers(&part(seq, sid, FRAME_HEADERS, both), &[0x82, 0x84]);
        }
        // :status 404, then 500, each added to the table: [500, 404].
        meta.on_headers(&tx(0, 1, FRAME_HEADERS, both), b"\x48\x03404");
        meta.on_headers(&tx(1, 3, FRAME_HEADERS, both), b"\x48\x03500");
        // The server promises stream 2 on stream 5: [/a.css, 500, 404].
        meta.on_headers(
            &tx(2, 5, FRAME_PUSH_PROMISE, FLAG_END_HEADERS),
            b"\0\0\0\x02\x44\x06/a.css",
        );
        // Its index 63: 500.
        meta.on_headers(&tx(3, 5, FRAME_HEADERS, both), &[0xbf]);
        for (sid, status) in [(1, 404), (3, 500), (5, 500)] {
            assert_eq!(
                meta.take(7, sid).and_then(|m| m.http_status),
                Some(status),
                "{sid}"
            );
        }
    }

    #[test]
    fn a_block_ends_at_its_end_headers_however_little_its_frames_hold() {
        let mut meta = H2Meta::default();
        // Nothing in the HEADERS frame, all in the CONTINUATION.
        meta.on_headers(&part(0, 1, FRAME_HEADERS, FLAG_END_STREAM), &[]);
        meta.on_headers(&part(1, 1, 9, FLAG_END_HEADERS), &literal_path(b"/a/One"));
        // All in the HEADERS frame, nothing in the CONTINUATION.
        meta.on_headers(
            &part(2, 3, FRAME_HEADERS, FLAG_END_STREAM),
            &literal_path(b"/b/Two"),
        );
        meta.on_headers(&part(3, 3, 9, FLAG_END_HEADERS), &[]);
        // The table's newest first.
        let both = FLAG_END_HEADERS | FLAG_END_STREAM;
        meta.on_headers(&part(4, 5, FRAME_HEADERS, both), &[0x82, 0x86, 0xbe]);
        meta.on_headers(&part(5, 7, FRAME_HEADERS, both), &[0x82, 0x86, 0xbf]);
        for (sid, path) in [(1, "/a/One"), (3, "/b/Two"), (5, "/b/Two"), (7, "/a/One")] {
            assert_eq!(
                meta.take(7, sid).and_then(|m| m.path),
                Some(path.into()),
                "{sid}"
            );
        }
    }

    #[test]
    fn the_rest_of_a_block_not_begun_is_not_the_last_ones() {
        let mut meta = H2Meta::default();
        meta.on_headers(
            &part(0, 1, FRAME_HEADERS, FLAG_END_HEADERS),
            &literal_path(b"/a/One"),
        );
        // A CONTINUATION after a block that has ended: not more of that one.
        meta.on_headers(&part(1, 1, 9, FLAG_END_HEADERS), &literal_path(b"/b/Two"));
        meta.on_headers(
            &part(2, 3, FRAME_HEADERS, FLAG_END_HEADERS),
            &[0x82, 0x86, 0xbe],
        );
        assert_eq!(meta.take(7, 1).and_then(|m| m.path), Some("/a/One".into()));
        // What the table holds is not known now.
        assert_eq!(meta.take(7, 3).and_then(|m| m.path), None);
    }
}
