//! Puts HTTP requests and responses back together from a connection.

use std::collections::{HashMap, VecDeque};
use std::io::Read;

use chrono::{DateTime, Utc};

use crate::hpack::Decoder;
use crate::tls::Side;

/// Bytes kept of one body; the length is counted in full.
pub const MAX_BODY: usize = 4 * 1024 * 1024;

/// Bytes a compressed body may unpack to.
const MAX_UNPACKED: u64 = 16 * 1024 * 1024;

const MAX_HEAD: usize = 256 * 1024;
const MAX_FRAMES: usize = 1_000;
const MAX_FRAME_TEXT: usize = 256 * 1024;

pub type Headers = Vec<(String, String)>;

/// The value of a header.
pub fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    let found = headers
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.as_str())
}

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub headers: Headers,
    pub body: Vec<u8>,
    /// Length of the body, also of the part that is not kept.
    pub len: u64,
    pub done: bool,
}

impl Message {
    fn add(&mut self, data: &[u8]) {
        self.len += data.len() as u64;
        let room = MAX_BODY.saturating_sub(self.body.len());
        self.body.extend(&data[..data.len().min(room)]);
    }

    /// The body without the compression used for the transfer.
    pub fn unpacked(&self) -> Vec<u8> {
        let coding = header(&self.headers, "content-encoding").unwrap_or_default();
        let mut out = Vec::new();
        let mut unpack = |reader: &mut dyn Read| {
            // A body that is still arriving unpacks up to where it ends.
            let mut chunk = [0; 16 * 1024];
            while let Ok(n @ 1..) = reader.read(&mut chunk) {
                out.extend(&chunk[..n]);
                if out.len() as u64 > MAX_UNPACKED {
                    break;
                }
            }
        };
        let body = self.body.as_slice();
        match coding.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => unpack(&mut flate2::read::MultiGzDecoder::new(body)),
            "deflate" => unpack(&mut flate2::read::ZlibDecoder::new(body)),
            "br" => unpack(&mut brotli_decompressor::Decompressor::new(body, 16 * 1024)),
            "zstd" => {
                if let Ok(mut reader) = ruzstd::decoding::StreamingDecoder::new(body) {
                    unpack(&mut reader);
                }
            }
            _ => return self.body.clone(),
        }
        if out.is_empty() {
            self.body.clone()
        } else {
            out
        }
    }
}

/// A message on a WebSocket.
#[derive(Debug, Clone)]
pub struct Frame {
    pub ts: DateTime<Utc>,
    pub outgoing: bool,
    pub text: Option<String>,
    pub len: usize,
}

/// A request with its response.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub started: DateTime<Utc>,
    pub changed: DateTime<Utc>,
    pub protocol: &'static str,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub request: Message,
    pub response: Message,
    pub frames: Vec<Frame>,
}

impl Exchange {
    fn new(protocol: &'static str, ts: DateTime<Utc>) -> Self {
        Self {
            started: ts,
            changed: ts,
            protocol,
            method: String::new(),
            scheme: String::new(),
            host: String::new(),
            path: String::new(),
            status: None,
            request: Message::default(),
            response: Message::default(),
            frames: Vec::new(),
        }
    }

    /// Bytes of memory used by the contents.
    pub fn size(&self) -> usize {
        let headers = |headers: &Headers| -> usize {
            headers.iter().map(|(n, v)| n.len() + v.len() + 48).sum()
        };
        let frames: usize = (self.frames.iter())
            .map(|f| f.text.as_ref().map_or(0, String::len) + 64)
            .sum();
        512 + self.path.len()
            + headers(&self.request.headers)
            + headers(&self.response.headers)
            + self.request.body.len()
            + self.response.body.len()
            + frames
    }
}

/// Where exchanges are kept.
pub trait Sink {
    fn open(&mut self, exchange: Exchange) -> u64;
    /// Changes an exchange, unless it has been dropped.
    fn change(&mut self, id: u64, change: &mut dyn FnMut(&mut Exchange));
}

/// The bytes make no sense, so the connection cannot be followed any further.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken;

type Result<T = ()> = std::result::Result<T, Broken>;

/// Follows one connection.
pub struct Conversation {
    secure: bool,
    protocol: Protocol,
    /// What the server sent before the client made the protocol clear.
    early: Vec<u8>,
    first: Vec<u8>,
}

enum Protocol {
    Unknown,
    Http1(Box<Http1>),
    Http2(Box<Http2>),
    Raw(u64),
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl Conversation {
    pub fn new(secure: bool) -> Self {
        Self {
            secure,
            protocol: Protocol::Unknown,
            early: Vec::new(),
            first: Vec::new(),
        }
    }

    pub fn feed(
        &mut self,
        side: Side,
        data: &[u8],
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) -> Result {
        if data.is_empty() {
            return Ok(());
        }
        if let Protocol::Unknown = self.protocol {
            if side == Side::Server && self.first.is_empty() && self.early.len() < MAX_HEAD {
                self.early.extend(data);
                return Ok(());
            }
            if side == Side::Client {
                self.first.extend(data);
            } else {
                self.early.extend(data);
            }
            let Some(protocol) = self.recognize(ts, sink)? else {
                return Ok(());
            };
            self.protocol = protocol;
            let (first, early) = (
                std::mem::take(&mut self.first),
                std::mem::take(&mut self.early),
            );
            self.pass(Side::Client, &first, ts, sink)?;
            return self.pass(Side::Server, &early, ts, sink);
        }
        self.pass(side, data, ts, sink)
    }

    fn recognize(&self, ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result<Option<Protocol>> {
        let first = self.first.as_slice();
        if first.starts_with(PREFACE) {
            return Ok(Some(Protocol::Http2(Box::new(Http2::new(self.secure)))));
        }
        if PREFACE.starts_with(first) {
            return Ok(None);
        }
        // A method in capitals and a space.
        let word = first.iter().take_while(|b| b.is_ascii_uppercase()).count();
        if word == first.len() && word < 12 {
            return Ok(None);
        }
        if (3..12).contains(&word) && first[word] == b' ' {
            return Ok(Some(Protocol::Http1(Box::new(Http1::new(self.secure)))));
        }
        if !self.secure {
            // The packet view shows other unencrypted protocols.
            return Err(Broken);
        }
        Ok(Some(Protocol::Raw(sink.open(Exchange::new("TLS", ts)))))
    }

    fn pass(&mut self, side: Side, data: &[u8], ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result {
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.protocol {
            Protocol::Unknown => Ok(()),
            Protocol::Http1(http) => http.feed(side, data, ts, sink),
            Protocol::Http2(http) => http.feed(side, data, ts, sink),
            Protocol::Raw(id) => {
                sink.change(*id, &mut |e| {
                    e.changed = ts;
                    message(e, side).add(data);
                });
                Ok(())
            }
        }
    }

    /// The connection has ended.
    pub fn end(&mut self, ts: DateTime<Utc>, sink: &mut dyn Sink) {
        if let Protocol::Http1(http) = &mut self.protocol
            && let (Some(id), State::UntilEnd) = (http.server.current, http.server.state)
        {
            sink.change(id, &mut |e| {
                e.changed = ts;
                e.response.done = true;
            });
        }
    }
}

fn message(exchange: &mut Exchange, side: Side) -> &mut Message {
    match side {
        Side::Client => &mut exchange.request,
        Side::Server => &mut exchange.response,
    }
}

// ---------------------------------------------------------------- HTTP/1.1

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    Body(u64),
    ChunkSize,
    Chunk(u64),
    /// The line break after a chunk.
    ChunkEnd,
    Trailer,
    UntilEnd,
    Upgraded,
}

struct Half {
    buffer: Vec<u8>,
    state: State,
    current: Option<u64>,
}

impl Half {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            state: State::Head,
            current: None,
        }
    }
}

struct Http1 {
    secure: bool,
    client: Half,
    server: Half,
    /// Requests without a response, and whether it will have no body.
    open: VecDeque<(u64, bool)>,
    socket: Option<(u64, WebSocket)>,
}

impl Http1 {
    fn new(secure: bool) -> Self {
        Self {
            secure,
            client: Half::new(),
            server: Half::new(),
            open: VecDeque::new(),
            socket: None,
        }
    }

    fn feed(&mut self, side: Side, data: &[u8], ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result {
        let half = match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        half.buffer.extend(data);
        let mut buffer = std::mem::take(&mut half.buffer);
        let mut at = 0;
        loop {
            let used = self.step(side, &buffer[at..], ts, sink)?;
            at += used;
            if used == 0 {
                break;
            }
        }
        buffer.drain(..at);
        let half = match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        half.buffer = buffer;
        // The switch to another protocol releases what the client has sent.
        if side == Side::Server && self.socket.is_some() && !self.client.buffer.is_empty() {
            self.feed(Side::Client, &[], ts, sink)?;
        }
        Ok(())
    }

    /// Handles the start of `data` and returns the length used, or 0 to wait.
    fn step(
        &mut self,
        side: Side,
        data: &[u8],
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if let Some((id, socket)) = &mut self.socket
            && (side == Side::Client || self.server.state == State::Upgraded)
        {
            socket.feed(side, data, ts, *id, sink)?;
            return Ok(data.len());
        }
        let half = match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        let mut add = |id: Option<u64>, data: &[u8], done: bool| {
            if let Some(id) = id {
                sink.change(id, &mut |e| {
                    e.changed = ts;
                    message(e, side).add(data);
                    message(e, side).done |= done;
                });
            }
        };
        let line = || {
            let end = data.iter().position(|&b| b == b'\n');
            if end.is_none() && data.len() > MAX_HEAD {
                Err(Broken)
            } else {
                Ok(end)
            }
        };
        match half.state {
            State::Head => {
                // Blank lines may come between messages.
                if data[0] == b'\r' || data[0] == b'\n' {
                    return Ok(1);
                }
                let Some(end) = head_end(data) else {
                    return if data.len() > MAX_HEAD {
                        Err(Broken)
                    } else {
                        Ok(0)
                    };
                };
                let head = String::from_utf8_lossy(&data[..end]).into_owned();
                match side {
                    Side::Client => self.request(&head, ts, sink)?,
                    Side::Server => self.response(&head, ts, sink)?,
                }
                Ok(end)
            }
            State::Body(left) | State::Chunk(left) => {
                let used = data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let left = left - used as u64;
                let chunked = matches!(half.state, State::Chunk(_));
                add(half.current, &data[..used], left == 0 && !chunked);
                half.state = match (left, chunked) {
                    (0, true) => State::ChunkEnd,
                    (0, false) => State::Head,
                    (_, true) => State::Chunk(left),
                    (_, false) => State::Body(left),
                };
                Ok(used)
            }
            State::ChunkEnd => {
                let Some(end) = line()? else { return Ok(0) };
                half.state = State::ChunkSize;
                Ok(end + 1)
            }
            State::ChunkSize => {
                let Some(end) = line()? else { return Ok(0) };
                let text = std::str::from_utf8(&data[..end]).map_err(|_| Broken)?;
                let size = text.split(';').next().unwrap_or_default().trim();
                half.state = match u64::from_str_radix(size, 16).map_err(|_| Broken)? {
                    0 => State::Trailer,
                    size => State::Chunk(size),
                };
                Ok(end + 1)
            }
            State::Trailer => {
                let Some(end) = line()? else { return Ok(0) };
                if data[..end].iter().all(|b| *b == b'\r') {
                    add(half.current, &[], true);
                    half.state = State::Head;
                }
                Ok(end + 1)
            }
            State::UntilEnd => {
                add(half.current, data, false);
                Ok(data.len())
            }
            State::Upgraded => Ok(data.len()),
        }
    }

    fn request(&mut self, head: &str, ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result {
        let (first, headers) = split_head(head);
        let mut words = first.split(' ');
        let (Some(method), Some(target), Some(version)) =
            (words.next(), words.next(), words.next())
        else {
            return Err(Broken);
        };
        if !version.starts_with("HTTP/1.") {
            return Err(Broken);
        }
        let mut exchange = Exchange::new("HTTP/1.1", ts);
        exchange.method = method.to_owned();
        exchange.scheme = if self.secure { "https" } else { "http" }.to_owned();
        exchange.host = header(&headers, "host").unwrap_or_default().to_owned();
        exchange.path = target.to_owned();
        self.client.state = body_state(&headers).unwrap_or(State::Head);
        exchange.request.done = self.client.state == State::Head;
        exchange.request.headers = headers;
        let id = sink.open(exchange);
        self.client.current = Some(id);
        self.open.push_back((id, method == "HEAD"));
        Ok(())
    }

    fn response(&mut self, head: &str, ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result {
        let (first, headers) = split_head(head);
        let status = (first.strip_prefix("HTTP/1."))
            .and_then(|rest| rest.split(' ').nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or(Broken)?;
        if (100..200).contains(&status) && status != 101 {
            return Ok(()); // the real response follows
        }
        let (id, no_body) = self.open.pop_front().ok_or(Broken)?;
        self.server.current = Some(id);
        self.server.state = if status == 101 {
            State::Upgraded
        } else if no_body || matches!(status, 204 | 304) {
            State::Head
        } else {
            body_state(&headers).unwrap_or(State::UntilEnd)
        };
        if status == 101 {
            let extensions = header(&headers, "sec-websocket-extensions").unwrap_or_default();
            self.socket = Some((id, WebSocket::new(extensions)));
        }
        let done = matches!(self.server.state, State::Head);
        sink.change(id, &mut |e| {
            e.changed = ts;
            e.status = Some(status);
            e.response.headers.clone_from(&headers);
            e.response.done = done;
        });
        Ok(())
    }
}

/// Position after the empty line that ends a message head.
fn head_end(data: &[u8]) -> Option<usize> {
    let mut start = 0;
    loop {
        let end = start + data[start..].iter().position(|&b| b == b'\n')?;
        if start > 0 && data[start..end].iter().all(|&b| b == b'\r') {
            return Some(end + 1);
        }
        start = end + 1;
    }
}

fn split_head(head: &str) -> (&str, Headers) {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default();
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    (first, headers)
}

/// How a body is delimited, or `None` without any sign of one.
fn body_state(headers: &Headers) -> Option<State> {
    let coding = header(headers, "transfer-encoding").unwrap_or_default();
    if coding.to_ascii_lowercase().contains("chunked") {
        return Some(State::ChunkSize);
    }
    match header(headers, "content-length")?.parse().ok()? {
        0 => Some(State::Head),
        len => Some(State::Body(len)),
    }
}

// ------------------------------------------------------------------ HTTP/2

struct Http2 {
    secure: bool,
    client: Http2Half,
    server: Http2Half,
    streams: HashMap<u32, Stream>,
}

struct Stream {
    id: u64,
    answered: bool,
    socket: Option<WebSocket>,
}

struct Http2Half {
    buffer: Vec<u8>,
    decoder: Decoder,
    /// Header block split over frames: stream, end of stream, bytes.
    block: Option<(u32, bool, Vec<u8>)>,
}

impl Http2Half {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            decoder: Decoder::default(),
            block: None,
        }
    }
}

const MAX_STREAMS: usize = 10_000;

impl Http2 {
    fn new(secure: bool) -> Self {
        Self {
            secure,
            client: Http2Half::new(),
            server: Http2Half::new(),
            streams: HashMap::new(),
        }
    }

    fn half(&mut self, side: Side) -> &mut Http2Half {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    fn feed(&mut self, side: Side, data: &[u8], ts: DateTime<Utc>, sink: &mut dyn Sink) -> Result {
        let mut buffer = std::mem::take(&mut self.half(side).buffer);
        buffer.extend(data);
        let mut at = if side == Side::Client && buffer.starts_with(PREFACE) {
            PREFACE.len()
        } else {
            0
        };
        while let Some(&[a, b, c, kind, flags, s0, s1, s2, s3]) = buffer.get(at..at + 9) {
            let len = u32::from_be_bytes([0, a, b, c]) as usize;
            let stream = u32::from_be_bytes([s0 & 0x7f, s1, s2, s3]);
            let Some(payload) = buffer.get(at + 9..at + 9 + len) else {
                break;
            };
            self.frame(side, kind, flags, stream, payload, ts, sink)?;
            at += 9 + len;
        }
        buffer.drain(..at);
        self.half(side).buffer = buffer;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn frame(
        &mut self,
        side: Side,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) -> Result {
        const END_STREAM: u8 = 1;
        const END_HEADERS: u8 = 4;
        const PADDED: u8 = 8;
        const PRIORITY: u8 = 0x20;
        let unpad = |payload: &'_ [u8], skip: usize| -> Result<(usize, usize)> {
            let pad = if flags & PADDED != 0 {
                usize::from(*payload.first().ok_or(Broken)?)
            } else {
                0
            };
            let start = usize::from(flags & PADDED != 0) + skip;
            let end = payload.len().checked_sub(pad).ok_or(Broken)?;
            if start > end {
                Err(Broken)
            } else {
                Ok((start, end))
            }
        };
        match kind {
            0 => {
                let (start, end) = unpad(payload, 0)?;
                self.data(
                    side,
                    stream,
                    &payload[start..end],
                    flags & END_STREAM != 0,
                    ts,
                    sink,
                )
            }
            1 | 5 => {
                let skip = match kind {
                    5 => 4, // the promised stream
                    _ if flags & PRIORITY != 0 => 5,
                    _ => 0,
                };
                let (start, end) = unpad(payload, skip)?;
                // A promise only has to keep the header table right.
                let target = if kind == 5 { 0 } else { stream };
                let block = payload[start..end].to_vec();
                self.half(side).block = Some((target, flags & END_STREAM != 0 && kind == 1, block));
                self.end_headers(side, flags & END_HEADERS != 0, ts, sink)
            }
            9 => {
                let block = self.half(side).block.as_mut().ok_or(Broken)?;
                block.2.extend(payload);
                if block.2.len() > MAX_HEAD {
                    return Err(Broken);
                }
                self.end_headers(side, flags & END_HEADERS != 0, ts, sink)
            }
            3 => {
                if let Some(stream) = self.streams.remove(&stream) {
                    sink.change(stream.id, &mut |e| {
                        e.changed = ts;
                        e.request.done = true;
                        e.response.done = true;
                    });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn end_headers(
        &mut self,
        side: Side,
        last: bool,
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) -> Result {
        if !last {
            return Ok(());
        }
        let half = self.half(side);
        let Some((stream, end, block)) = half.block.take() else {
            return Err(Broken);
        };
        let fields = half.decoder.decode(&block).ok_or(Broken)?;
        if stream == 0 {
            return Ok(());
        }
        let mut pseudo = HashMap::new();
        let mut headers = Headers::new();
        for (name, value) in fields {
            match name.strip_prefix(':') {
                Some(name) => {
                    pseudo.insert(name.to_owned(), value);
                }
                None => headers.push((name, value)),
            }
        }
        let mut take = |name: &str| pseudo.remove(name).unwrap_or_default();
        match (side, self.streams.get_mut(&stream)) {
            (Side::Client, None) => {
                if self.streams.len() >= MAX_STREAMS {
                    return Err(Broken);
                }
                let mut exchange = Exchange::new("HTTP/2", ts);
                exchange.method = take("method");
                exchange.scheme = take("scheme");
                if exchange.scheme.is_empty() {
                    exchange.scheme = if self.secure { "https" } else { "http" }.to_owned();
                }
                exchange.host = take("authority");
                if exchange.host.is_empty() {
                    exchange.host = header(&headers, "host").unwrap_or_default().to_owned();
                }
                exchange.path = take("path");
                exchange.request.headers = headers;
                exchange.request.done = end;
                let websocket = take("protocol") == "websocket";
                let id = sink.open(exchange);
                let stream_state = Stream {
                    id,
                    answered: false,
                    socket: websocket.then(|| WebSocket::new("")),
                };
                self.streams.insert(stream, stream_state);
            }
            (Side::Server, Some(state)) if !state.answered => {
                let status: Option<u16> = take("status").parse().ok();
                if status.is_some_and(|status| (100..200).contains(&status)) {
                    return Ok(());
                }
                state.answered = true;
                if state.socket.is_some() {
                    let extensions = header(&headers, "sec-websocket-extensions");
                    state.socket = Some(WebSocket::new(extensions.unwrap_or_default()));
                }
                sink.change(state.id, &mut |e| {
                    e.changed = ts;
                    e.status = status;
                    e.response.headers.clone_from(&headers);
                });
                self.finish(side, stream, end, ts, sink);
            }
            // Trailers, or a stream whose start is unknown.
            _ => self.finish(side, stream, end, ts, sink),
        }
        Ok(())
    }

    fn data(
        &mut self,
        side: Side,
        stream: u32,
        data: &[u8],
        end: bool,
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) -> Result {
        let Some(state) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        if let Some(socket) = &mut state.socket {
            socket.feed(side, data, ts, state.id, sink)?;
        } else {
            sink.change(state.id, &mut |e| {
                e.changed = ts;
                message(e, side).add(data);
            });
        }
        self.finish(side, stream, end, ts, sink);
        Ok(())
    }

    fn finish(
        &mut self,
        side: Side,
        stream: u32,
        end: bool,
        ts: DateTime<Utc>,
        sink: &mut dyn Sink,
    ) {
        if !end {
            return;
        }
        if let Some(state) = self.streams.get(&stream) {
            sink.change(state.id, &mut |e| {
                e.changed = ts;
                message(e, side).done = true;
            });
        }
        if side == Side::Server {
            self.streams.remove(&stream);
        }
    }
}

// --------------------------------------------------------------- WebSocket

struct WebSocket {
    client: SocketHalf,
    server: SocketHalf,
}

struct SocketHalf {
    buffer: Vec<u8>,
    message: Vec<u8>,
    is_text: bool,
    is_packed: bool,
    inflate: Option<flate2::Decompress>,
    /// Every message is compressed on its own.
    resets: bool,
}

impl WebSocket {
    fn new(extensions: &str) -> Self {
        let packed = extensions.contains("permessage-deflate");
        let half = |resets: &str| SocketHalf {
            buffer: Vec::new(),
            message: Vec::new(),
            is_text: false,
            is_packed: false,
            inflate: packed.then(|| flate2::Decompress::new(false)),
            resets: extensions.contains(resets),
        };
        Self {
            client: half("client_no_context_takeover"),
            server: half("server_no_context_takeover"),
        }
    }

    fn feed(
        &mut self,
        side: Side,
        data: &[u8],
        ts: DateTime<Utc>,
        id: u64,
        sink: &mut dyn Sink,
    ) -> Result {
        let half = match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        half.buffer.extend(data);
        let mut buffer = std::mem::take(&mut half.buffer);
        let mut at = 0;
        while let Some((first, payload, used)) = socket_frame(&buffer[at..]) {
            at += used;
            let opcode = first & 0xf;
            if opcode >= 8 {
                continue; // ping, pong and close
            }
            if opcode != 0 {
                half.is_text = opcode == 1;
                half.is_packed = first & 0x40 != 0;
                half.message.clear();
            }
            if half.message.len() < MAX_BODY {
                half.message.extend(payload);
            }
            if first & 0x80 == 0 {
                continue;
            }
            let mut message = std::mem::take(&mut half.message);
            let len = message.len();
            if half.is_packed
                && let Some(inflate) = &mut half.inflate
            {
                message.extend([0, 0, 0xff, 0xff]);
                message = unpack_message(inflate, &message);
                if half.resets {
                    inflate.reset(false);
                }
            }
            message.truncate(MAX_FRAME_TEXT);
            let text = String::from_utf8_lossy(&message);
            let frame = Frame {
                ts,
                outgoing: side == Side::Client,
                text: half.is_text.then(|| text.into_owned()),
                len,
            };
            sink.change(id, &mut |e| {
                e.changed = ts;
                message_len(e, side, len);
                if e.frames.len() >= MAX_FRAMES {
                    e.frames.remove(0);
                }
                e.frames.push(frame.clone());
            });
        }
        if buffer.len() - at > 2 * MAX_BODY {
            return Err(Broken);
        }
        buffer.drain(..at);
        half.buffer = buffer;
        Ok(())
    }
}

fn message_len(exchange: &mut Exchange, side: Side, len: usize) {
    message(exchange, side).len += len as u64;
}

fn unpack_message(inflate: &mut flate2::Decompress, mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 4 + 64);
    while !data.is_empty() && out.len() < MAX_BODY {
        out.reserve(4096);
        let before = (inflate.total_in(), out.len());
        let result = inflate.decompress_vec(data, &mut out, flate2::FlushDecompress::Sync);
        let used = (inflate.total_in() - before.0) as usize;
        data = &data[used..];
        if result.is_err() || (used == 0 && out.len() == before.1) {
            break;
        }
    }
    out
}

/// First byte, unmasked payload and total length of a complete frame.
fn socket_frame(data: &[u8]) -> Option<(u8, Vec<u8>, usize)> {
    let (first, second) = (*data.first()?, *data.get(1)?);
    let (len, mut at) = match second & 0x7f {
        126 => (
            u64::from(u16::from_be_bytes(data.get(2..4)?.try_into().ok()?)),
            4,
        ),
        127 => (u64::from_be_bytes(data.get(2..10)?.try_into().ok()?), 10),
        len => (u64::from(len), 2),
    };
    let mask: Option<[u8; 4]> = if second & 0x80 != 0 {
        at += 4;
        Some(data.get(at - 4..at)?.try_into().ok()?)
    } else {
        None
    };
    let end = at.checked_add(usize::try_from(len).ok()?)?;
    let mut payload = data.get(at..end)?.to_vec();
    if let Some(mask) = mask {
        payload
            .iter_mut()
            .zip(mask.iter().cycle())
            .for_each(|(byte, mask)| *byte ^= mask);
    }
    Some((first, payload, end))
}

#[cfg(test)]
pub mod tests {
    use std::io::Write as _;

    use httlib_hpack::Encoder;

    use super::*;

    #[derive(Default)]
    pub struct List(pub Vec<Exchange>);

    impl Sink for List {
        fn open(&mut self, exchange: Exchange) -> u64 {
            self.0.push(exchange);
            self.0.len() as u64 - 1
        }
        fn change(&mut self, id: u64, change: &mut dyn FnMut(&mut Exchange)) {
            change(&mut self.0[id as usize]);
        }
    }

    /// Feeds the same traffic whole and byte by byte.
    fn run(parts: &[(Side, &[u8])], check: impl Fn(&[Exchange])) {
        for size in [usize::MAX, 1] {
            let mut list = List::default();
            let mut conversation = Conversation::new(true);
            for (side, data) in parts {
                for piece in data.chunks(size.min(data.len().max(1))) {
                    conversation
                        .feed(*side, piece, Utc::now(), &mut list)
                        .unwrap();
                }
            }
            conversation.end(Utc::now(), &mut list);
            check(&list.0);
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn follows_http1_with_every_kind_of_body() {
        let packed = gzip(b"{\"ok\":true}");
        let mut answers = format!(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            packed.len()
        )
        .into_bytes();
        answers.extend(&packed);
        answers.extend(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n");
        answers.extend(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6;x=y\r\npedia!\r\n0\r\nT: x\r\n\r\n");
        answers.extend(b"HTTP/1.1 304 Not Modified\r\n\r\nHTTP/1.0 200 OK\r\n\r\nuntil the end");
        let requests = b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 6\r\n\r\na=b&c=\
            HEAD /h HTTP/1.1\r\nHost: example.com\r\n\r\nGET /chunks HTTP/1.1\r\nHost: example.com\r\n\r\n\
            GET /same HTTP/1.1\r\n\r\nGET /old HTTP/1.0\r\n\r\n";
        run(
            &[(Side::Client, requests), (Side::Server, &answers)],
            |list| {
                let paths: Vec<_> = list
                    .iter()
                    .map(|e| (e.path.as_str(), e.status.unwrap()))
                    .collect();
                assert_eq!(
                    paths,
                    [
                        ("/login", 200),
                        ("/h", 200),
                        ("/chunks", 200),
                        ("/same", 304),
                        ("/old", 200)
                    ]
                );
                assert_eq!(list[0].request.body, b"a=b&c=");
                assert_eq!(list[0].host, "example.com");
                assert_eq!(list[0].response.unpacked(), b"{\"ok\":true}");
                assert_eq!(list[1].response.len, 0);
                assert_eq!(list[2].response.body, b"Wikipedia!");
                assert_eq!(list[4].response.body, b"until the end");
                assert!(list.iter().all(|e| e.request.done && e.response.done));
            },
        );
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend([kind, flags]);
        out.extend(stream.to_be_bytes());
        out.extend(payload);
        out
    }

    fn block(encoder: &mut Encoder, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, value) in fields {
            let flags = Encoder::HUFFMAN_VALUE | Encoder::WITH_INDEXING | Encoder::BEST_FORMAT;
            let field = (name.as_bytes().to_vec(), value.as_bytes().to_vec(), flags);
            encoder.encode(field, &mut out).unwrap();
        }
        out
    }

    #[test]
    fn follows_http2_with_interleaved_streams() {
        let (mut client, mut server) = (Encoder::default(), Encoder::default());
        let mut requests = PREFACE.to_vec();
        requests.extend(frame(4, 0, 0, &[]));
        for (stream, path) in [(1, "/one"), (3, "/two")] {
            let fields = [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", path),
                ("cookie", "a=b"),
            ];
            let head = block(&mut client, &fields);
            // Padding and priority, and the block split over two frames.
            let mut first = vec![2, 0, 0, 0, 0, 9];
            first.extend(&head[..3]);
            first.extend([0, 0]);
            requests.extend(frame(1, 0x20 | 8 | 1, stream, &first));
            requests.extend(frame(9, 4, stream, &head[3..]));
        }
        let mut answers = frame(4, 0, 0, &[]);
        for stream in [3, 1] {
            let head = block(
                &mut server,
                &[(":status", "200"), ("content-type", "text/plain")],
            );
            answers.extend(frame(1, 4, stream, &head));
        }
        answers.extend(frame(0, 0, 1, b"first "));
        answers.extend(frame(0, 1, 3, b"second"));
        answers.extend(frame(0, 8 | 1, 1, b"\x01half\0"));
        // The server speaks first, as with TLS 1.3.
        run(
            &[
                (Side::Server, &answers[..9]),
                (Side::Client, &requests),
                (Side::Server, &answers[9..]),
            ],
            |list| {
                assert_eq!(list.len(), 2);
                assert_eq!(
                    (list[0].path.as_str(), list[1].path.as_str()),
                    ("/one", "/two")
                );
                assert_eq!(header(&list[1].request.headers, "Cookie"), Some("a=b"));
                assert_eq!(list[0].response.body, b"first half");
                assert_eq!(list[1].response.body, b"second");
                assert!(
                    list.iter()
                        .all(|e| e.status == Some(200) && e.request.done && e.response.done)
                );
            },
        );
    }

    #[test]
    fn follows_websockets() {
        let deflate = |text: &str| {
            let mut encoder = flate2::Compress::new(flate2::Compression::best(), false);
            let mut out = Vec::with_capacity(200);
            encoder
                .compress_vec(text.as_bytes(), &mut out, flate2::FlushCompress::Sync)
                .unwrap();
            out.truncate(out.len() - 4);
            out
        };
        let request = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n";
        let answer = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        let mask = [1, 2, 3, 4];
        let packed = deflate("hello there");
        let mut sent = vec![0xc1, 0x80 | packed.len() as u8];
        sent.extend(mask);
        sent.extend(packed.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b));
        // A ping, and a message in two parts.
        let received = b"\x89\x00\x01\x03hi \x80\x03you";
        run(
            &[
                (Side::Client, request),
                (Side::Server, answer),
                (Side::Client, &sent),
                (Side::Server, received),
            ],
            |list| {
                let frames: Vec<_> = (list[0].frames.iter())
                    .map(|f| (f.outgoing, f.text.as_deref().unwrap()))
                    .collect();
                assert_eq!(frames, [(true, "hello there"), (false, "hi you")]);
            },
        );
    }

    #[test]
    fn unpacks_every_compression() {
        let message = |coding: &str, body: &[u8]| Message {
            headers: vec![("Content-Encoding".to_owned(), coding.to_owned())],
            body: body.to_vec(),
            ..Message::default()
        };
        // "hello hello hello hello" as made by the reference tools.
        let brotli = [0x0b, 0x02, 0x80, b'h', b'e', b'l', b'l', b'o', 0x03];
        assert_eq!(message("br", &brotli).unpacked(), b"hello");
        let zstd = [
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 41, 0, 0, b'h', b'e', b'l', b'l', b'o',
        ];
        assert_eq!(message("zstd", &zstd).unpacked(), b"hello");
        let whole = gzip(&b"hello ".repeat(5000));
        assert_eq!(message("gzip", &whole).unpacked().len(), 30_000);
        // Bodies that are cut or not compressed at all.
        assert!(
            !message("gzip", &whole[..whole.len() - 12])
                .unpacked()
                .is_empty()
        );
        assert_eq!(message("gzip", b"plain").unpacked(), b"plain");
        assert_eq!(message("unknown", b"plain").unpacked(), b"plain");
    }

    #[test]
    fn noise_never_panics() {
        let mut state = 0x9e37_79b9_u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for round in 0..3_000 {
            let mut list = List::default();
            let mut conversation = Conversation::new(true);
            let start: &[u8] = [
                PREFACE,
                b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            ][round % 2];
            let _ = conversation.feed(Side::Client, start, Utc::now(), &mut list);
            for _ in 0..6 {
                let len = next() as usize % 80;
                let mut noise: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if round % 4 == 0 && noise.len() > 12 {
                    // Look like a complete header frame.
                    noise.splice(..9, [0, 0, (len - 9) as u8, 1, 4, 0, 0, 0, 1]);
                }
                let side = if next() & 1 == 0 {
                    Side::Client
                } else {
                    Side::Server
                };
                if conversation
                    .feed(side, &noise, Utc::now(), &mut list)
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}
