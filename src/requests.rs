//! Follows connections in the captured packets and keeps the requests made on
//! them.
//!
//! Like packet contents, requests stay in memory and are never logged.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

use crate::browser::{self, Window};
use crate::capture::{SharedStore, Transport};
use crate::config::ContentsConfig;
use crate::http::{Conversation, Exchange, Sink, header};
use crate::mapper::Flow;
use crate::packets::StoredPacket;
use crate::tls::{KeyLog, Side, Tls};

const TICK: Duration = Duration::from_millis(250);

/// Connections followed at a time.
const MAX_SESSIONS: usize = 4_000;

/// Bytes of one direction that may wait for a missing packet.
const MAX_PENDING: usize = 8 * 1024 * 1024;

/// How long an encrypted connection waits for its keys.
const KEY_WAIT: TimeDelta = TimeDelta::seconds(20);

/// How long a connection is followed after it was closed or fell silent.
const CLOSED_WAIT: TimeDelta = TimeDelta::seconds(5);
const IDLE_WAIT: TimeDelta = TimeDelta::minutes(30);

/// The two ends of a connection; the client opened it.
pub type Ends = (SocketAddr, SocketAddr);

/// A request and where it was seen.
pub struct Entry {
    pub exchange: Exchange,
    pub ends: Ends,
    /// Version of the encryption, or `None` if there was none.
    pub tls: Option<&'static str>,
    pub process: Option<String>,
    /// Number of the last change.
    pub revision: u64,
}

/// A password that was sent without encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedPassword {
    pub ends: Ends,
    pub host: String,
}

/// The most recent requests within a memory limit.
pub struct Requests {
    entries: BTreeMap<u64, Entry>,
    next_id: u64,
    revision: u64,
    bytes: usize,
    max_bytes: usize,
    exposed: Vec<ExposedPassword>,
}

pub type SharedRequests = Arc<Mutex<Requests>>;

impl Requests {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            next_id: 1,
            revision: 0,
            bytes: 0,
            max_bytes,
            exposed: Vec::new(),
        }
    }

    pub fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.get(&id)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (u64, &Entry)> {
        self.entries.iter().map(|(id, entry)| (*id, entry))
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.revision += 1;
    }

    pub fn take_exposed(&mut self) -> Vec<ExposedPassword> {
        std::mem::take(&mut self.exposed)
    }

    /// Fills in which process made a request, and counts the requests of
    /// every connection.
    pub fn match_flows(&mut self, flows: &mut [Flow]) {
        let mut counts: HashMap<Ends, u32> = HashMap::new();
        for entry in self.entries.values() {
            *counts.entry(entry.ends).or_default() += 1;
        }
        if counts.is_empty() {
            return;
        }
        let mut processes = HashMap::new();
        for flow in flows {
            let Some((local, remote)) = flow_ends(flow) else {
                continue;
            };
            for ends in [(local, remote), (remote, local)] {
                if let Some(count) = counts.get(&ends) {
                    flow.requests = Some(*count);
                    // Seen from the server, the process is the other end.
                    if ends.0 == local
                        && let Some(process) = &flow.process
                    {
                        processes.insert(ends, process.clone());
                    }
                }
            }
        }
        for entry in self
            .entries
            .values_mut()
            .filter(|entry| entry.process.is_none())
        {
            if let Some(process) = processes.get(&entry.ends) {
                entry.process = Some(process.clone());
                self.revision += 1;
                entry.revision = self.revision;
            }
        }
    }

    fn add(&mut self, exchange: Exchange, ends: Ends, tls: Option<&'static str>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.revision += 1;
        self.bytes += exchange.size();
        let entry = Entry {
            exchange,
            ends,
            tls,
            process: None,
            revision: self.revision,
        };
        self.entries.insert(id, entry);
        self.shrink();
        self.check_password(id);
        id
    }

    fn change(&mut self, id: u64, change: &mut dyn FnMut(&mut Exchange)) {
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        let (before, was_done) = (entry.exchange.size(), entry.exchange.request.done);
        change(&mut entry.exchange);
        self.revision += 1;
        entry.revision = self.revision;
        self.bytes = self.bytes + entry.exchange.size() - before;
        let done = entry.exchange.request.done && !was_done;
        self.shrink();
        if done {
            self.check_password(id);
        }
    }

    fn shrink(&mut self) {
        while self.bytes > self.max_bytes {
            let Some((_, oldest)) = self.entries.pop_first() else {
                break;
            };
            self.bytes -= oldest.exchange.size();
        }
    }

    fn check_password(&mut self, id: u64) {
        let Some(entry) = self.entries.get(&id) else {
            return;
        };
        let local = entry.ends.1.ip().is_loopback();
        if entry.tls.is_none()
            && !local
            && entry.exchange.request.done
            && has_password(&entry.exchange)
        {
            self.exposed.push(ExposedPassword {
                ends: entry.ends,
                host: entry.exchange.host.clone(),
            });
        }
    }
}

/// Local and remote address of a connected TCP flow.
pub fn flow_ends(flow: &Flow) -> Option<Ends> {
    let local = SocketAddr::new(flow.local_ip.parse().ok()?, flow.local_port);
    let remote = SocketAddr::new(flow.remote_ip.as_ref()?.parse().ok()?, flow.remote_port?);
    Some((local, remote))
}

/// Whether a request carries a password in a form, JSON or header.
fn has_password(exchange: &Exchange) -> bool {
    const NAMES: [&str; 5] = ["password", "passwd", "pwd", "passwort", "sifre"];
    let headers = &exchange.request.headers;
    if header(headers, "authorization").is_some_and(|value| value.starts_with("Basic ")) {
        return true;
    }
    let body = &exchange.request.body[..exchange.request.body.len().min(64 * 1024)];
    let body = String::from_utf8_lossy(body).to_ascii_lowercase();
    let query = (exchange.path.split_once('?')).map_or("", |(_, query)| query);
    let form = |text: &str| {
        text.split('&').any(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or_default();
            NAMES.contains(&name) && !value.trim().is_empty()
        })
    };
    form(&query.to_ascii_lowercase())
        || form(&body)
        || NAMES.iter().any(|name| {
            (body.split_once(&format!("\"{name}\""))).is_some_and(|(_, rest)| {
                let value = rest.trim_start().strip_prefix(':').map(str::trim_start);
                value.is_some_and(|value| value.starts_with('"') && !value.starts_with("\"\""))
            })
        })
}

struct Segment {
    seq: u32,
    ts: DateTime<Utc>,
    data: Arc<[u8]>,
    payload: Range<usize>,
}

/// One direction of a TCP connection.
#[derive(Default)]
struct Stream {
    /// Sequence number of the next byte to pass on.
    next: Option<u32>,
    /// Segments in the order they arrived.
    waiting: Vec<Segment>,
    bytes: usize,
}

impl Stream {
    fn add(&mut self, seq: u32, packet: &StoredPacket) {
        let payload = packet.payload_at..packet.data.len();
        self.bytes += payload.len();
        self.waiting.push(Segment {
            seq,
            ts: packet.ts,
            data: Arc::clone(&packet.data),
            payload,
        });
    }

    /// Takes the bytes up to `ack`, which the other side has confirmed, and
    /// the time the last of them was seen.
    ///
    /// Waiting for that skips decoy segments, which never arrive there: the
    /// real segment comes later and replaces them.
    fn confirm(&mut self, ack: u32) -> Option<(DateTime<Utc>, Vec<u8>)> {
        let next = self.next?;
        let len = ack.wrapping_sub(next) as i32;
        let len = usize::try_from(len).unwrap_or(0).min(MAX_PENDING);
        if len == 0 {
            return None;
        }
        let mut last = None;
        let mut out = vec![0; len];
        let mut known = vec![false; len];
        for segment in &self.waiting {
            let start = segment.seq.wrapping_sub(next) as i32;
            let skip = usize::try_from(start.saturating_neg()).unwrap_or(0);
            let at = usize::try_from(start).unwrap_or(0);
            let part = &segment.data[segment.payload.clone()];
            let (Some(part), true) = (part.get(skip..), at < len) else {
                continue;
            };
            let count = part.len().min(len - at);
            out[at..at + count].copy_from_slice(&part[..count]);
            known[at..at + count].fill(true);
            last = last.max(Some(segment.ts));
        }
        // Bytes after a gap wait for the missing packet.
        let ready = known.iter().position(|known| !known).unwrap_or(len);
        out.truncate(ready);
        let next = next.wrapping_add(ready as u32);
        self.next = Some(next);
        self.waiting.retain(|segment| {
            let end = segment.seq.wrapping_add(segment.payload.len() as u32);
            (end.wrapping_sub(next) as i32) > 0
        });
        self.bytes = self.waiting.iter().map(|s| s.payload.len()).sum();
        last.filter(|_| !out.is_empty()).map(|last| (last, out))
    }
}

struct Session {
    client: Stream,
    server: Stream,
    /// Set once the first byte shows whether the connection is encrypted.
    tls: Option<Tls>,
    conversation: Option<Conversation>,
    started: DateTime<Utc>,
    last: DateTime<Utc>,
    closed: bool,
}

struct Output<'a> {
    requests: &'a mut Requests,
    ends: Ends,
    tls: Option<&'static str>,
}

impl Sink for Output<'_> {
    fn open(&mut self, exchange: Exchange) -> u64 {
        self.requests.add(exchange, self.ends, self.tls)
    }

    fn change(&mut self, id: u64, change: &mut dyn FnMut(&mut Exchange)) {
        self.requests.change(id, change);
    }
}

/// Marks a connection that cannot be followed.
struct Lost;

impl Session {
    fn new(ts: DateTime<Utc>) -> Self {
        Self {
            client: Stream::default(),
            server: Stream::default(),
            tls: None,
            conversation: None,
            started: ts,
            last: ts,
            closed: false,
        }
    }

    fn receive(
        &mut self,
        side: Side,
        data: &[u8],
        ts: DateTime<Utc>,
        ends: Ends,
        keys: &KeyLog,
        requests: &mut Requests,
    ) -> Result<(), Lost> {
        if self.conversation.is_none() {
            // The client speaks first in every protocol that is followed.
            if side == Side::Server {
                return Err(Lost);
            }
            let secure = data.first() == Some(&22);
            self.tls = secure.then(Tls::default);
            self.conversation = Some(Conversation::new(secure));
        }
        if let Some(tls) = &mut self.tls {
            tls.feed(side, data, ts);
            return self.decrypt(ends, keys, requests);
        }
        let mut output = Output {
            requests,
            ends,
            tls: None,
        };
        let conversation = self.conversation.as_mut().ok_or(Lost)?;
        (conversation.feed(side, data, ts, &mut output)).map_err(|_| Lost)
    }

    /// Passes on what can be decrypted with the keys known now.
    fn decrypt(&mut self, ends: Ends, keys: &KeyLog, requests: &mut Requests) -> Result<(), Lost> {
        let (Some(tls), Some(conversation)) = (&mut self.tls, &mut self.conversation) else {
            return Ok(());
        };
        for side in [Side::Client, Side::Server] {
            let parts = tls.read(side, keys).map_err(|_| Lost)?;
            let mut output = Output {
                requests,
                ends,
                tls: Some(tls.version()),
            };
            for (ts, plain) in parts {
                (conversation.feed(side, &plain, ts, &mut output)).map_err(|_| Lost)?;
            }
        }
        if tls.client_random().is_some() && !tls.has_keys(keys) {
            // Without a source of keys there is nothing to wait for.
            let late = Utc::now() - self.started > KEY_WAIT;
            if !keys.is_active() || late || tls.waiting() > MAX_PENDING {
                return Err(Lost);
            }
        }
        Ok(())
    }
}

/// Follows all connections that begin while it runs.
pub struct Follower {
    sessions: HashMap<Ends, Session>,
    last_seq: u64,
}

impl Follower {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            last_seq: 0,
        }
    }

    pub fn follow(&mut self, store: &SharedStore, keys: &KeyLog, requests: &SharedRequests) {
        // Packets share their data, so copying the list is cheap.
        let packets: Vec<StoredPacket> = lock(store).since(self.last_seq);
        if let Some(last) = packets.last() {
            self.last_seq = last.seq;
        }
        let mut lost = HashSet::new();
        for chunk in packets.chunks(256) {
            // The dashboard can read in between.
            let mut requests = lock(requests);
            for packet in chunk.iter().filter(|p| p.transport == Transport::Tcp) {
                self.packet(packet, keys, &mut requests);
            }
        }
        let now = Utc::now();
        let mut requests = lock(requests);
        for (ends, session) in &mut self.sessions {
            let silent = now - session.last;
            let ended = silent > IDLE_WAIT || (session.closed && silent > CLOSED_WAIT);
            if ended {
                if let Some(conversation) = &mut session.conversation {
                    let mut output = Output {
                        requests: &mut requests,
                        ends: *ends,
                        tls: session.tls.as_ref().map(Tls::version),
                    };
                    conversation.end(session.last, &mut output);
                }
                lost.insert(*ends);
            } else if session.tls.as_ref().is_some_and(|tls| tls.waiting() > 0)
                && guarded(|| session.decrypt(*ends, keys, &mut requests)).is_err()
            {
                lost.insert(*ends);
            }
        }
        self.sessions.retain(|ends, _| !lost.contains(ends));
    }

    fn packet(&mut self, packet: &StoredPacket, keys: &KeyLog, requests: &mut Requests) {
        const FIN: u8 = 1;
        const SYN: u8 = 2;
        const RST: u8 = 4;
        const ACK: u8 = 16;
        let Some((seq, ack)) = packet.tcp_numbers() else {
            return;
        };
        let forward = (packet.src, packet.dst);
        if packet.flags & (SYN | ACK) == SYN {
            if self.sessions.len() < MAX_SESSIONS {
                let mut session = Session::new(packet.ts);
                session.client.next = Some(seq.wrapping_add(1));
                self.sessions.insert(forward, session);
            }
            return;
        }
        let (ends, side) = if self.sessions.contains_key(&forward) {
            (forward, Side::Client)
        } else {
            ((packet.dst, packet.src), Side::Server)
        };
        let Some(session) = self.sessions.get_mut(&ends) else {
            return;
        };
        session.last = packet.ts;
        let (own, other, other_side) = match side {
            Side::Client => (&mut session.client, &mut session.server, Side::Server),
            Side::Server => (&mut session.server, &mut session.client, Side::Client),
        };
        if packet.flags & SYN != 0 {
            own.next = Some(seq.wrapping_add(1));
        } else if !packet.payload().is_empty() {
            own.add(seq, packet);
        }
        let too_much = own.bytes > MAX_PENDING;
        let confirmed = (packet.flags & ACK != 0)
            .then(|| other.confirm(ack))
            .flatten();
        session.closed |= packet.flags & (FIN | RST) != 0;
        let failed = confirmed.is_some_and(|(ts, data)| {
            guarded(|| session.receive(other_side, &data, ts, ends, keys, requests)).is_err()
        });
        if too_much || failed {
            self.sessions.remove(&ends);
        }
    }
}

/// Contents come from the network. Should one ever trip up the decoder, only
/// its own connection is given up.
fn guarded(run: impl FnOnce() -> Result<(), Lost>) -> Result<(), Lost> {
    catch_unwind(AssertUnwindSafe(run)).unwrap_or(Err(Lost))
}

pub fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The key log files in use, shared with whoever adds one.
pub type SharedKeys = Arc<Mutex<KeyLog>>;

/// Reads requests in the background until closed.
pub struct Reader {
    pub requests: SharedRequests,
    pub keys: SharedKeys,
    browser: String,
    window: Mutex<Option<Window>>,
    window_open: AtomicBool,
    stop: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Reader {
    pub fn start(store: &SharedStore, config: &ContentsConfig) -> Arc<Self> {
        browser::clean_up();
        let memory = usize::try_from(config.memory_mb).unwrap_or(0) * 1024 * 1024;
        let mut keys = KeyLog::default();
        if !config.key_log.is_empty() {
            keys.watch(PathBuf::from(&config.key_log));
        }
        let reader = Arc::new(Self {
            requests: Arc::new(Mutex::new(Requests::new(memory))),
            keys: Arc::new(Mutex::new(keys)),
            browser: config.browser.clone(),
            window: Mutex::new(None),
            window_open: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            thread: Mutex::new(None),
        });
        if memory > 0 {
            let (store, worker) = (Arc::clone(store), Arc::clone(&reader));
            let thread = std::thread::Builder::new().name("kuro-requests".to_owned());
            let thread = thread.spawn(move || {
                let mut follower = Follower::new();
                while !worker.stop.load(Ordering::Relaxed) {
                    std::thread::sleep(TICK);
                    let mut keys = lock(&worker.keys);
                    keys.refresh();
                    follower.follow(&store, &keys, &worker.requests);
                    drop(keys);
                    worker.drop_closed_window();
                }
            });
            // Without the thread, only the list of requests stays empty.
            *lock(&reader.thread) = thread.ok();
        }
        reader
    }

    /// Opens the browser window whose traffic can be read, or another one of
    /// the same browser if it is open already.
    pub fn open_window(&self) -> Result<(), browser::Error> {
        let mut window = lock(&self.window);
        if let Some(window) = window.as_mut()
            && window.is_open()
        {
            return window.open_another();
        }
        *window = None;
        *window = Some(browser::open(&self.browser, &self.keys)?);
        self.window_open.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub fn is_window_open(&self) -> bool {
        self.window_open.load(Ordering::Relaxed)
    }

    /// Removes the files of a window that the user has closed.
    fn drop_closed_window(&self) {
        let mut window = lock(&self.window);
        if window.as_mut().is_some_and(|window| !window.is_open()) {
            self.window_open.store(false, Ordering::Relaxed);
            *window = None;
        }
    }

    /// Stops reading, closes the window and deletes its keys.
    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = lock(&self.thread).take() {
            let _ = thread.join();
        }
        *lock(&self.window) = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::PacketStore;

    const CLIENT: ([u8; 4], u16) = ([192, 0, 2, 1], 50000);
    const SERVER: ([u8; 4], u16) = ([198, 51, 100, 2], 443);

    /// Builds the packets of one connection.
    struct Wire {
        store: SharedStore,
        seq: [u32; 2],
    }

    impl Wire {
        fn new() -> Self {
            let wire = Self {
                store: Arc::new(Mutex::new(PacketStore::new(1 << 24))),
                // The client's numbers wrap around.
                seq: [u32::MAX - 100, 7_000],
            };
            wire.send(Side::Client, wire.seq[0], 2, b"");
            wire.send(Side::Server, wire.seq[1], 0x12, b"");
            let seq = wire.seq.map(|seq| seq.wrapping_add(1));
            Self { seq, ..wire }
        }

        fn send(&self, side: Side, seq: u32, flags: u8, payload: &[u8]) {
            let mut data = vec![0x45; 40];
            data[24..28].copy_from_slice(&seq.to_be_bytes());
            data[28..32].copy_from_slice(&self.seq[1 - side as usize].to_be_bytes());
            data.extend(payload);
            let (a, b) = (SocketAddr::from(CLIENT), SocketAddr::from(SERVER));
            let (src, dst) = if side == Side::Client { (a, b) } else { (b, a) };
            lock(&self.store).push(StoredPacket {
                seq: 0,
                ts: Utc::now(),
                transport: Transport::Tcp,
                src,
                dst,
                len: data.len() as u32,
                flags,
                header_len: 20,
                payload_at: 40,
                data: data.into(),
            });
        }

        /// Sends data in reversed segments, each after a decoy, and confirms it.
        fn data(&mut self, side: Side, data: &[u8]) {
            let base = self.seq[side as usize];
            let decoy = vec![b'?'; data.len().min(900) + 30];
            self.send(side, base, 0x18, &decoy);
            for (i, part) in data
                .chunks(900)
                .enumerate()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                self.send(side, base.wrapping_add(900 * i as u32), 0x18, part);
            }
            self.seq[side as usize] = base.wrapping_add(data.len() as u32);
            let other = if side == Side::Client {
                Side::Server
            } else {
                Side::Client
            };
            self.send(other, self.seq[other as usize], 0x10, b"");
        }
    }

    fn requests() -> SharedRequests {
        Arc::new(Mutex::new(Requests::new(1 << 24)))
    }

    #[test]
    fn reads_an_encrypted_request_from_packets() {
        let request = b"GET /secret HTTP/1.1\r\nHost: shop.example.com\r\n\r\n";
        let body = "a readable answer ".repeat(300);
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let suite = rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
        let version = &rustls::version::TLS13;
        let (sent, log) = crate::tls::tests::record(version, suite, request, answer.as_bytes());

        let mut wire = Wire::new();
        for (side, bytes) in sent.iter().filter(|(_, bytes)| !bytes.is_empty()) {
            wire.data(*side, bytes);
        }
        // Without a source of keys the connection is not followed.
        let list = requests();
        let mut keys = KeyLog::default();
        Follower::new().follow(&wire.store, &keys, &list);
        assert_eq!(lock(&list).iter().count(), 0);

        // Keys that arrive after the packets still work.
        keys.watch(PathBuf::from("unused"));
        let mut follower = Follower::new();
        follower.follow(&wire.store, &keys, &list);
        assert_eq!(lock(&list).iter().count(), 0);
        keys.add_lines(&log);
        follower.follow(&wire.store, &keys, &list);
        let list = lock(&list);
        let (id, entry) = list.iter().next().unwrap();
        assert_eq!(
            (id, entry.exchange.path.as_str(), entry.tls),
            (1, "/secret", Some("TLS 1.3"))
        );
        assert_eq!(entry.exchange.host, "shop.example.com");
        assert_eq!(entry.exchange.response.body, body.as_bytes());
        assert!(entry.exchange.response.done);
    }

    #[test]
    fn notices_passwords_without_encryption() {
        let post = |body: &str, extra: &str| {
            let len = body.len();
            format!(
                "POST /login HTTP/1.1\r\nHost: example.com\r\n{extra}Content-Length: {len}\r\n\r\n{body}"
            )
        };
        for (request, exposed) in [
            (post("user=demo&password=x", ""), true),
            (post("user=demo&password=", ""), false),
            (post("{\"user\": \"a\", \"Password\" : \"x\"}", ""), true),
            (post("the \"password\" field", ""), false),
            (post("", "Authorization: Basic ZGVtbzp4\r\n"), true),
            (
                "GET /?q=1&pwd=x HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(),
                true,
            ),
            (
                "GET /password HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(),
                false,
            ),
        ] {
            let mut wire = Wire::new();
            wire.data(Side::Client, request.as_bytes());
            let list = requests();
            Follower::new().follow(&wire.store, &KeyLog::default(), &list);
            let mut list = lock(&list);
            assert_eq!(list.iter().count(), 1, "{request}");
            assert_eq!(!list.take_exposed().is_empty(), exposed, "{request}");
        }
    }

    #[test]
    fn old_requests_make_room() {
        let mut list = Requests::new(20_000);
        let ends = (SocketAddr::from(CLIENT), SocketAddr::from(SERVER));
        let mut wire = Wire::new();
        wire.data(Side::Client, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let one = requests();
        Follower::new().follow(&wire.store, &KeyLog::default(), &one);
        let one = lock(&one).get(1).unwrap().exchange.clone();
        for _ in 0..100 {
            list.add(one.clone(), ends, None);
        }
        assert!(list.bytes <= 20_000 && list.get(1).is_none() && list.get(100).is_some());
        list.change(100, &mut |e| e.response.body = vec![0; 19_000]);
        assert_eq!(list.iter().map(|(id, _)| id).collect::<Vec<_>>(), [100]);
        // Changes to a dropped request are ignored.
        list.change(1, &mut |_| unreachable!());
        list.clear();
        assert_eq!((list.bytes, list.iter().count()), (0, 0));
    }
}
