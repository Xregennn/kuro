//! Captured packets kept in memory, and what can be read from them.
//!
//! Contents never leave memory: they are not logged, and are gone when KURO
//! stops. The oldest packets make room for new ones.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::capture::{Transport, be16, read_dns_name};

/// Memory used by a stored packet besides its data.
const OVERHEAD: usize = 160;

/// Longest readable text returned for one packet.
const MAX_TEXT: usize = 64 * 1024;

/// One captured packet.
#[derive(Debug, Clone)]
pub struct StoredPacket {
    pub seq: u64,
    pub ts: DateTime<Utc>,
    pub transport: Transport,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// Length on the wire.
    pub len: u32,
    /// TCP flags.
    pub flags: u8,
    /// Where the application data starts in `data`.
    pub payload_at: usize,
    /// Where the TCP or UDP header starts in `data`.
    pub header_len: usize,
    /// The packet from its IP header. Shared, so that copies are cheap.
    pub data: Arc<[u8]>,
}

impl StoredPacket {
    pub fn payload(&self) -> &[u8] {
        self.data.get(self.payload_at..).unwrap_or_default()
    }

    /// Sequence and acknowledgement number of a TCP packet.
    pub fn tcp_numbers(&self) -> Option<(u32, u32)> {
        let numbers = self.data.get(self.header_len + 4..self.header_len + 12)?;
        let number = |at: usize| numbers[at..at + 4].try_into().ok().map(u32::from_be_bytes);
        Some((number(0)?, number(4)?))
    }
}

/// The most recent packets within a memory limit.
#[derive(Debug)]
pub struct PacketStore {
    packets: VecDeque<StoredPacket>,
    bytes: usize,
    max_bytes: usize,
    next_seq: u64,
}

impl PacketStore {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            packets: VecDeque::new(),
            bytes: 0,
            max_bytes,
            next_seq: 1,
        }
    }

    #[cfg_attr(not(feature = "pcap"), allow(dead_code))]
    pub fn push(&mut self, mut packet: StoredPacket) {
        packet.seq = self.next_seq;
        self.next_seq += 1;
        self.bytes += packet.data.len() + OVERHEAD;
        self.packets.push_back(packet);
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.packets.pop_front() else {
                break;
            };
            self.bytes -= oldest.data.len() + OVERHEAD;
        }
    }

    pub fn get(&self, seq: u64) -> Option<&StoredPacket> {
        // Numbers are consecutive, so the position follows from the first one.
        let first = self.packets.front()?.seq;
        self.packets
            .get(usize::try_from(seq.checked_sub(first)?).ok()?)
    }

    /// Copies of the packets with a higher number, oldest first.
    pub fn since(&self, seq: u64) -> Vec<StoredPacket> {
        let first = self.packets.front().map_or(0, |packet| packet.seq);
        let skip = usize::try_from((seq + 1).saturating_sub(first)).unwrap_or(usize::MAX);
        self.packets.iter().skip(skip).cloned().collect()
    }

    /// Packets of a connection, newest first, with whether each was sent from
    /// `local`. Without `remote`, all packets of the local port.
    pub fn of_flow(
        &self,
        transport: Transport,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> impl Iterator<Item = (&StoredPacket, bool)> {
        let at_local = move |address: SocketAddr| {
            address == local || (local.ip().is_unspecified() && address.port() == local.port())
        };
        self.packets.iter().rev().filter_map(move |packet| {
            if packet.transport != transport {
                return None;
            }
            let other_is = |address| remote.is_none_or(|remote| remote == address);
            if at_local(packet.src) && other_is(packet.dst) {
                Some((packet, true))
            } else if at_local(packet.dst) && other_is(packet.src) {
                Some((packet, false))
            } else {
                None
            }
        })
    }
}

/// What a packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// No application data, such as a TCP acknowledgement.
    Empty,
    Dns,
    Http,
    /// A TLS handshake message; its beginning is readable.
    Tls,
    /// Content only the two ends can read.
    Encrypted,
    Text,
    Binary,
}

/// The kind of a packet and a one-line summary in protocol terms.
pub fn describe(packet: &StoredPacket) -> (Kind, String) {
    let payload = packet.payload();
    if payload.is_empty() {
        return (Kind::Empty, tcp_flags(packet.flags));
    }
    let dns = match packet.transport {
        Transport::Udp if is_dns(packet) => dns_summary(payload),
        Transport::Tcp if is_dns(packet) => payload.get(2..).and_then(dns_summary),
        _ => None,
    };
    if let Some(summary) = dns {
        return (Kind::Dns, summary);
    }
    if packet.transport == Transport::Tcp
        && let Some(described) = tls_summary(payload)
    {
        return described;
    }
    if let Some(line) = http_line(payload) {
        return (Kind::Http, line);
    }
    if packet.transport == Transport::Udp && is_quic(packet) {
        return (Kind::Encrypted, "QUIC".to_owned());
    }
    if is_text(payload) {
        let text = String::from_utf8_lossy(payload);
        let line = text.lines().find(|line| !line.trim().is_empty());
        return (Kind::Text, shorten(line.unwrap_or_default().trim()));
    }
    // A later part of a TLS record has no header of its own.
    let tls_port = [packet.src.port(), packet.dst.port()].contains(&443);
    if packet.transport == Transport::Tcp && tls_port {
        return (Kind::Encrypted, "TLS".to_owned());
    }
    (Kind::Binary, String::new())
}

fn is_dns(packet: &StoredPacket) -> bool {
    let ports = [packet.src.port(), packet.dst.port()];
    ports.contains(&53)
        || (packet.transport == Transport::Udp && looks_like_dns(ports, packet.payload()))
}

fn is_quic(packet: &StoredPacket) -> bool {
    // The fixed bit is set in every QUIC packet.
    [packet.src.port(), packet.dst.port()].contains(&443)
        && packet
            .payload()
            .first()
            .is_some_and(|byte| byte & 0x40 != 0)
}

fn shorten(text: &str) -> String {
    const MAX: usize = 160;
    let mut out: String = text.chars().filter(|c| !c.is_control()).take(MAX).collect();
    if text.chars().nth(MAX).is_some() {
        out.push('…');
    }
    out
}

fn tcp_flags(flags: u8) -> String {
    let names = [(2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")];
    let set: Vec<_> = (names.iter())
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    set.join(" ")
}

/// Application data as text, or `None` if it is not text.
pub fn readable_text(packet: &StoredPacket) -> Option<String> {
    let payload = packet.payload();
    let payload = &payload[..payload.len().min(MAX_TEXT)];
    // An HTTP message can have a binary body; its head is still readable.
    let end = if http_line(payload).is_some() && !is_text(payload) {
        payload.windows(4).position(|w| w == b"\r\n\r\n")? + 2
    } else if is_text(payload) {
        payload.len()
    } else {
        return None;
    };
    Some(String::from_utf8_lossy(&payload[..end]).into_owned())
}

fn is_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let sample = &data[..data.len().min(4096)];
    let text = match std::str::from_utf8(sample) {
        Ok(text) => text,
        // The end of the sample can cut a character in half.
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => {
            std::str::from_utf8(&sample[..e.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\r' | '\n' | '\t'))
}

const HTTP_STARTS: [&[u8]; 10] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"PATCH ",
    b"OPTIONS ",
    b"CONNECT ",
    b"HTTP/1.",
    b"M-SEARCH ",
];

fn http_line(payload: &[u8]) -> Option<String> {
    if !HTTP_STARTS.iter().any(|start| payload.starts_with(start)) {
        return None;
    }
    let line = payload
        .split(|&byte| byte == b'\r' || byte == b'\n')
        .next()?;
    Some(shorten(&String::from_utf8_lossy(line)))
}

/// The server a client asks for, from HTTP `Host` or the TLS server name.
pub fn requested_host(payload: &[u8]) -> Option<String> {
    let host = tls_server_name(payload).or_else(|| {
        http_line(payload).filter(|line| !line.starts_with("HTTP/"))?;
        let head = &payload[..payload.len().min(8192)];
        head.split_inclusive(|&byte| byte == b'\n')
            .find_map(|line| {
                let (name, value) = line.split_at_checked(5)?;
                // An unfinished line may end in the middle of the name.
                let value = String::from_utf8_lossy(value.strip_suffix(b"\n")?);
                name.eq_ignore_ascii_case(b"host:").then(|| {
                    let host = value.trim();
                    let has_port = host
                        .rsplit_once(':')
                        .filter(|(_, port)| port.parse::<u16>().is_ok());
                    has_port.map_or(host, |(name, _)| name).to_owned()
                })
            })
    })?;
    let valid = (1..=253).contains(&host.len())
        && host.parse::<IpAddr>().is_err()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    valid.then(|| host.to_ascii_lowercase())
}

/// Finds the requested host at the start of TCP connections.
///
/// The request is often split over several packets, which can arrive out of
/// order, so the beginning of each new connection is put together first.
#[derive(Debug, Default)]
pub struct HostFinder {
    streams: HashMap<(SocketAddr, SocketAddr), Start>,
}

#[derive(Debug)]
struct Start {
    seq: u32,
    data: Vec<u8>,
}

#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
impl HostFinder {
    const MAX_STREAMS: usize = 512;
    const MAX_LEN: usize = 8 * 1024;

    /// Adds a segment. Returns `None` for connections whose start was not
    /// seen, and otherwise the host as far as it is known.
    pub fn add(
        &mut self,
        key: (SocketAddr, SocketAddr),
        flags: u8,
        seq: u32,
        payload: &[u8],
    ) -> Option<Option<String>> {
        const FIN_OR_RST: u8 = 0b101;
        const SYN: u8 = 0b10;
        const ACK: u8 = 0b1_0000;
        if flags & (SYN | ACK) == SYN {
            if self.streams.len() >= Self::MAX_STREAMS {
                self.streams.clear();
            }
            let seq = seq.wrapping_add(1);
            self.streams.insert(
                key,
                Start {
                    seq,
                    data: Vec::new(),
                },
            );
            return None;
        }
        if flags & FIN_OR_RST != 0 {
            self.streams.remove(&key);
            return None;
        }
        let start = self.streams.get_mut(&key)?;
        let at = seq.wrapping_sub(start.seq) as usize;
        let end = at.saturating_add(payload.len());
        if payload.is_empty() || end > Self::MAX_LEN {
            return Some(None);
        }
        if start.data.len() < end {
            start.data.resize(end, 0);
        }
        start.data[at..end].copy_from_slice(payload);
        Some(requested_host(&start.data))
    }
}

fn tls_summary(payload: &[u8]) -> Option<(Kind, String)> {
    let [kind @ 20..=23, 3, 0..=4, _, _, ..] = *payload else {
        return None;
    };
    Some(match (kind, payload.get(5)) {
        (22, Some(1)) => {
            let name = tls_server_name(payload).unwrap_or_default();
            (
                Kind::Tls,
                format!("TLS ClientHello {name}").trim_end().to_owned(),
            )
        }
        (22, Some(2)) => (Kind::Tls, "TLS ServerHello".to_owned()),
        (22, _) => (Kind::Tls, "TLS handshake".to_owned()),
        (20, _) => (Kind::Tls, "TLS ChangeCipherSpec".to_owned()),
        (21, _) => (Kind::Encrypted, "TLS alert".to_owned()),
        _ => (Kind::Encrypted, "TLS application data".to_owned()),
    })
}

/// Reads the server name from a TLS ClientHello.
fn tls_server_name(payload: &[u8]) -> Option<String> {
    if payload.first() != Some(&22) || payload.get(5) != Some(&1) {
        return None;
    }
    // Record header, handshake header, version and random.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(*payload.get(at)?); // session
    at += 2 + usize::from(be16(payload, at)?); // cipher suites
    at += 1 + usize::from(*payload.get(at)?); // compression
    at += 2;
    loop {
        let (kind, len) = (be16(payload, at)?, usize::from(be16(payload, at + 2)?));
        at += 4;
        if kind == 0 {
            // List length, name type 0, name length.
            if *payload.get(at + 2)? != 0 {
                return None;
            }
            let len = usize::from(be16(payload, at + 3)?);
            let name = payload.get(at + 5..at + 5 + len)?;
            return String::from_utf8(name.to_vec()).ok();
        }
        at += len;
    }
}

const fn record_type(value: u16) -> Option<&'static str> {
    Some(match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return None,
    })
}

/// Recognizes DNS on other ports, for example behind a tool that redirects it.
pub fn looks_like_dns(ports: [u16; 2], message: &[u8]) -> bool {
    // Local name resolution has the same format but is not DNS.
    if ports.iter().any(|port| matches!(port, 137 | 5353 | 5355)) {
        return false;
    }
    let header = || {
        let flags = be16(message, 2)?;
        let is_answer = flags & 0x8000 != 0;
        // Reserved bit, opcode, and an error code only in answers.
        let plausible = flags & 0x7840 == 0 && (is_answer || flags & 0x000f == 0);
        let (name, end) = read_dns_name(message, 12)?;
        let known = record_type(be16(message, end)?).is_some() && be16(message, end + 2)? == 1;
        let counts = be16(message, 4)? == 1 && (is_answer || be16(message, 6)? == 0);
        Some(plausible && known && counts && name.contains('.') && !name.contains('\\'))
    };
    header().unwrap_or(false)
}

/// Addresses in a DNS answer.
#[derive(Debug, Default, PartialEq)]
pub struct DnsAnswer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

pub fn dns_answer(message: &[u8]) -> Option<DnsAnswer> {
    if be16(message, 2)? & 0x8000 == 0 || be16(message, 4)? != 1 {
        return None;
    }
    let (name, end) = read_dns_name(message, 12)?;
    let mut at = end + 4;
    let mut addresses = Vec::new();
    for _ in 0..be16(message, 6)?.min(64) {
        let Some((kind, data, next)) = dns_record(message, at) else {
            break;
        };
        match (kind, data.len()) {
            (1, 4) => addresses.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (28, 16) => addresses.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => {}
        }
        at = next;
    }
    Some(DnsAnswer { name, addresses })
}

/// Type, data and end of a resource record.
fn dns_record(message: &[u8], at: usize) -> Option<(u16, &[u8], usize)> {
    let (_, end) = read_dns_name(message, at)?;
    let kind = be16(message, end)?;
    let start = end + 10;
    let next = start + usize::from(be16(message, end + 8)?);
    Some((kind, message.get(start..next)?, next))
}

fn dns_summary(message: &[u8]) -> Option<String> {
    let flags = be16(message, 2)?;
    let (name, end) = read_dns_name(message, 12)?;
    let kind = be16(message, end)?;
    let kind = record_type(kind).map_or_else(|| format!("TYPE{kind}"), str::to_owned);
    let mut out = format!("{kind} {name}");
    if flags & 0x8000 == 0 {
        return Some(out);
    }
    match flags & 0xf {
        0 => {
            let addresses = dns_answer(message)?.addresses;
            let list: Vec<_> = addresses.iter().take(6).map(IpAddr::to_string).collect();
            let _ = write!(
                out,
                " = {}",
                if list.is_empty() {
                    "-".into()
                } else {
                    list.join(", ")
                }
            );
        }
        2 => out.push_str(" = SERVFAIL"),
        3 => out.push_str(" = NXDOMAIN"),
        5 => out.push_str(" = REFUSED"),
        code => {
            let _ = write!(out, " = RCODE {code}");
        }
    }
    Some(out)
}

/// Packets as a pcap file that Wireshark and similar tools open.
pub fn to_pcap<'a>(packets: impl Iterator<Item = &'a StoredPacket>) -> Vec<u8> {
    const LINKTYPE_RAW: u32 = 101;
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    for value in [0, 0, 262_144, LINKTYPE_RAW] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    for packet in packets {
        let captured = packet.data.len() as u32;
        for value in [
            packet.ts.timestamp() as u32,
            packet.ts.timestamp_subsec_micros(),
            captured,
            packet.len.max(captured),
        ] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&packet.data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(transport: Transport, ports: (u16, u16), payload: &[u8]) -> StoredPacket {
        StoredPacket {
            seq: 0,
            ts: DateTime::from_timestamp(1_700_000_000, 5_000).unwrap(),
            transport,
            src: SocketAddr::from(([192, 0, 2, 1], ports.0)),
            dst: SocketAddr::from(([198, 51, 100, 2], ports.1)),
            len: 20 + payload.len() as u32,
            flags: 0x18,
            payload_at: 20,
            header_len: 20,
            data: [&[0x45; 20], payload].concat().into(),
        }
    }

    pub fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let len = name.len() as u16;
        let mut extensions = vec![0, 10, 0, 2, 0, 0, 0, 0];
        extensions.extend((len + 5).to_be_bytes());
        extensions.extend((len + 3).to_be_bytes());
        extensions.push(0);
        extensions.extend(len.to_be_bytes());
        extensions.extend(name);
        let mut hello = vec![3, 3];
        hello.extend([7; 32]);
        hello.extend([4, 1, 2, 3, 4, 0, 2, 0x13, 1, 1, 0]);
        hello.extend((extensions.len() as u16).to_be_bytes());
        hello.extend(extensions);
        let mut out = vec![22, 3, 1];
        out.extend((hello.len() as u16 + 4).to_be_bytes());
        out.extend([1, 0]);
        out.extend((hello.len() as u16).to_be_bytes());
        out.extend(hello);
        out
    }

    fn dns_message(answer: bool) -> Vec<u8> {
        let mut out = vec![
            0,
            1,
            if answer { 0x81 } else { 1 },
            0,
            0,
            1,
            0,
            u8::from(answer),
            0,
            0,
            0,
            0,
        ];
        out.extend(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
        if answer {
            out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 80]);
        }
        out
    }

    #[test]
    fn finds_the_requested_host() {
        let hello = client_hello("Www.Example.com");
        assert_eq!(requested_host(&hello).as_deref(), Some("www.example.com"));
        for end in 0..hello.len() {
            assert_eq!(requested_host(&hello[..end]), None, "cut at {end}");
        }
        let http = b"GET /a HTTP/1.1\r\nAccept: */*\r\nHOST: example.org:8080\r\n\r\n";
        assert_eq!(requested_host(http).as_deref(), Some("example.org"));
        assert_eq!(requested_host(b"GET / HTTP/1.1\r\nHost: <b>\r\n\r\n"), None);
        assert_eq!(
            requested_host(b"HTTP/1.1 200 OK\r\nHost: example.org\r\n\r\n"),
            None
        );
    }

    #[test]
    fn finds_hosts_in_split_and_reordered_requests() {
        let key = (
            SocketAddr::from(([192, 0, 2, 1], 50000)),
            SocketAddr::from(([198, 51, 100, 2], 443)),
        );
        let hello = client_hello("shop.example.com");
        let mut finder = HostFinder::default();
        assert_eq!(finder.add(key, 0x18, 5, &hello), None);
        // The sequence number wraps around.
        assert_eq!(finder.add(key, 2, u32::MAX - 1, b""), None);
        assert_eq!(finder.add(key, 0x18, 9, &hello[10..]), Some(None));
        let found = finder.add(key, 0x18, u32::MAX, &hello[..10]);
        assert_eq!(found, Some(Some("shop.example.com".to_owned())));
        assert_eq!(finder.add(key, 0x18, 900_000, b"later"), Some(None));
        assert_eq!(finder.add(key, 0x11, 9, b""), None);
        assert!(finder.streams.is_empty());
    }

    #[test]
    fn describes_common_contents() {
        let kind =
            |transport, port, payload: &[u8]| describe(&packet(transport, (50000, port), payload));
        assert_eq!(
            kind(Transport::Tcp, 443, b""),
            (Kind::Empty, "ACK PSH".into())
        );
        let hello = kind(Transport::Tcp, 443, &client_hello("example.com"));
        assert_eq!(hello, (Kind::Tls, "TLS ClientHello example.com".into()));
        assert_eq!(
            kind(Transport::Tcp, 443, &[23, 3, 3, 0, 5, 1, 2]).0,
            Kind::Encrypted
        );
        assert_eq!(
            kind(Transport::Udp, 443, &[0xc3, 0, 0, 0, 1]).0,
            Kind::Encrypted
        );
        let http = kind(Transport::Tcp, 80, b"GET /x HTTP/1.1\r\n\r\n");
        assert_eq!(http, (Kind::Http, "GET /x HTTP/1.1".into()));
        let answer = (Kind::Dns, "A www.example.com = 192.0.2.80".to_owned());
        assert_eq!(kind(Transport::Udp, 53, &dns_message(true)), answer);
        assert_eq!(kind(Transport::Udp, 5300, &dns_message(true)), answer);
        assert_eq!(
            kind(Transport::Udp, 9999, "merhaba dünya".as_bytes()).0,
            Kind::Text
        );
        assert_eq!(kind(Transport::Udp, 9999, &[0, 1, 2, 255]).0, Kind::Binary);
    }

    #[test]
    fn dns_is_recognized_strictly_on_other_ports() {
        let query = dns_message(false);
        assert!(looks_like_dns([50000, 5300], &query));
        assert!(!looks_like_dns([5353, 5353], &query));
        for end in 0..query.len() {
            assert!(!looks_like_dns([50000, 5300], &query[..end]));
        }
        assert!(!looks_like_dns([1, 2], &[0; 64]));
        let answer = dns_answer(&dns_message(true)).unwrap();
        assert_eq!(answer.name, "www.example.com");
        assert_eq!(answer.addresses, [IpAddr::from([192, 0, 2, 80])]);
    }

    #[test]
    fn the_store_drops_the_oldest_and_finds_flows() {
        let mut store = PacketStore::new(3 * (OVERHEAD + 24));
        for port in [1, 2, 3, 2] {
            store.push(packet(Transport::Tcp, (50000, port), b"data"));
        }
        assert!(store.get(1).is_none());
        assert_eq!(store.get(4).unwrap().dst.port(), 2);
        assert!(store.get(5).is_none());
        let local = SocketAddr::from(([192, 0, 2, 1], 50000));
        let remote = SocketAddr::from(([198, 51, 100, 2], 2));
        let found = |local, remote| -> Vec<_> {
            store
                .of_flow(Transport::Tcp, local, remote)
                .map(|(p, out)| (p.seq, out))
                .collect()
        };
        assert_eq!(found(local, Some(remote)), [(4, true), (2, true)]);
        assert_eq!(found(remote, Some(local)), [(4, false), (2, false)]);
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 3));
        assert_eq!(found(wildcard, None), [(3, false)]);
    }

    #[test]
    fn pcap_files_have_the_documented_layout() {
        let packet = packet(Transport::Tcp, (1, 2), b"hi");
        let file = to_pcap([&packet].into_iter());
        assert_eq!(file.len(), 24 + 16 + 22);
        assert_eq!(file[..4], [0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(file[20], 101);
        assert_eq!(file[28..32], 5u32.to_le_bytes());
        assert_eq!(&file[60..], b"hi");
    }

    #[test]
    fn text_is_extracted_only_from_text() {
        let text = |payload: &[u8]| readable_text(&packet(Transport::Tcp, (1, 2), payload));
        assert_eq!(text("çay\n".as_bytes()).as_deref(), Some("çay\n"));
        assert_eq!(text(&[0, 159, 146]), None);
        let mixed = b"HTTP/1.1 200 OK\r\nA: b\r\n\r\n\x00\x01\xff";
        assert_eq!(text(mixed).as_deref(), Some("HTTP/1.1 200 OK\r\nA: b\r\n"));
    }
}
