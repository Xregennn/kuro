//! Packet parsing, packet capture and the socket table fallback.
//!
//! Parsing is always compiled and tested. Only the live capture backend needs
//! the `pcap` feature; without it, or without Npcap at run time, the collector
//! reads the operating system's connection table instead.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use etherparse::{Ipv6ExtensionSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice, ip_number};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use serde::{Deserialize, Serialize};

use crate::config::{CaptureConfig, ModeSetting};
use crate::owners::Waker;
use crate::packets::{self, PacketStore};

/// Port that marks a flow as DNS.
pub const DNS_PORT: u16 = 53;

/// Bytes shown in a hex preview, counted from the start of the IP header.
const HEX_PREVIEW_LEN: usize = 64;

/// Distinct flows held between two collector ticks.
const MAX_BATCH_FLOWS: usize = 20_000;

/// Distinct DNS names held per flow between two collector ticks.
const MAX_BATCH_QUERIES: usize = 32;

/// Protocol of a flow or packet. DNS is any traffic on port 53.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Tcp,
    Udp,
    Dns,
}

impl Protocol {
    /// The name used in flow identifiers and exports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Dns => "DNS",
        }
    }
}

/// Transport protocol, which the port number alone does not tell for DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}

/// Where the data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CaptureMode {
    Pcap,
    Socket,
}

/// One parsed packet.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Packet {
    /// Capture time; the parse time until the capture backend sets it.
    pub ts: DateTime<Utc>,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// Length on the wire, which can exceed the captured length.
    pub len: u32,
    /// Queried name, for DNS packets with a readable question.
    pub dns_query: Option<String>,
    /// First 64 bytes from the start of the IP header, as `45 00 ...`.
    pub hex_preview: String,
    /// Not part of the public JSON shape; distinguishes DNS over TCP and UDP.
    #[serde(skip, default = "default_transport")]
    pub transport: Transport,
    /// Server name the client asks for in HTTP or TLS.
    #[serde(skip)]
    pub host: Option<String>,
    /// Name and addresses from a DNS answer.
    #[serde(skip)]
    pub answer: Option<packets::DnsAnswer>,
    /// TCP flags.
    #[serde(skip)]
    pub flags: u8,
    /// TCP sequence number.
    #[serde(skip)]
    pub seq: u32,
    /// Where the application data starts and ends, from the IP header.
    #[serde(skip)]
    pub payload: std::ops::Range<usize>,
    /// Length of the IP headers.
    #[serde(skip)]
    pub header_len: usize,
}

const fn default_transport() -> Transport {
    Transport::Udp
}

/// Link layer framing of captured data.
#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkType {
    Ethernet,
    /// No link header: the data starts with the IP header.
    RawIp,
    /// BSD loopback: a 4-byte address family, as used by the Npcap loopback adapter.
    Null,
    /// Linux "cooked" capture.
    LinuxSll,
}

#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
impl LinkType {
    /// Maps a pcap data link type to a supported one.
    pub const fn from_datalink(value: i32) -> Option<Self> {
        match value {
            0 | 108 => Some(LinkType::Null),
            1 => Some(LinkType::Ethernet),
            // DLT_RAW differs between platforms; 228 and 229 are fixed IPv4/IPv6.
            12 | 14 | 101 | 228 | 229 => Some(LinkType::RawIp),
            113 => Some(LinkType::LinuxSll),
            _ => None,
        }
    }

    /// Skips the link header, including VLAN tags, if the payload is IP.
    fn ip_layer(self, data: &[u8]) -> Option<&[u8]> {
        const VLAN_TAGS: [u16; 3] = [0x8100, 0x88a8, 0x9100];
        let ether_type_at = match self {
            LinkType::RawIp => return Some(data),
            LinkType::Null => return data.get(4..),
            LinkType::Ethernet => 12,
            LinkType::LinuxSll => 14,
        };
        let mut rest = data.get(ether_type_at..)?;
        loop {
            let ether_type = be16(rest, 0)?;
            rest = &rest[2..];
            match ether_type {
                0x0800 | 0x86dd => return Some(rest),
                tag if VLAN_TAGS.contains(&tag) => rest = rest.get(2..)?,
                _ => return None,
            }
        }
    }
}

pub fn be16(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Parses a TCP or UDP packet over IPv4 or IPv6.
///
/// Truncated data is accepted as long as both ports are present. Everything
/// else, including later IP fragments, yields `None`. Never panics.
#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
pub fn parse_packet(data: &[u8], link: LinkType) -> Option<Packet> {
    let ip = link.ip_layer(data)?;
    let sliced = LaxSlicedPacket::from_ip(ip).ok()?;
    let (src_ip, dst_ip, payload, first_fragment) = match sliced.net.as_ref()? {
        LaxNetSlice::Ipv4(v4) => {
            let header = v4.header();
            (
                IpAddr::V4(header.source_addr()),
                IpAddr::V4(header.destination_addr()),
                v4.payload(),
                header.fragments_offset().value() == 0,
            )
        }
        LaxNetSlice::Ipv6(v6) => {
            let header = v6.header();
            let first = v6.extensions().clone().into_iter().all(|ext| match ext {
                Ipv6ExtensionSlice::Fragment(fragment) => fragment.fragment_offset().value() == 0,
                _ => true,
            });
            (
                IpAddr::V6(header.source_addr()),
                IpAddr::V6(header.destination_addr()),
                v6.payload(),
                first,
            )
        }
        LaxNetSlice::Arp(_) => return None,
    };
    if !first_fragment {
        return None;
    }

    let transport = match payload.ip_number {
        ip_number::TCP => Transport::Tcp,
        ip_number::UDP => Transport::Udp,
        _ => return None,
    };
    // Both headers start with the ports, so these survive heavy truncation.
    let src_port = be16(payload.payload, 0)?;
    let dst_port = be16(payload.payload, 2)?;

    // A snapped or fragmented segment has no complete transport header.
    let (content, flags, seq) = match &sliced.transport {
        Some(TransportSlice::Udp(udp)) => (udp.payload(), 0, 0),
        Some(TransportSlice::Tcp(tcp)) => (tcp.payload(), tcp.slice()[13], tcp.sequence_number()),
        _ if transport == Transport::Udp => (payload.payload.get(8..).unwrap_or_default(), 0, 0),
        _ => (&payload.payload[payload.payload.len()..], 0, 0),
    };
    // `content` is a part of `ip`, so the difference is its position.
    let start = (content.as_ptr() as usize)
        .checked_sub(ip.as_ptr() as usize)
        .filter(|start| start + content.len() <= ip.len())
        .unwrap_or(ip.len());

    let is_dns = src_port == DNS_PORT
        || dst_port == DNS_PORT
        || (transport == Transport::Udp && packets::looks_like_dns([src_port, dst_port], content));
    let message = match transport {
        _ if !is_dns => None,
        Transport::Udp => Some(content),
        Transport::Tcp => tcp_dns_message(content),
    };

    Some(Packet {
        ts: Utc::now(),
        protocol: match transport {
            _ if is_dns => Protocol::Dns,
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
        },
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        len: u32::try_from(data.len()).unwrap_or(u32::MAX),
        dns_query: message.and_then(parse_dns_query),
        hex_preview: hex_preview(ip),
        transport,
        host: (transport == Transport::Tcp)
            .then(|| packets::requested_host(content))
            .flatten(),
        answer: message.and_then(packets::dns_answer),
        flags,
        seq,
        payload: start..start + content.len(),
        header_len: (payload.payload.as_ptr() as usize).saturating_sub(ip.as_ptr() as usize),
    })
}

fn hex_preview(data: &[u8]) -> String {
    let data = &data[..data.len().min(HEX_PREVIEW_LEN)];
    let mut out = String::with_capacity(data.len() * 3);
    for (i, byte) in data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// DNS over TCP prefixes each message with its length.
fn tcp_dns_message(segment: &[u8]) -> Option<&[u8]> {
    let len = usize::from(be16(segment, 0)?);
    let message = &segment[2..];
    // Later segments of a long answer have no prefix; a mismatch skips them.
    (len >= 12 && len >= message.len()).then_some(message)
}

/// The name in the first question of a DNS message.
fn parse_dns_query(message: &[u8]) -> Option<String> {
    let flags = be16(message, 2)?;
    let opcode = (flags >> 11) & 0xf;
    let questions = be16(message, 4)?;
    if opcode != 0 || questions != 1 {
        return None;
    }
    read_dns_name(message, 12).map(|(name, _)| name)
}

/// Reads a name in a DNS message and returns it with the position after it.
///
/// Bytes that are not printable ASCII are escaped as `\ddd`. Truncated names,
/// overlong names and compression loops yield `None`.
pub fn read_dns_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    const HEADER_LEN: usize = 12;
    const MAX_NAME_LEN: usize = 255;

    let mut name = String::new();
    let mut wire_len = 1;
    let mut at = start;
    // Set at the first compression pointer, where the name ends in place.
    let mut end = None;
    loop {
        let len = usize::from(*message.get(at)?);
        match len >> 6 {
            0 if len == 0 => break,
            0 => {
                let label = message.get(at + 1..at + 1 + len)?;
                wire_len += len + 1;
                if wire_len > MAX_NAME_LEN {
                    return None;
                }
                if !name.is_empty() {
                    name.push('.');
                }
                for &byte in label {
                    match byte {
                        b'.' | b'\\' => {
                            name.push('\\');
                            name.push(char::from(byte));
                        }
                        0x21..=0x7e => name.push(char::from(byte)),
                        _ => {
                            let _ = write!(name, "\\{byte:03}");
                        }
                    }
                }
                at += 1 + len;
            }
            3 => {
                let target = usize::from(be16(message, at)? & 0x3fff);
                // Pointers must go strictly backwards, but a pointed-to label
                // run can lead back here; the length limit stops such loops,
                // and a pointer to a pointer always decreases.
                if target < HEADER_LEN || target >= at {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            _ => return None,
        }
    }
    if name.is_empty() {
        name.push('.');
    }
    Some((name, end.unwrap_or(at + 1)))
}

/// Endpoints of a packet, in its direction of travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketKey {
    pub transport: Transport,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// Packets with the same endpoints, summed up.
#[derive(Debug, Clone)]
pub struct PacketStats {
    pub protocol: Protocol,
    pub packets: u64,
    pub bytes: u64,
    pub first_ts: DateTime<Utc>,
    pub last_ts: DateTime<Utc>,
    /// Distinct names, in order of appearance.
    pub dns_queries: Vec<String>,
    /// Preview of the most recent packet.
    pub hex_preview: String,
    /// Server name the sender asked for.
    pub host: Option<String>,
}

/// Everything captured since the previous tick.
#[derive(Debug, Default)]
pub struct PacketBatch {
    /// All packets seen, including those that are not TCP or UDP.
    pub total_packets: u64,
    pub flows: HashMap<PacketKey, PacketStats>,
    /// Bytes of all counted packets.
    pub total_bytes: u64,
    /// Names from DNS answers.
    pub hosts: HashMap<IpAddr, String>,
}

#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
impl PacketBatch {
    /// Counts a packet. The number of distinct flows is bounded; beyond the
    /// limit only the total still grows.
    pub fn add(&mut self, packet: Option<Packet>) {
        self.total_packets += 1;
        let Some(packet) = packet else { return };
        self.total_bytes += u64::from(packet.len);
        if let Some(answer) = packet.answer
            && self.hosts.len() < MAX_BATCH_FLOWS
        {
            for ip in answer.addresses {
                self.hosts.insert(ip.to_canonical(), answer.name.clone());
            }
        }
        let key = PacketKey {
            transport: packet.transport,
            src: SocketAddr::new(packet.src_ip.to_canonical(), packet.src_port),
            dst: SocketAddr::new(packet.dst_ip.to_canonical(), packet.dst_port),
        };
        if self.flows.len() >= MAX_BATCH_FLOWS && !self.flows.contains_key(&key) {
            return;
        }
        let stats = self.flows.entry(key).or_insert_with(|| PacketStats {
            protocol: packet.protocol,
            packets: 0,
            bytes: 0,
            first_ts: packet.ts,
            last_ts: packet.ts,
            dns_queries: Vec::new(),
            hex_preview: String::new(),
            host: None,
        });
        stats.packets += 1;
        stats.bytes += u64::from(packet.len);
        stats.last_ts = stats.last_ts.max(packet.ts);
        stats.hex_preview = packet.hex_preview;
        stats.host = packet.host.or(stats.host.take());
        if let Some(name) = packet.dns_query
            && stats.dns_queries.len() < MAX_BATCH_QUERIES
            && !stats.dns_queries.contains(&name)
        {
            stats.dns_queries.push(name);
        }
    }
}

/// A running packet capture. Dropping it stops the capture.
pub trait PacketSource: Send {
    /// Takes what was captured since the last call.
    fn take_batch(&mut self) -> PacketBatch;
    /// False once the capture has ended because of an error.
    fn is_alive(&self) -> bool;
    /// Addresses of the capture interface.
    fn local_addresses(&self) -> &[IpAddr];
}

/// Packet contents, shared between the capture and the dashboard.
pub type SharedStore = Arc<Mutex<PacketStore>>;

/// Starts packet capture as configured.
///
/// Traffic of the dashboard itself, on `own_port`, is left out.
///
/// On failure returns the locale key that explains why socket mode is used.
#[cfg_attr(not(feature = "pcap"), allow(unused_variables))]
pub fn start(
    config: &CaptureConfig,
    own_port: u16,
    store: &SharedStore,
    waker: &Waker,
) -> Result<Box<dyn PacketSource>, &'static str> {
    if config.mode == ModeSetting::Socket {
        return Err("mode.note.socket_selected");
    }
    #[cfg(feature = "pcap")]
    return live::start(config, own_port, store, waker);
    #[cfg(not(feature = "pcap"))]
    Err("mode.note.feature_disabled")
}

/// One row of the operating system's connection table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub transport: Transport,
    pub local: SocketAddr,
    /// `None` for listeners and UDP sockets.
    pub remote: Option<SocketAddr>,
    pub state: String,
    /// `None` when no process owns the socket, as in TIME_WAIT.
    pub pid: Option<u32>,
}

/// Reads all TCP and UDP sockets. Rows that cannot be read are skipped.
pub fn read_sockets() -> Result<Vec<SocketEntry>, netstat2::error::Error> {
    let sockets = netstat2::iterate_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )?;
    let mut entries = Vec::new();
    for socket in sockets.flatten() {
        // PID 0 is the idle process, which Windows reports for ownerless sockets.
        let pid = socket.associated_pids.iter().copied().find(|&pid| pid != 0);
        entries.push(match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => SocketEntry {
                transport: Transport::Tcp,
                local: SocketAddr::new(tcp.local_addr.to_canonical(), tcp.local_port),
                remote: (tcp.state != TcpState::Listen)
                    .then(|| SocketAddr::new(tcp.remote_addr.to_canonical(), tcp.remote_port)),
                state: match tcp.state {
                    TcpState::Unknown => "UNKNOWN".to_owned(),
                    state => state.to_string(),
                },
                pid,
            },
            ProtocolSocketInfo::Udp(udp) => SocketEntry {
                transport: Transport::Udp,
                local: SocketAddr::new(udp.local_addr.to_canonical(), udp.local_port),
                remote: None,
                state: "OPEN".to_owned(),
                pid,
            },
        });
    }
    Ok(entries)
}

#[cfg(all(feature = "pcap", not(windows)))]
mod libpcap {
    //! The same interface as `npcap`, on top of the `pcap` crate.

    use std::net::IpAddr;

    use chrono::{DateTime, Utc};

    pub struct Device {
        pub name: String,
        pub description: String,
        pub addresses: Vec<IpAddr>,
        pub loopback: bool,
        pub up: bool,
    }

    pub fn is_available() -> bool {
        true
    }

    pub fn devices() -> Option<Vec<Device>> {
        let devices = pcap::Device::list().ok()?;
        let convert = |device: pcap::Device| Device {
            loopback: device.flags.is_loopback(),
            up: device.flags.is_up(),
            addresses: device.addresses.iter().map(|a| a.addr).collect(),
            description: device.desc.unwrap_or_default(),
            name: device.name,
        };
        Some(devices.into_iter().map(convert).collect())
    }

    pub struct Capture(pcap::Capture<pcap::Active>);

    impl Capture {
        pub fn open(name: &str, snaplen: u32, promiscuous: bool, timeout_ms: i32) -> Option<Self> {
            let capture = pcap::Capture::from_device(name).ok()?;
            let capture = capture
                .promisc(promiscuous)
                .snaplen(i32::try_from(snaplen).unwrap_or(i32::MAX))
                .immediate_mode(true)
                .timeout(timeout_ms);
            capture.open().ok().map(Self)
        }

        pub fn datalink(&self) -> i32 {
            self.0.get_datalink().0
        }

        // The field widths of `timeval` differ between platforms.
        #[allow(clippy::unnecessary_cast)]
        pub fn next(&mut self, receive: impl FnOnce(&[u8], DateTime<Utc>, u32)) -> bool {
            match self.0.next_packet() {
                Ok(packet) => {
                    let ts = packet.header.ts;
                    let nanos = u32::try_from(ts.tv_usec).unwrap_or(0).saturating_mul(1_000);
                    let ts = DateTime::from_timestamp(ts.tv_sec as i64, nanos);
                    receive(packet.data, ts.unwrap_or_else(Utc::now), packet.header.len);
                    true
                }
                Err(pcap::Error::TimeoutExpired) => true,
                Err(_) => false,
            }
        }
    }
}

#[cfg(feature = "pcap")]
mod live {
    //! Live capture through libpcap or Npcap.

    use std::collections::HashSet;
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;

    #[cfg(not(windows))]
    use super::libpcap::{self as backend, Capture, Device};
    use super::{LinkType, PacketBatch, PacketSource, SharedStore, Transport, parse_packet};
    use crate::config::CaptureConfig;
    #[cfg(windows)]
    use crate::npcap::{self as backend, Capture, Device};
    use crate::owners::Waker;
    use crate::packets::{HostFinder, StoredPacket};

    /// How long a read waits, and so how long stopping can take.
    const READ_TIMEOUT_MS: i32 = 200;

    const OPEN_FAILED: &str = "mode.note.open_failed";

    struct Shared {
        batch: Mutex<PacketBatch>,
        store: SharedStore,
        stop: AtomicBool,
        own_port: u16,
        waker: Waker,
    }

    struct LiveCapture {
        shared: Arc<Shared>,
        /// The main interface first, then the loopback interface.
        threads: Vec<JoinHandle<()>>,
        addresses: Vec<IpAddr>,
    }

    impl PacketSource for LiveCapture {
        fn take_batch(&mut self) -> PacketBatch {
            let batch = self.shared.batch.lock();
            std::mem::take(&mut *batch.unwrap_or_else(PoisonError::into_inner))
        }

        fn is_alive(&self) -> bool {
            self.threads
                .first()
                .is_some_and(|thread| !thread.is_finished())
        }

        fn local_addresses(&self) -> &[IpAddr] {
            &self.addresses
        }
    }

    impl Drop for LiveCapture {
        fn drop(&mut self) {
            self.shared.stop.store(true, Ordering::Relaxed);
            for thread in self.threads.drain(..) {
                let _ = thread.join();
            }
        }
    }

    pub fn start(
        config: &CaptureConfig,
        own_port: u16,
        store: &SharedStore,
        waker: &Waker,
    ) -> Result<Box<dyn PacketSource>, &'static str> {
        if !backend::is_available() {
            return Err("mode.note.npcap_missing");
        }
        let mut devices = backend::devices().ok_or(OPEN_FAILED)?;
        let main = select_device(&devices, &config.interface).ok_or(OPEN_FAILED)?;
        let main = devices.swap_remove(main);
        let shared = Arc::new(Shared {
            batch: Mutex::default(),
            store: Arc::clone(store),
            stop: AtomicBool::new(false),
            own_port,
            waker: waker.clone(),
        });
        let mut capture = LiveCapture {
            shared,
            threads: Vec::new(),
            addresses: main.addresses.clone(),
        };
        capture.add(&main, config).ok_or(OPEN_FAILED)?;
        // Connections between local programs are a bonus, so a failure is fine.
        if config.loopback && !main.loopback {
            let loopback = devices.iter().find(|device| device.loopback);
            let _ = loopback.and_then(|device| capture.add(device, config));
        }
        Ok(Box::new(capture))
    }

    impl LiveCapture {
        fn add(&mut self, device: &Device, config: &CaptureConfig) -> Option<()> {
            let capture = Capture::open(
                &device.name,
                config.snaplen,
                config.promiscuous,
                READ_TIMEOUT_MS,
            )?;
            let link = LinkType::from_datalink(capture.datalink())?;
            let shared = Arc::clone(&self.shared);
            let thread = std::thread::Builder::new()
                .name("kuro-capture".to_owned())
                .spawn(move || run(capture, link, &shared))
                .ok()?;
            self.threads.push(thread);
            Some(())
        }
    }

    /// Reads until told to stop or until the interface fails.
    fn run(mut capture: Capture, link: LinkType, shared: &Shared) {
        const MAX_SEEN: usize = 8_192;
        let mut hosts = HostFinder::default();
        let mut seen = HashSet::new();
        let mut running = true;
        while running && !shared.stop.load(Ordering::Relaxed) {
            running = capture.next(|data, ts, len| {
                let mut packet = parse_packet(data, link);
                if let Some(packet) = &mut packet {
                    packet.len = len;
                    packet.ts = ts;
                    let own = [packet.src_port, packet.dst_port].contains(&shared.own_port);
                    if own && packet.src_ip.is_loopback() {
                        return;
                    }
                    if let Some(ip) = link.ip_layer(data) {
                        let src = SocketAddr::new(packet.src_ip.to_canonical(), packet.src_port);
                        let dst = SocketAddr::new(packet.dst_ip.to_canonical(), packet.dst_port);
                        if seen.insert((packet.transport, src, dst)) {
                            shared.waker.wake();
                            if seen.len() > MAX_SEEN {
                                seen.clear();
                            }
                        }
                        if packet.transport == Transport::Tcp {
                            let content = &ip[packet.payload.clone()];
                            let found = hosts.add((src, dst), packet.flags, packet.seq, content);
                            packet.host = found.unwrap_or(packet.host.take());
                        }
                        let stored = StoredPacket {
                            seq: 0,
                            ts,
                            transport: packet.transport,
                            src,
                            dst,
                            len,
                            flags: packet.flags,
                            payload_at: packet.payload.start,
                            header_len: packet.header_len,
                            // Short frames are padded; the padding is not data.
                            data: ip[..packet.payload.end].into(),
                        };
                        let store = shared.store.lock();
                        store.unwrap_or_else(PoisonError::into_inner).push(stored);
                    }
                }
                let batch = shared.batch.lock();
                batch.unwrap_or_else(PoisonError::into_inner).add(packet);
            });
        }
    }

    fn select_device(devices: &[Device], wanted: &str) -> Option<usize> {
        if !wanted.is_empty() {
            let ip: Option<IpAddr> = wanted.parse().ok();
            return devices.iter().position(|device| {
                device.name.eq_ignore_ascii_case(wanted)
                    || device.description.eq_ignore_ascii_case(wanted)
                    || ip.is_some_and(|ip| device.addresses.contains(&ip))
            });
        }
        let outbound = outbound_addresses();
        let has_outbound =
            |device: &Device| outbound.iter().any(|ip| device.addresses.contains(ip));
        devices.iter().position(has_outbound).or_else(|| {
            let usable = |d: &Device| d.up && !d.loopback && !d.addresses.is_empty();
            devices.iter().position(usable)
        })
    }

    /// Local addresses of the default routes. Connecting a UDP socket only
    /// selects a route; nothing is sent.
    fn outbound_addresses() -> Vec<IpAddr> {
        [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")]
            .into_iter()
            .filter_map(|(bind, target)| {
                let socket = UdpSocket::bind(bind).ok()?;
                socket.connect(target).ok()?;
                Some(socket.local_addr().ok()?.ip())
            })
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use etherparse::{IpFragOffset, IpHeaders, IpNumber, Ipv4Header, PacketBuilder, VlanId};

    use super::*;

    const CLIENT: [u8; 4] = [192, 0, 2, 10];
    const SERVER: [u8; 4] = [198, 51, 100, 20];

    fn v6(last: u8) -> [u8; 16] {
        let mut ip = [0; 16];
        ip[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ip[15] = last;
        ip
    }

    fn dns_message(name: &str) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.extend_from_slice(&[0, 0, 1, 0, 1]);
        out
    }

    fn eth_udp(dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(CLIENT, SERVER, 64)
            .udp(50_000, dst_port);
        let mut out = Vec::new();
        builder.write(&mut out, payload).unwrap();
        out
    }

    #[test]
    fn parses_tcp_over_ipv4() {
        let mut data = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(CLIENT, SERVER, 64)
            .tcp(50_000, 443, 1, 1024)
            .write(&mut data, b"hello")
            .unwrap();
        let packet = parse_packet(&data, LinkType::Ethernet).unwrap();
        assert_eq!(packet.protocol, Protocol::Tcp);
        assert_eq!(packet.src_ip, IpAddr::from(CLIENT));
        assert_eq!(packet.dst_ip, IpAddr::from(SERVER));
        assert_eq!((packet.src_port, packet.dst_port), (50_000, 443));
        assert_eq!(packet.len as usize, data.len());
        assert_eq!(packet.dns_query, None);
        assert!(packet.hex_preview.starts_with("45 00 "));
        assert_eq!(packet.hex_preview.split(' ').count(), data.len() - 14);
    }

    #[test]
    fn parses_udp_over_ipv6_and_limits_the_preview() {
        let mut data = Vec::new();
        PacketBuilder::ipv6(v6(1), v6(2), 64)
            .udp(50_000, 4433)
            .write(&mut data, &[7; 300])
            .unwrap();
        let packet = parse_packet(&data, LinkType::RawIp).unwrap();
        assert_eq!(packet.protocol, Protocol::Udp);
        assert_eq!(packet.src_ip, IpAddr::from(v6(1)));
        assert_eq!(packet.hex_preview.split(' ').count(), 64);

        let mut loopback = vec![24, 0, 0, 0];
        loopback.extend_from_slice(&data);
        let packet = parse_packet(&loopback, LinkType::Null).unwrap();
        assert_eq!(packet.dst_port, 4433);
    }

    #[test]
    fn parses_dns_over_udp_and_tcp() {
        let data = eth_udp(53, &dns_message("www.example.com"));
        let packet = parse_packet(&data, LinkType::Ethernet).unwrap();
        assert_eq!(packet.protocol, Protocol::Dns);
        assert_eq!(packet.dns_query.as_deref(), Some("www.example.com"));

        let message = dns_message("mail.example.org");
        let mut segment = (message.len() as u16).to_be_bytes().to_vec();
        segment.extend_from_slice(&message);
        let mut data = Vec::new();
        PacketBuilder::ipv6(v6(1), v6(2), 64)
            .tcp(50_000, 53, 1, 1024)
            .write(&mut data, &segment)
            .unwrap();
        let packet = parse_packet(&data, LinkType::RawIp).unwrap();
        assert_eq!(packet.protocol, Protocol::Dns);
        assert_eq!(packet.transport, Transport::Tcp);
        assert_eq!(packet.dns_query.as_deref(), Some("mail.example.org"));
    }

    #[test]
    fn parses_vlan_tags() {
        let mut data = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .double_vlan(VlanId::try_new(5).unwrap(), VlanId::try_new(6).unwrap())
            .ipv4(CLIENT, SERVER, 64)
            .udp(1, 2)
            .write(&mut data, &[])
            .unwrap();
        let packet = parse_packet(&data, LinkType::Ethernet).unwrap();
        assert_eq!((packet.src_port, packet.dst_port), (1, 2));
    }

    #[test]
    fn handles_fragments() {
        let fragment = |offset: u16| {
            let mut ip = Ipv4Header::new(1_000, 64, IpNumber::UDP, CLIENT, SERVER).unwrap();
            ip.more_fragments = true;
            ip.fragment_offset = IpFragOffset::try_new(offset).unwrap();
            let mut data = Vec::new();
            ip.write(&mut data).unwrap();
            data.extend_from_slice(&[0xc3, 0x50, 0x10, 0x00]);
            data.resize(1_020, 0);
            data
        };
        let first = parse_packet(&fragment(0), LinkType::RawIp).unwrap();
        assert_eq!((first.src_port, first.dst_port), (50_000, 4096));
        // Later fragments carry no ports; their payload must not be read as such.
        assert_eq!(parse_packet(&fragment(100), LinkType::RawIp), None);
        // Referenced so that the builder API stays covered for both header kinds.
        let ip = Ipv4Header::new(0, 1, IpNumber::ICMP, CLIENT, SERVER).unwrap();
        let mut icmp = Vec::new();
        PacketBuilder::ip(IpHeaders::Ipv4(ip, Default::default()))
            .icmpv4_echo_request(1, 1)
            .write(&mut icmp, &[])
            .unwrap();
        assert_eq!(parse_packet(&icmp, LinkType::RawIp), None);
    }

    #[test]
    fn every_truncation_is_safe() {
        let data = eth_udp(53, &dns_message("a-long-host-name.example.com"));
        for len in 0..data.len() {
            let packet = parse_packet(&data[..len], LinkType::Ethernet);
            // Ethernet, IPv4 and both ports are enough to identify the flow.
            assert_eq!(packet.is_some(), len >= 14 + 20 + 4, "length {len}");
            if let Some(packet) = packet {
                assert_eq!(packet.dst_port, 53);
            }
        }
        assert!(
            parse_packet(&data[..data.len() - 5], LinkType::Ethernet)
                .unwrap()
                .dns_query
                .is_none_or(|name| name == "a-long-host-name.example.com")
        );
    }

    #[test]
    fn pseudo_random_input_never_panics() {
        let valid = eth_udp(53, &dns_message("www.example.com"));
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let links = [
            LinkType::Ethernet,
            LinkType::RawIp,
            LinkType::Null,
            LinkType::LinuxSll,
        ];
        for round in 0..20_000 {
            let mut data: Vec<u8> = if round % 2 == 0 {
                (0..next() % 120).map(|_| next() as u8).collect()
            } else {
                valid.clone()
            };
            for _ in 0..next() % 6 {
                if !data.is_empty() {
                    let at = next() as usize % data.len();
                    data[at] = next() as u8;
                }
            }
            for link in links {
                let _ = parse_packet(&data, link);
            }
            let _ = parse_dns_query(&data);
            let _ = tcp_dns_message(&data).and_then(parse_dns_query);
        }
    }

    #[test]
    fn dns_names_are_parsed_safely() {
        let header = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let message = |body: &[u8]| [&header[..], body].concat();

        assert_eq!(parse_dns_query(&message(&[0])).as_deref(), Some("."));
        // A pointer to itself, a label run that leads back to its own start,
        // a forward pointer and a pointer into the header.
        assert_eq!(parse_dns_query(&message(&[0xc0, 12])), None);
        assert_eq!(parse_dns_query(&message(&[1, b'a', 0xc0, 12])), None);
        assert_eq!(parse_dns_query(&message(&[0xc0, 14, 0])), None);
        assert_eq!(parse_dns_query(&message(&[0xc0, 0])), None);
        // Reserved label type, missing terminator, truncated label.
        assert_eq!(parse_dns_query(&message(&[0x80, 1, 0])), None);
        assert_eq!(parse_dns_query(&message(&[1, b'a'])), None);
        assert_eq!(parse_dns_query(&message(&[9, b'a'])), None);
        // Control characters and dots inside a label are escaped.
        assert_eq!(
            parse_dns_query(&message(&[4, 0x1b, b'.', b'x', 0xff, 0])).as_deref(),
            Some("\\027\\.x\\255")
        );
    }

    #[test]
    fn batches_sum_up_and_count_unparsed_packets() {
        let mut batch = PacketBatch::default();
        for name in ["a.example.com", "b.example.com", "a.example.com"] {
            let data = eth_udp(53, &dns_message(name));
            batch.add(parse_packet(&data, LinkType::Ethernet));
        }
        batch.add(None);
        assert_eq!(batch.total_packets, 4);
        let stats = batch.flows.values().next().unwrap();
        assert_eq!((batch.flows.len(), stats.packets), (1, 3));
        assert_eq!(stats.dns_queries, ["a.example.com", "b.example.com"]);
    }

    #[test]
    fn socket_table_contains_a_local_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let entry = read_sockets()
            .unwrap()
            .into_iter()
            .find(|entry| entry.local == address && entry.transport == Transport::Tcp)
            .unwrap();
        assert_eq!(entry.state, "LISTEN");
        assert_eq!(entry.remote, None);
        assert_eq!(entry.pid, Some(std::process::id()));
    }
}
