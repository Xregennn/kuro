//! Packet parsing, packet capture and the socket table fallback.
//!
//! Parsing is always compiled and tested. Only the live capture backend needs
//! the `pcap` feature; without it, or without Npcap at run time, the collector
//! reads the operating system's connection table instead.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use etherparse::{Ipv6ExtensionSlice, LaxNetSlice, LaxSlicedPacket, TransportSlice, ip_number};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use serde::{Deserialize, Serialize};

use crate::config::{CaptureConfig, ModeSetting};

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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

fn be16(data: &[u8], at: usize) -> Option<u16> {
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

    let is_dns = src_port == DNS_PORT || dst_port == DNS_PORT;
    let dns_query = match &sliced.transport {
        _ if !is_dns => None,
        Some(TransportSlice::Udp(udp)) => parse_dns_query(udp.payload()),
        Some(TransportSlice::Tcp(tcp)) => parse_tcp_dns_query(tcp.payload()),
        // A snapped or fragmented datagram: skip the 8-byte header by hand.
        _ if transport == Transport::Udp => payload.payload.get(8..).and_then(parse_dns_query),
        _ => None,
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
        dns_query,
        hex_preview: hex_preview(ip),
        transport,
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
fn parse_tcp_dns_query(segment: &[u8]) -> Option<String> {
    let len = usize::from(be16(segment, 0)?);
    let message = &segment[2..];
    // Later segments of a long answer have no prefix; a mismatch skips them.
    if len < 12 || len < message.len() {
        return None;
    }
    parse_dns_query(message)
}

/// The name in the first question of a DNS message.
///
/// Bytes that are not printable ASCII are escaped as `\ddd`. Truncated names,
/// overlong names and compression loops yield `None`.
fn parse_dns_query(message: &[u8]) -> Option<String> {
    const HEADER_LEN: usize = 12;
    const MAX_NAME_LEN: usize = 255;

    let flags = be16(message, 2)?;
    let opcode = (flags >> 11) & 0xf;
    let questions = be16(message, 4)?;
    if opcode != 0 || questions != 1 {
        return None;
    }

    let mut name = String::new();
    let mut wire_len = 1;
    let mut at = HEADER_LEN;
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
                at = target;
            }
            _ => return None,
        }
    }
    if name.is_empty() {
        name.push('.');
    }
    Some(name)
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
}

/// Everything captured since the previous tick.
#[derive(Debug, Default)]
pub struct PacketBatch {
    /// All packets seen, including those that are not TCP or UDP.
    pub total_packets: u64,
    pub flows: HashMap<PacketKey, PacketStats>,
}

#[cfg_attr(not(feature = "pcap"), allow(dead_code))]
impl PacketBatch {
    /// Counts a packet. The number of distinct flows is bounded; beyond the
    /// limit only the total still grows.
    pub fn add(&mut self, packet: Option<Packet>) {
        self.total_packets += 1;
        let Some(packet) = packet else { return };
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
        });
        stats.packets += 1;
        stats.bytes += u64::from(packet.len);
        stats.last_ts = stats.last_ts.max(packet.ts);
        stats.hex_preview = packet.hex_preview;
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

/// Starts packet capture as configured.
///
/// On failure returns the locale key that explains why socket mode is used.
pub fn start(config: &CaptureConfig) -> Result<Box<dyn PacketSource>, &'static str> {
    if config.mode == ModeSetting::Socket {
        return Err("mode.note.socket_selected");
    }
    #[cfg(feature = "pcap")]
    return live::start(config);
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

#[cfg(feature = "pcap")]
mod live {
    //! Live capture through libpcap or Npcap.

    use std::net::{IpAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread::JoinHandle;

    use chrono::{DateTime, Utc};
    use pcap::{Active, Capture, Device, PacketHeader};

    use super::{LinkType, PacketBatch, PacketSource, parse_packet};
    use crate::config::CaptureConfig;

    /// How long a read waits, and so how long stopping can take.
    const READ_TIMEOUT_MS: i32 = 200;

    const OPEN_FAILED: &str = "mode.note.open_failed";

    #[derive(Default)]
    struct Shared {
        batch: Mutex<PacketBatch>,
        stop: AtomicBool,
    }

    struct LiveCapture {
        shared: Arc<Shared>,
        thread: Option<JoinHandle<()>>,
        addresses: Vec<IpAddr>,
    }

    impl PacketSource for LiveCapture {
        fn take_batch(&mut self) -> PacketBatch {
            let mut batch = self
                .shared
                .batch
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *batch)
        }

        fn is_alive(&self) -> bool {
            self.thread
                .as_ref()
                .is_some_and(|thread| !thread.is_finished())
        }

        fn local_addresses(&self) -> &[IpAddr] {
            &self.addresses
        }
    }

    impl Drop for LiveCapture {
        fn drop(&mut self) {
            self.shared.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    pub fn start(config: &CaptureConfig) -> Result<Box<dyn PacketSource>, &'static str> {
        #[cfg(windows)]
        if !npcap::load() {
            return Err("mode.note.npcap_missing");
        }

        let devices = Device::list().map_err(|_| OPEN_FAILED)?;
        let device = select_device(devices, &config.interface).ok_or(OPEN_FAILED)?;
        let addresses = device.addresses.iter().map(|a| a.addr).collect();
        let capture = Capture::from_device(device)
            .map_err(|_| OPEN_FAILED)?
            .promisc(config.promiscuous)
            .snaplen(i32::try_from(config.snaplen).unwrap_or(i32::MAX))
            .timeout(READ_TIMEOUT_MS)
            .open()
            .map_err(|_| OPEN_FAILED)?;
        let link = LinkType::from_datalink(capture.get_datalink().0).ok_or(OPEN_FAILED)?;

        let shared = Arc::new(Shared::default());
        let thread = std::thread::Builder::new()
            .name("kuro-capture".to_owned())
            .spawn({
                let shared = Arc::clone(&shared);
                move || run(capture, link, &shared)
            })
            .map_err(|_| OPEN_FAILED)?;
        Ok(Box::new(LiveCapture {
            shared,
            thread: Some(thread),
            addresses,
        }))
    }

    /// Reads until told to stop or until the interface fails.
    fn run(mut capture: Capture<Active>, link: LinkType, shared: &Shared) {
        while !shared.stop.load(Ordering::Relaxed) {
            match capture.next_packet() {
                Ok(raw) => {
                    let mut packet = parse_packet(raw.data, link);
                    if let Some(packet) = &mut packet {
                        packet.len = raw.header.len;
                        packet.ts = timestamp(raw.header);
                    }
                    shared
                        .batch
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .add(packet);
                }
                Err(pcap::Error::TimeoutExpired) => {}
                Err(_) => return,
            }
        }
    }

    // The field widths of `timeval` differ between platforms.
    #[allow(clippy::unnecessary_cast)]
    fn timestamp(header: &PacketHeader) -> DateTime<Utc> {
        let ts = header.ts;
        let nanos = u32::try_from(ts.tv_usec).unwrap_or(0).saturating_mul(1_000);
        DateTime::from_timestamp(ts.tv_sec as i64, nanos).unwrap_or_else(Utc::now)
    }

    fn select_device(devices: Vec<Device>, wanted: &str) -> Option<Device> {
        let has_address =
            |device: &Device, ip: IpAddr| device.addresses.iter().any(|a| a.addr == ip);
        if !wanted.is_empty() {
            let ip: Option<IpAddr> = wanted.parse().ok();
            return devices.into_iter().find(|device| {
                device.name.eq_ignore_ascii_case(wanted)
                    || device
                        .desc
                        .as_deref()
                        .is_some_and(|desc| desc.eq_ignore_ascii_case(wanted))
                    || ip.is_some_and(|ip| has_address(device, ip))
            });
        }
        let outbound = outbound_addresses();
        let position = devices
            .iter()
            .position(|device| outbound.iter().any(|&ip| has_address(device, ip)))
            .or_else(|| {
                devices.iter().position(|device| {
                    device.flags.is_up()
                        && !device.flags.is_loopback()
                        && !device.addresses.is_empty()
                })
            })?;
        devices.into_iter().nth(position)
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

    #[cfg(windows)]
    mod npcap {
        //! `wpcap.dll` is delay-loaded, so it must be in memory before the
        //! first pcap call. Only the system directory is searched.

        use std::ffi::{OsString, c_void};
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use std::path::PathBuf;

        const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x100;
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;

        // The `pcap` crate pulls in windows-sys 0.36, whose import library
        // offers these functions from vertdll.dll. That DLL only works inside
        // enclaves, so the standard library would crash when a thread waits.
        // Importing them here makes the linker choose the right DLL.
        #[link(name = "api-ms-win-core-synch-l1-2-0", kind = "raw-dylib")]
        unsafe extern "system" {
            fn WaitOnAddress(
                address: *const c_void,
                compare: *const c_void,
                size: usize,
                milliseconds: u32,
            ) -> i32;
            fn WakeByAddressAll(address: *const c_void);
            fn WakeByAddressSingle(address: *const c_void);
        }

        #[used]
        static WAIT: unsafe extern "system" fn(*const c_void, *const c_void, usize, u32) -> i32 =
            WaitOnAddress;
        #[used]
        static WAKE: [unsafe extern "system" fn(*const c_void); 2] =
            [WakeByAddressAll, WakeByAddressSingle];

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
            fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        }

        fn system_directory() -> Option<PathBuf> {
            let mut buffer = [0u16; 1024];
            // SAFETY: the pointer and length describe a writable buffer.
            let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
            let path = buffer.get(..len as usize).filter(|path| !path.is_empty())?;
            Some(OsString::from_wide(path).into())
        }

        /// Loads the Npcap library, or reports that it is not installed.
        pub fn load() -> bool {
            let Some(system) = system_directory() else {
                return false;
            };
            // Npcap installs to its own directory; the second path is its
            // WinPcap-compatible mode.
            [system.join("Npcap"), system]
                .iter()
                .map(|dir| dir.join("wpcap.dll"))
                .filter(|dll| dll.is_file())
                .any(|dll| {
                    let name: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
                    // SAFETY: `name` is an absolute, NUL-terminated path. The
                    // module stays loaded, so later delay-load lookups by base
                    // name resolve to it.
                    let module = unsafe {
                        LoadLibraryExW(
                            name.as_ptr(),
                            std::ptr::null_mut(),
                            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                        )
                    };
                    !module.is_null()
                })
        }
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
            let _ = parse_tcp_dns_query(&data);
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
