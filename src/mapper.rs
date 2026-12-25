//! Maps sockets and packets to flows and processes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::capture::{
    DNS_PORT, PacketBatch, PacketKey, PacketStats, Protocol, SocketEntry, Transport,
};
use crate::owners::{self, SocketIndex};

/// State of a flow whose socket is gone.
const CLOSED: &str = "CLOSED";

/// One connection, listener or bound socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Flow {
    /// Stable identifier such as `TCP|192.0.2.10:50000|192.0.2.1:443`. The
    /// remote part is `*` for listeners and bound UDP sockets. If several
    /// processes share a socket address, the others get a `#<pid>` suffix.
    pub id: String,
    pub protocol: Protocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    /// `ESTABLISHED`, `LISTEN`, ..., `OPEN` for UDP, `CLOSED` once the socket is gone.
    pub state: String,
    /// Holds a local port: a TCP listener or a bound UDP socket.
    pub listening: bool,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub exe_path: Option<String>,
    /// Windows services in the process, which tell `svchost.exe` processes apart.
    pub service: Option<String>,
    /// Name of the remote computer, learned from DNS, TLS or HTTP traffic.
    pub remote_host: Option<String>,
    /// `None` until a packet of this flow is captured; always in socket mode.
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
    pub byte_rate: Option<f64>,
    pub dns_query: Option<String>,
    pub hex_preview: Option<String>,
    /// Web requests read from this connection.
    #[serde(default)]
    pub requests: Option<u32>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// Name and path of a process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub name: Option<String>,
    pub exe_path: Option<String>,
    pub service: Option<String>,
}

/// Looks up processes, asking the system only about PIDs it has not seen.
pub struct ProcessCache {
    system: Option<System>,
    known: HashMap<u32, ProcessInfo>,
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self {
            system: System::new().ok(),
            known: HashMap::new(),
        }
    }
}

impl ProcessCache {
    /// Makes the cache match the PIDs in use. Dropping the others means that a
    /// recycled PID is looked up again.
    pub fn refresh(&mut self, pids: &HashSet<u32>) {
        self.known.retain(|pid, _| pids.contains(pid));
        let new: Vec<Pid> = pids
            .iter()
            .filter(|pid| !self.known.contains_key(pid))
            .map(|&pid| Pid::from_u32(pid))
            .collect();
        let Some(system) = self.system.as_mut().filter(|_| !new.is_empty()) else {
            return;
        };
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&new),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let mut services = None;
        for pid in new {
            // A process that is already gone is retried on the next tick.
            if let Some(process) = system.process(pid) {
                let name = process.name().to_string_lossy().into_owned();
                let service = name
                    .eq_ignore_ascii_case("svchost.exe")
                    .then(|| services.get_or_insert_with(owners::services))
                    .and_then(|services| services.get(&pid.as_u32()).cloned());
                let info = ProcessInfo {
                    service,
                    name: Some(name).filter(|name| !name.is_empty()),
                    exe_path: process.exe().map(|path| path.display().to_string()),
                };
                self.known.insert(pid.as_u32(), info);
            }
        }
    }

    pub fn known(&self) -> &HashMap<u32, ProcessInfo> {
        &self.known
    }
}

/// Whether a process with this number exists.
pub fn is_running(pid: u32) -> bool {
    let Ok(mut system) = System::new() else {
        return true;
    };
    let pid = Pid::from_u32(pid);
    let kind = ProcessRefreshKind::nothing();
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, kind);
    system.process(pid).is_some()
}

/// Distinct processes that own a socket.
pub fn socket_pids(sockets: &[SocketEntry]) -> HashSet<u32> {
    sockets.iter().filter_map(|socket| socket.pid).collect()
}

/// Distinct (protocol, port) pairs that are listening or bound.
pub fn locked_ports(sockets: &[SocketEntry]) -> BTreeSet<(Transport, u16)> {
    sockets
        .iter()
        .filter(|socket| socket.remote.is_none())
        .map(|socket| (socket.transport, socket.local.port()))
        .collect()
}

/// What one collector tick observed.
pub struct Observation<'a> {
    pub now: DateTime<Utc>,
    /// Time covered by `packets`.
    pub elapsed: Duration,
    pub sockets: &'a [SocketEntry],
    /// `None` in socket mode.
    pub packets: Option<PacketBatch>,
    pub processes: &'a HashMap<u32, ProcessInfo>,
    /// Owners of sockets that were open recently.
    pub recent: &'a SocketIndex,
    /// Addresses of this computer.
    pub local_addresses: &'a HashSet<IpAddr>,
}

struct Entry {
    flow: Flow,
    /// Present in the socket table in the current tick.
    in_table: bool,
    /// Present in the table, or packets seen, in the current tick.
    active: bool,
    /// State when the flow was last reported by `take_changed`.
    reported: Option<String>,
    /// Bytes in the current tick, for the rate.
    tick_bytes: u64,
    /// DNS names of the current tick besides `flow.dns_query`.
    more_queries: Vec<String>,
}

/// Names remembered for remote addresses.
const MAX_HOSTS: usize = 20_000;

/// Keeps the flow table.
pub struct Mapper {
    retention: TimeDelta,
    max_flows: usize,
    entries: HashMap<String, Entry>,
    /// Local sockets of the previous tick, to attribute packets of sockets
    /// that closed before the table was read.
    previous_sockets: SocketIndex,
    /// Names of remote addresses, from DNS answers.
    hosts: HashMap<IpAddr, String>,
}

impl Mapper {
    pub fn new(retention_secs: u64, max_flows: usize) -> Self {
        Self {
            retention: TimeDelta::seconds(retention_secs.min(u64::from(u32::MAX)) as i64),
            max_flows,
            entries: HashMap::new(),
            previous_sockets: SocketIndex::new(),
            hosts: HashMap::new(),
        }
    }

    /// Merges one tick into the flow table.
    pub fn update(&mut self, observation: Observation<'_>) {
        for entry in self.entries.values_mut() {
            entry.in_table = false;
            entry.active = false;
            entry.tick_bytes = 0;
            entry.more_queries.clear();
        }

        let mut index = SocketIndex::new();
        for socket in observation.sockets {
            let pids = index.entry((socket.transport, socket.local)).or_default();
            if let Some(pid) = socket.pid
                && !pids.contains(&pid)
            {
                pids.push(pid);
            }
        }

        self.merge_sockets(&observation);
        match &observation.packets {
            Some(batch) => {
                if self.hosts.len() + batch.hosts.len() > MAX_HOSTS {
                    self.hosts.clear();
                }
                let hosts = batch.hosts.iter().map(|(ip, name)| (*ip, name.clone()));
                self.hosts.extend(hosts);
                for (key, stats) in &batch.flows {
                    self.merge_packets(key, stats, &index, &observation);
                }
            }
            // Socket mode knows nothing about packets, not even old ones.
            None => {
                for Entry { flow, .. } in self.entries.values_mut() {
                    flow.packets = None;
                    flow.bytes = None;
                    flow.byte_rate = None;
                    flow.dns_query = None;
                    flow.hex_preview = None;
                }
            }
        }

        let seconds = observation.elapsed.as_secs_f64();
        for entry in self.entries.values_mut() {
            let flow = &mut entry.flow;
            if flow.bytes.is_some() && seconds > 0.0 {
                flow.byte_rate = Some(entry.tick_bytes as f64 / seconds);
            }
            if flow.remote_host.is_none()
                && let Some(ip) = flow.remote_ip.as_ref().and_then(|ip| ip.parse().ok())
            {
                flow.remote_host = self.hosts.get(&ip).cloned();
            }
            // A UDP conversation stays open as long as its socket does.
            let socket_open = entry.in_table
                || (flow.state == "OPEN"
                    && flow.remote_ip.is_some()
                    && socket_pids_for(&index, Transport::Udp, local_of(flow)).is_some());
            if !socket_open {
                CLOSED.clone_into(&mut flow.state);
            }
        }

        self.expire(observation.now);
        self.previous_sockets = index;
    }

    fn merge_sockets(&mut self, observation: &Observation<'_>) {
        let mut groups: BTreeMap<String, Vec<&SocketEntry>> = BTreeMap::new();
        for socket in observation.sockets {
            let protocol = protocol_of(socket.transport, socket.local, socket.remote);
            let group = groups
                .entry(flow_id(protocol, socket.local, socket.remote))
                .or_default();
            if !group.iter().any(|other| other.pid == socket.pid) {
                group.push(socket);
            }
        }
        for (id, group) in groups {
            // Keep the plain identifier with the process that already has it.
            let current = self.entries.get(&id).and_then(|entry| entry.flow.pid);
            let owner = group
                .iter()
                .map(|socket| socket.pid)
                .find(|pid| pid.is_some() && *pid == current)
                .or_else(|| group.iter().map(|socket| socket.pid).min())
                .flatten();
            for socket in group {
                let id = match socket.pid {
                    Some(pid) if socket.pid != owner => format!("{id}#{pid}"),
                    _ => id.clone(),
                };
                self.merge_socket(id, socket, observation);
            }
        }
    }

    fn merge_socket(&mut self, id: String, socket: &SocketEntry, observation: &Observation<'_>) {
        // Same addresses but another process, or a closed socket that is open
        // again: a new flow that happens to reuse the identifier.
        if self.entries.get(&id).is_some_and(|entry| {
            let other_process = matches!(
                (entry.flow.pid, socket.pid),
                (Some(old), Some(new)) if old != new
            );
            other_process || entry.flow.state == CLOSED
        }) {
            self.entries.remove(&id);
        }
        let entry = self.entries.entry(id).or_insert_with_key(|id| {
            Entry::new(new_flow(
                id.clone(),
                protocol_of(socket.transport, socket.local, socket.remote),
                socket.local,
                socket.remote,
                observation.now,
            ))
        });
        entry.in_table = true;
        entry.active = true;
        entry.flow.last_seen = observation.now;
        entry.flow.listening = socket.remote.is_none();
        entry.flow.state.clone_from(&socket.state);
        entry.flow.set_process(socket.pid, observation.processes);
        if entry.flow.pid.is_none() {
            // The system forgets the owner once a connection is closing.
            let owners = socket_pids_for(observation.recent, socket.transport, socket.local);
            entry
                .flow
                .set_owners(owners.unwrap_or_default(), observation.processes);
        }
    }

    fn merge_packets(
        &mut self,
        key: &PacketKey,
        stats: &PacketStats,
        index: &SocketIndex,
        observation: &Observation<'_>,
    ) {
        let forward = (key.src, key.dst);
        let backward = (key.dst, key.src);
        let is_local = |address: SocketAddr| {
            address.ip().is_loopback() || observation.local_addresses.contains(&address.ip())
        };
        let id = |(local, remote): (SocketAddr, SocketAddr)| {
            flow_id(stats.protocol, local, Some(remote))
        };

        let directions = match (is_local(key.src), is_local(key.dst)) {
            // Both ends are on this computer and can have a flow each; the
            // packet passes through both sockets.
            (true, true) => {
                let known: Vec<_> = [forward, backward]
                    .into_iter()
                    .filter(|&direction| self.entries.contains_key(&id(direction)))
                    .collect();
                if !known.is_empty() {
                    known
                } else if key.src.port() >= key.dst.port() {
                    vec![forward]
                } else {
                    vec![backward]
                }
            }
            (true, false) => vec![forward],
            (false, true) => vec![backward],
            (false, false) if is_group(key.dst.ip()) => vec![backward],
            (false, false) if is_external(key.src.ip()) && !is_external(key.dst.ip()) => {
                vec![backward]
            }
            (false, false) => vec![forward],
        };

        for (local, remote) in directions {
            let owners = socket_pids_for(index, key.transport, local);
            let entry = self
                .entries
                .entry(id((local, remote)))
                .or_insert_with_key(|id| {
                    Entry::new(new_flow(
                        id.clone(),
                        stats.protocol,
                        local,
                        Some(remote),
                        stats.first_ts.min(observation.now),
                    ))
                });
            entry.active = true;
            entry.tick_bytes += stats.bytes;
            let flow = &mut entry.flow;
            *flow.packets.get_or_insert(0) += stats.packets;
            *flow.bytes.get_or_insert(0) += stats.bytes;
            flow.last_seen = flow.last_seen.max(stats.last_ts.min(observation.now));
            flow.hex_preview = Some(stats.hex_preview.clone());
            // The client names the server, so only its own packets count.
            if key.src == local && stats.host.is_some() {
                flow.remote_host.clone_from(&stats.host);
            }
            if let Some((last, others)) = stats.dns_queries.split_last() {
                flow.dns_query = Some(last.clone());
                entry.more_queries.extend_from_slice(others);
            }
            if !entry.in_table {
                // The table has no row for UDP conversations or for TCP
                // connections that were already closed when it was read.
                if key.transport == Transport::Udp && owners.is_some() {
                    "OPEN".clone_into(&mut flow.state);
                }
                let owners = owners
                    .or_else(|| socket_pids_for(&self.previous_sockets, key.transport, local))
                    .or_else(|| socket_pids_for(observation.recent, key.transport, local));
                flow.set_owners(owners.unwrap_or_default(), observation.processes);
            }
        }
    }

    /// Drops flows past their retention time, then the oldest beyond the limit.
    fn expire(&mut self, now: DateTime<Utc>) {
        let retention = self.retention;
        self.entries
            .retain(|_, entry| entry.active || now - entry.flow.last_seen <= retention);
        let excess = self.entries.len().saturating_sub(self.max_flows);
        if excess == 0 {
            return;
        }
        // Among live sockets, prefer the flows already reported so that the
        // selection is stable from tick to tick.
        let mut order: Vec<_> = self
            .entries
            .iter()
            .map(|(id, entry)| {
                let known = entry.in_table && entry.reported.is_some();
                (entry.in_table, known, entry.flow.last_seen, id.clone())
            })
            .collect();
        order.sort_unstable();
        for (.., id) in order.into_iter().take(excess) {
            self.entries.remove(&id);
        }
    }

    /// All flows, most recently seen first.
    pub fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<Flow> = self.entries.values().map(|e| e.flow.clone()).collect();
        flows.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.id.cmp(&b.id)));
        flows
    }

    /// Flows of the current tick that rules should see, in a stable order.
    ///
    /// Connection attempts are left out until they succeed, and so are
    /// leftovers whose process was never known.
    pub fn rule_candidates(&self) -> Vec<Flow> {
        let mut flows: Vec<Flow> = self
            .entries
            .values()
            .filter(|entry| entry.active)
            .map(|entry| &entry.flow)
            .filter(|flow| {
                flow.state != "SYN_SENT" && (flow.state != "TIME_WAIT" || flow.pid.is_some())
            })
            .cloned()
            .collect();
        flows.sort_by(|a, b| a.id.cmp(&b.id));
        flows
    }

    /// DNS names of the current tick besides each flow's `dns_query`.
    pub fn more_dns_queries(&self) -> impl Iterator<Item = (&Flow, &str)> {
        self.entries.values().flat_map(|entry| {
            let names = entry.more_queries.iter();
            names.map(|name| (&entry.flow, name.as_str()))
        })
    }

    /// Flows that are new or changed state since the last call.
    pub fn take_changed(&mut self) -> Vec<Flow> {
        let mut changed: Vec<Flow> = self
            .entries
            .values_mut()
            .filter(|entry| entry.reported.as_deref() != Some(entry.flow.state.as_str()))
            .map(|entry| {
                entry.reported = Some(entry.flow.state.clone());
                entry.flow.clone()
            })
            .collect();
        changed.sort_by(|a, b| a.id.cmp(&b.id));
        changed
    }
}

impl Entry {
    fn new(flow: Flow) -> Self {
        Self {
            flow,
            in_table: false,
            active: true,
            reported: None,
            tick_bytes: 0,
            more_queries: Vec::new(),
        }
    }
}

impl Flow {
    /// Sets the owner. A socket without one, as in TIME_WAIT, keeps the last known.
    fn set_process(&mut self, pid: Option<u32>, processes: &HashMap<u32, ProcessInfo>) {
        let Some(pid) = pid else { return };
        if self.pid != Some(pid) {
            self.process = None;
            self.exe_path = None;
            self.service = None;
        }
        self.pid = Some(pid);
        if let Some(info) = processes.get(&pid) {
            self.process.clone_from(&info.name);
            self.exe_path.clone_from(&info.exe_path);
            self.service.clone_from(&info.service);
        }
    }

    /// Sets the owner of a socket that several processes may share. Which of
    /// them a packet belongs to is then unknown, so all are named.
    fn set_owners(&mut self, pids: &[u32], processes: &HashMap<u32, ProcessInfo>) {
        if let &[pid] = pids {
            self.set_process(Some(pid), processes);
        } else if self.pid.is_none() {
            let names: BTreeSet<&str> = (pids.iter())
                .filter_map(|pid| processes.get(pid)?.name.as_deref())
                .collect();
            if !names.is_empty() {
                self.process = Some(names.into_iter().collect::<Vec<_>>().join(", "));
            }
        }
    }
}

fn new_flow(
    id: String,
    protocol: Protocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    now: DateTime<Utc>,
) -> Flow {
    Flow {
        id,
        protocol,
        local_ip: local.ip().to_string(),
        local_port: local.port(),
        remote_ip: remote.map(|remote| remote.ip().to_string()),
        remote_port: remote.map(|remote| remote.port()),
        state: CLOSED.to_owned(),
        listening: false,
        pid: None,
        process: None,
        exe_path: None,
        service: None,
        remote_host: None,
        requests: None,
        packets: None,
        bytes: None,
        byte_rate: None,
        dns_query: None,
        hex_preview: None,
        first_seen: now,
        last_seen: now,
    }
}

fn local_of(flow: &Flow) -> SocketAddr {
    let ip = flow
        .local_ip
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(ip, flow.local_port)
}

/// DNS is a connection with port 53 at either end. A socket that is merely
/// bound to the port keeps its transport protocol.
fn protocol_of(transport: Transport, local: SocketAddr, remote: Option<SocketAddr>) -> Protocol {
    match (transport, remote) {
        (_, Some(remote)) if remote.port() == DNS_PORT || local.port() == DNS_PORT => Protocol::Dns,
        (Transport::Tcp, _) => Protocol::Tcp,
        (Transport::Udp, _) => Protocol::Udp,
    }
}

fn flow_id(protocol: Protocol, local: SocketAddr, remote: Option<SocketAddr>) -> String {
    match remote {
        Some(remote) => format!("{}|{local}|{remote}", protocol.as_str()),
        None => format!("{}|{local}|*", protocol.as_str()),
    }
}

/// Processes that hold the socket a local address belongs to: one bound to
/// exactly that address, otherwise one bound to the wildcard address.
fn socket_pids_for(index: &SocketIndex, transport: Transport, local: SocketAddr) -> Option<&[u32]> {
    let v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    // An IPv6 wildcard socket can also receive IPv4.
    let v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    [local.ip(), if local.is_ipv4() { v4 } else { v6 }, v6]
        .into_iter()
        .find_map(|ip| index.get(&(transport, SocketAddr::new(ip, local.port()))))
        .map(Vec::as_slice)
}

/// Multicast or limited broadcast.
fn is_group(ip: IpAddr) -> bool {
    ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// Whether an address is on the public internet: not private, loopback,
/// link-local, shared (CGNAT), multicast, documentation or otherwise reserved.
pub fn is_external(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                // Multicast, reserved and broadcast.
                || a >= 224)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            // NAT64 addresses stand for the IPv4 address they embed.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [.., a, b, c, d] = ip.octets();
                return is_external(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
            }
            // Global unicast is 2000::/3; documentation is carved out of it.
            segments[0] & 0xe000 == 0x2000
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && !(segments[0] == 0x3fff && segments[1] < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "192.0.2.10:50000";
    const REMOTE: &str = "198.51.100.20:443";

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn socket(
        transport: Transport,
        local: &str,
        remote: Option<&str>,
        state: &str,
        pid: Option<u32>,
    ) -> SocketEntry {
        SocketEntry {
            transport,
            local: addr(local),
            remote: remote.map(addr),
            state: state.to_owned(),
            pid,
        }
    }

    fn packets(
        (src, dst): (&str, &str),
        (transport, protocol): (Transport, Protocol),
        count: u64,
        bytes: u64,
        queries: &[&str],
    ) -> (PacketKey, PacketStats) {
        let key = PacketKey {
            transport,
            src: addr(src),
            dst: addr(dst),
        };
        let stats = PacketStats {
            protocol,
            packets: count,
            bytes,
            first_ts: Utc::now(),
            last_ts: Utc::now(),
            dns_queries: queries.iter().map(|&name| name.to_owned()).collect(),
            hex_preview: "45 00".to_owned(),
            host: None,
        };
        (key, stats)
    }

    fn tick(
        mapper: &mut Mapper,
        now: DateTime<Utc>,
        sockets: &[SocketEntry],
        packets: Option<Vec<(PacketKey, PacketStats)>>,
    ) {
        let processes = [(7, "app.exe"), (8, "other.exe")]
            .map(|(pid, name)| {
                let info = ProcessInfo {
                    name: Some(name.to_owned()),
                    exe_path: Some(format!("/opt/{name}")),
                    service: None,
                };
                (pid, info)
            })
            .into();
        mapper.update(Observation {
            now,
            elapsed: Duration::from_secs(2),
            sockets,
            packets: packets.map(|flows| PacketBatch {
                total_packets: 0,
                flows: flows.into_iter().collect(),
                ..PacketBatch::default()
            }),
            processes: &processes,
            recent: &SocketIndex::new(),
            local_addresses: &[addr(LOCAL).ip()].into(),
        });
    }

    fn find(mapper: &Mapper, id: &str) -> Flow {
        let flows = mapper.flows();
        flows.into_iter().find(|flow| flow.id == id).unwrap()
    }

    #[test]
    fn maps_sockets_to_processes() {
        let mut mapper = Mapper::new(60, 100);
        let waiting = "192.0.2.10:50001";
        let sockets = [
            socket(Transport::Tcp, LOCAL, Some(REMOTE), "ESTABLISHED", Some(7)),
            socket(Transport::Tcp, "0.0.0.0:80", None, "LISTEN", Some(8)),
            socket(Transport::Tcp, "[::]:80", None, "LISTEN", Some(8)),
            socket(Transport::Udp, "0.0.0.0:80", None, "OPEN", Some(9)),
            socket(Transport::Tcp, waiting, Some(REMOTE), "TIME_WAIT", None),
        ];
        tick(&mut mapper, Utc::now(), &sockets, None);

        assert_eq!(socket_pids(&sockets), [7, 8, 9].into());
        assert_eq!(
            locked_ports(&sockets),
            [(Transport::Tcp, 80), (Transport::Udp, 80)].into()
        );
        assert_eq!(mapper.flows().len(), 5);

        let connection = find(&mapper, &format!("TCP|{LOCAL}|{REMOTE}"));
        assert_eq!(connection.process.as_deref(), Some("app.exe"));
        assert_eq!(connection.exe_path.as_deref(), Some("/opt/app.exe"));
        assert_eq!(connection.remote_port, Some(443));
        assert!(!connection.listening);
        // Socket mode must not make up traffic numbers.
        assert_eq!(
            (connection.packets, connection.bytes, connection.byte_rate),
            (None, None, None)
        );
        let listener = find(&mapper, "TCP|[::]:80|*");
        assert!(listener.listening && listener.remote_ip.is_none());
        let unknown = find(&mapper, "UDP|0.0.0.0:80|*");
        assert_eq!((unknown.pid, unknown.process), (Some(9), None));
        let time_wait = find(&mapper, &format!("TCP|{waiting}|{REMOTE}"));
        assert_eq!((time_wait.pid, time_wait.process), (None, None));
        // Rules skip the ownerless leftover.
        assert_eq!(mapper.rule_candidates().len(), 4);
    }

    #[test]
    fn both_packet_directions_form_one_flow() {
        let mut mapper = Mapper::new(60, 100);
        let now = Utc::now();
        let tcp = (Transport::Tcp, Protocol::Tcp);
        let sockets = [socket(
            Transport::Tcp,
            LOCAL,
            Some(REMOTE),
            "ESTABLISHED",
            Some(7),
        )];
        let batch = vec![
            packets((LOCAL, REMOTE), tcp, 2, 200, &[]),
            packets((REMOTE, LOCAL), tcp, 3, 4_000, &[]),
        ];
        tick(&mut mapper, now, &sockets, Some(batch));
        let flows = mapper.flows();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].state, "ESTABLISHED");
        assert_eq!((flows[0].packets, flows[0].bytes), (Some(5), Some(4_200)));
        assert_eq!(flows[0].byte_rate, Some(2_100.0));

        // A quiet tick keeps the totals; falling back to socket mode clears them.
        tick(&mut mapper, now, &sockets, Some(Vec::new()));
        assert_eq!(mapper.flows()[0].byte_rate, Some(0.0));
        assert_eq!(mapper.flows()[0].bytes, Some(4_200));
        tick(&mut mapper, now, &sockets, None);
        assert_eq!(mapper.flows()[0].bytes, None);
    }

    #[test]
    fn udp_packets_match_wildcard_sockets() {
        let mut mapper = Mapper::new(60, 100);
        let now = Utc::now();
        let sockets = [
            socket(Transport::Udp, "[::]:50000", None, "OPEN", Some(7)),
            socket(Transport::Udp, "0.0.0.0:5353", None, "OPEN", Some(7)),
            socket(Transport::Udp, "0.0.0.0:5353", None, "OPEN", Some(8)),
        ];
        let resolver = "198.51.100.53:53";
        let multicast = ("192.0.2.99:5353", "224.0.0.251:5353");
        let names = ["a.example.com", "b.example.com"];
        let batch = vec![
            packets(
                (LOCAL, resolver),
                (Transport::Udp, Protocol::Dns),
                2,
                80,
                &names,
            ),
            packets(multicast, (Transport::Udp, Protocol::Udp), 1, 80, &[]),
        ];
        tick(&mut mapper, now, &sockets, Some(batch));

        let id = format!("DNS|{LOCAL}|{resolver}");
        let dns = find(&mapper, &id);
        assert_eq!((dns.pid, dns.state.as_str()), (Some(7), "OPEN"));
        assert_eq!(dns.dns_query.as_deref(), Some("b.example.com"));
        // Rules see the other name as well.
        let more: Vec<_> = mapper.more_dns_queries().map(|(_, name)| name).collect();
        assert_eq!(more, ["a.example.com"]);
        // Two processes share the port, so the owner is unknown.
        let shared = find(&mapper, "UDP|224.0.0.251:5353|192.0.2.99:5353");
        assert_eq!(shared.pid, None);
        // Both sockets are listed under their own identifier.
        assert_eq!(find(&mapper, "UDP|0.0.0.0:5353|*").pid, Some(7));
        assert_eq!(find(&mapper, "UDP|0.0.0.0:5353|*#8").pid, Some(8));

        // Once the socket is gone the conversation is closed.
        tick(&mut mapper, now, &[], Some(Vec::new()));
        assert_eq!(find(&mapper, &id).state, "CLOSED");
        assert!(mapper.rule_candidates().is_empty());
    }

    #[test]
    fn reports_only_new_flows_and_state_changes() {
        let mut mapper = Mapper::new(60, 100);
        let start = Utc::now();
        let row = |state, pid| [socket(Transport::Tcp, LOCAL, Some(REMOTE), state, pid)];
        tick(&mut mapper, start, &row("ESTABLISHED", Some(7)), None);
        assert_eq!(mapper.take_changed().len(), 1);
        tick(&mut mapper, start, &row("ESTABLISHED", Some(7)), None);
        assert_eq!(mapper.take_changed().len(), 0);

        tick(&mut mapper, start, &row("TIME_WAIT", None), None);
        let changed = mapper.take_changed();
        assert_eq!(changed[0].state, "TIME_WAIT");
        assert_eq!(changed[0].process.as_deref(), Some("app.exe"));

        tick(&mut mapper, start, &[], None);
        assert_eq!(mapper.take_changed()[0].state, "CLOSED");
        // Still listed during the retention time, then dropped.
        tick(&mut mapper, start + TimeDelta::seconds(60), &[], None);
        assert_eq!(mapper.flows().len(), 1);
        tick(&mut mapper, start + TimeDelta::seconds(61), &[], None);
        assert!(mapper.flows().is_empty());
    }

    #[test]
    fn a_reused_address_starts_a_new_flow() {
        let mut mapper = Mapper::new(60, 100);
        let start = Utc::now();
        let listener = |pid| {
            [socket(
                Transport::Tcp,
                "0.0.0.0:80",
                None,
                "LISTEN",
                Some(pid),
            )]
        };
        tick(&mut mapper, start, &listener(7), None);
        mapper.take_changed();
        let later = start + TimeDelta::seconds(5);
        tick(&mut mapper, later, &listener(8), None);
        let changed = mapper.take_changed();
        assert_eq!(changed.len(), 1);
        assert_eq!((changed[0].pid, changed[0].first_seen), (Some(8), later));
    }

    #[test]
    fn the_flow_limit_is_stable() {
        let mut mapper = Mapper::new(60, 3);
        let now = Utc::now();
        let sockets = [80, 81, 82, 83, 84].map(|port| {
            let local = format!("0.0.0.0:{port}");
            socket(Transport::Tcp, &local, None, "LISTEN", Some(7))
        });
        tick(&mut mapper, now, &sockets, None);
        assert_eq!(mapper.take_changed().len(), 3);
        tick(&mut mapper, now, &sockets, None);
        assert_eq!(mapper.flows().len(), 3);
        assert!(mapper.take_changed().is_empty());
    }

    #[test]
    fn classifies_external_addresses() {
        let external = "1.1.1.1 2606:4700::1111 ::ffff:8.8.8.8 64:ff9b::808:808";
        for ip in external.split(' ') {
            assert!(is_external(ip.parse().unwrap()), "{ip}");
        }
        let internal = "0.0.0.0 10.1.2.3 172.16.0.1 192.168.1.1 127.0.0.1 169.254.1.1 \
            100.64.0.1 224.0.0.251 255.255.255.255 192.0.2.1 198.51.100.1 203.0.113.1 :: ::1 \
            fe80::1 fd00::1 ff02::fb 2001:db8::1 ::ffff:192.168.1.1";
        for ip in internal.split_whitespace() {
            assert!(!is_external(ip.parse().unwrap()), "{ip}");
        }
    }
}
