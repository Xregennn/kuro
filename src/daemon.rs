//! Collection loop, snapshots and the JSONL log.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::Networks;
use tokio::sync::watch;

use crate::capture::{self, CaptureMode, PacketSource, SharedStore};
use crate::config::Config;
use crate::export::rotated_path;
use crate::i18n::{Lang, LocalizedError};
use crate::mapper::{Flow, Mapper, Observation, locked_ports, socket_pids};
use crate::owners::{Owners, Sample};
use crate::packets::PacketStore;
use crate::requests::{Reader, flow_ends, lock};
use crate::rules::{Alert, RuleEngine};

/// Alerts kept for the dashboard.
const MAX_ALERTS: usize = 200;

/// Time covered by the traffic history.
const HISTORY: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

/// Headline numbers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Kpis {
    pub active_processes: u32,
    pub locked_ports: u32,
    pub packets_per_sec: f64,
    #[serde(default)]
    pub bytes_per_sec: f64,
    pub active_alerts: u32,
}

/// State of the running instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub running: bool,
    pub mode: CaptureMode,
    /// Locale key explaining why socket mode is active.
    pub mode_note: Option<String>,
    pub lang: String,
    pub started_at: DateTime<Utc>,
    pub uptime_secs: u64,
    pub kpis: Kpis,
}

/// Everything the dashboard shows at one moment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub status: Status,
    pub flows: Vec<Flow>,
    /// Newest first, at most 200.
    pub alerts: Vec<Alert>,
    /// Traffic of the last minutes, oldest first. Served separately.
    #[serde(skip)]
    pub history: Arc<Vec<TrafficPoint>>,
}

/// Traffic at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct TrafficPoint {
    pub ts: DateTime<Utc>,
    pub packets_per_sec: f64,
    pub bytes_per_sec: f64,
}

/// New log records of one tick.
#[derive(Default)]
struct Changes {
    flows: Vec<Flow>,
    alerts: Vec<Alert>,
}

/// Collects data and evaluates rules, one tick at a time. Blocks on OS calls.
struct Collector {
    lang: Lang,
    source: Option<Box<dyn PacketSource>>,
    mode_note: Option<&'static str>,
    mapper: Mapper,
    owners: Owners,
    store: SharedStore,
    reader: Arc<Reader>,
    history: VecDeque<TrafficPoint>,
    rules: RuleEngine,
    networks: Option<Networks>,
    local_addresses: HashSet<IpAddr>,
    alerts: VecDeque<Alert>,
    started_at: DateTime<Utc>,
    started: Instant,
    last_tick: Instant,
}

impl Collector {
    fn new(config: &Config, lang: Lang) -> Self {
        let memory = usize::try_from(config.capture.packet_memory_mb).unwrap_or(0) * 1024 * 1024;
        let store = Arc::new(Mutex::new(PacketStore::new(memory)));
        // Watch first, so that the owners of the first packets are known.
        let owners = Owners::start();
        let started = capture::start(&config.capture, config.web.port, &store, &owners.waker());
        let (source, mode_note) = match started {
            Ok(source) => (Some(source), None),
            Err(note) => (None, Some(note)),
        };
        let reader = Reader::start(&store, &config.contents);
        let now = Instant::now();
        Self {
            lang,
            source,
            mode_note,
            mapper: Mapper::new(config.capture.retention_secs, config.capture.max_flows),
            owners,
            store,
            reader,
            history: VecDeque::new(),
            rules: RuleEngine::new(&config.rules, lang),
            networks: Networks::new_with_refreshed_list().ok(),
            local_addresses: HashSet::new(),
            alerts: VecDeque::new(),
            started_at: Utc::now(),
            started: now,
            last_tick: now,
        }
    }

    fn is_capturing(&self) -> bool {
        self.source.is_some()
    }

    /// Collects once and returns the new state and what to log.
    fn tick(&mut self) -> Result<(Snapshot, Changes)> {
        if self
            .source
            .as_ref()
            .is_some_and(|source| !source.is_alive())
        {
            self.source = None;
            self.mode_note = Some("mode.note.open_failed");
        }
        // Take the packets first: their sockets are then likely still in the table.
        let batch = self.source.as_mut().map(|source| source.take_batch());
        let elapsed = self.last_tick.elapsed();
        self.last_tick = Instant::now();
        let (interface_packets, interface_bytes) = self.refresh_interfaces();

        let Sample {
            sockets,
            recent,
            processes,
        } = self
            .owners
            .sample()
            .map_err(|e| LocalizedError::new("error.collect_failed", &[("reason", &e)]))?;
        let pids = socket_pids(&sockets);

        let (packets, bytes) = batch
            .as_ref()
            .map_or((interface_packets, interface_bytes), |batch| {
                (batch.total_packets, batch.total_bytes)
            });
        // Right after the start there is no meaningful period to divide by.
        let per_second = |amount: u64| {
            if elapsed >= Duration::from_millis(100) {
                amount as f64 / elapsed.as_secs_f64()
            } else {
                0.0
            }
        };
        let (packets_per_sec, bytes_per_sec) = (per_second(packets), per_second(bytes));

        let now = Utc::now();
        self.history.push_back(TrafficPoint {
            ts: now,
            packets_per_sec,
            bytes_per_sec,
        });
        let oldest = now - HISTORY;
        while self.history.front().is_some_and(|point| point.ts < oldest) {
            self.history.pop_front();
        }
        self.mapper.update(Observation {
            now,
            elapsed,
            sockets: &sockets,
            packets: batch,
            processes: &processes,
            recent: &recent,
            local_addresses: &self.local_addresses,
        });
        let mut alerts = self.rules.evaluate(&self.mapper.rule_candidates(), now);
        for (flow, name) in self.mapper.more_dns_queries() {
            alerts.extend(self.rules.evaluate_dns(flow, name, now));
        }
        let mut flows = self.mapper.flows();
        let exposed = {
            let mut requests = lock(&self.reader.requests);
            requests.match_flows(&mut flows);
            requests.take_exposed()
        };
        for found in exposed {
            // Without the flow the connection is already forgotten.
            let flow = (flows.iter()).find(|flow| flow_ends(flow) == Some(found.ends));
            if let Some(flow) = flow {
                alerts.extend(self.rules.exposed_password(flow, &found.host, now));
            }
        }
        for alert in &alerts {
            self.alerts.push_front(alert.clone());
        }
        self.alerts.truncate(MAX_ALERTS);

        let snapshot = Snapshot {
            status: Status {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                running: true,
                mode: if self.is_capturing() {
                    CaptureMode::Pcap
                } else {
                    CaptureMode::Socket
                },
                mode_note: self.mode_note.map(str::to_owned),
                lang: self.lang.to_string(),
                started_at: self.started_at,
                uptime_secs: self.started.elapsed().as_secs(),
                kpis: Kpis {
                    active_processes: count(pids.len()),
                    locked_ports: count(locked_ports(&sockets).len()),
                    packets_per_sec,
                    bytes_per_sec,
                    active_alerts: self.rules.active_count(now),
                },
            },
            flows,
            alerts: self.alerts.iter().cloned().collect(),
            history: Arc::new(self.history.iter().copied().collect()),
        };
        let changes = Changes {
            flows: self.mapper.take_changed(),
            alerts,
        };
        Ok((snapshot, changes))
    }

    /// Updates the local addresses and returns the packets and bytes since
    /// the last call.
    fn refresh_interfaces(&mut self) -> (u64, u64) {
        self.local_addresses.clear();
        if let Some(source) = &self.source {
            self.local_addresses.extend(source.local_addresses());
        }
        let Some(networks) = &mut self.networks else {
            return (0, 0);
        };
        networks.refresh(true);
        let (mut packets, mut bytes) = (0, 0);
        for data in networks.values() {
            packets += data.packets_received() + data.packets_transmitted();
            bytes += data.received() + data.transmitted();
            self.local_addresses
                .extend(data.ip_networks().iter().map(|network| network.addr));
        }
        (packets, bytes)
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.reader.close();
    }
}

fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Collects once, for `kuro export --source live`.
///
/// With packet capture this waits for `interval` so that there is traffic to
/// report. Blocks.
pub fn collect_once(config: &Config, lang: Lang) -> Result<Snapshot> {
    let mut collector = Collector::new(config, lang);
    if collector.is_capturing() {
        std::thread::sleep(Duration::from_millis(config.daemon.interval_ms.max(1_000)));
    }
    Ok(collector.tick()?.0)
}

/// The running collector. Dropping it stops the loop and flushes the log.
pub struct Daemon {
    store: SharedStore,
    reader: Arc<Reader>,
    snapshots: watch::Receiver<Arc<Snapshot>>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Daemon {
    /// Collects the first snapshot, then keeps collecting on its own thread.
    ///
    /// Blocks until the first snapshot is ready. Later problems do not stop the
    /// loop; `report` receives each one once.
    pub fn start(
        config: &Config,
        lang: Lang,
        report: impl Fn(&LocalizedError) + Send + 'static,
    ) -> Result<Self> {
        let interval = Duration::from_millis(config.daemon.interval_ms);
        let mut collector = Collector::new(config, lang);
        let store = Arc::clone(&collector.store);
        let reader = Arc::clone(&collector.reader);
        let mut log = JsonlLog::new(
            &config.daemon.log_path,
            config.daemon.max_log_mb.saturating_mul(1024 * 1024),
        );
        let (first, changes) = collector.tick()?;
        let mut log_failing = false;
        let mut record = move |changes: &Changes| {
            let result = log.append(changes);
            if let Err(e) = &result
                && !log_failing
            {
                report(&LocalizedError::new(
                    "error.log_failed",
                    &[("path", &log.path.display()), ("reason", e)],
                ));
            }
            // A tick without records says nothing about whether writing works again.
            let wrote = !(changes.flows.is_empty() && changes.alerts.is_empty());
            log_failing = result.is_err() || (log_failing && !wrote);
        };
        record(&changes);

        let (sender, snapshots) = watch::channel(Arc::new(first));
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("kuro-collector".to_owned())
            .spawn(move || {
                let mut next = Instant::now() + interval;
                while let Err(RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(next.saturating_duration_since(Instant::now()))
                {
                    // After a stall, e.g. standby, continue from now.
                    next = (next + interval).max(Instant::now());
                    // A failed read leaves the last snapshot in place.
                    if let Ok((snapshot, changes)) = collector.tick() {
                        record(&changes);
                        sender.send_replace(Arc::new(snapshot));
                    }
                }
            })?;
        Ok(Self {
            store,
            reader,
            snapshots,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The captured packet contents.
    pub fn packets(&self) -> SharedStore {
        Arc::clone(&self.store)
    }

    /// The web requests read from them.
    pub fn reader(&self) -> Arc<Reader> {
        Arc::clone(&self.reader)
    }

    /// Follows the snapshots.
    pub fn subscribe(&self) -> watch::Receiver<Arc<Snapshot>> {
        self.snapshots.clone()
    }

    /// The most recent snapshot.
    pub fn latest(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshots.borrow())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One line of the log.
#[derive(Serialize)]
struct Record<'a, T> {
    #[serde(rename = "type")]
    kind: &'a str,
    ts: DateTime<Utc>,
    data: &'a T,
}

/// Append-only log with a single rotated predecessor.
struct JsonlLog {
    path: PathBuf,
    max_bytes: u64,
    /// The open file and its size; `None` before the first write and after errors.
    file: Option<(BufWriter<File>, u64)>,
}

impl JsonlLog {
    fn new(path: &Path, max_bytes: u64) -> Self {
        Self {
            path: path.to_owned(),
            max_bytes,
            file: None,
        }
    }

    /// Writes and flushes the records of one tick.
    fn append(&mut self, changes: &Changes) -> io::Result<()> {
        let result = self.try_append(changes);
        if result.is_err() {
            // Reopen on the next tick; the problem may be temporary.
            self.file = None;
        }
        result
    }

    fn try_append(&mut self, changes: &Changes) -> io::Result<()> {
        for flow in &changes.flows {
            self.write("flow", flow.last_seen, flow)?;
        }
        for alert in &changes.alerts {
            self.write("alert", alert.ts, alert)?;
        }
        match &mut self.file {
            Some((file, _)) => file.flush(),
            None => Ok(()),
        }
    }

    fn write<T: Serialize>(&mut self, kind: &str, ts: DateTime<Utc>, data: &T) -> io::Result<()> {
        let mut line = serde_json::to_vec(&Record { kind, ts, data })?;
        line.push(b'\n');
        let len = line.len() as u64;

        let (mut file, mut size) = match self.file.take() {
            Some(open) => open,
            None => self.open()?,
        };
        if size > 0 && size + len > self.max_bytes {
            file.flush()?;
            // Windows cannot replace a file that is still open here.
            drop(file);
            fs::rename(&self.path, rotated_path(&self.path))?;
            (file, size) = self.open()?;
        }
        file.write_all(&line)?;
        self.file = Some((file, size + len));
        Ok(())
    }

    fn open(&self) -> io::Result<(BufWriter<File>, u64)> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        let mut size = file.metadata()?.len();
        if size > 0 {
            // Finish a line that was cut off by a crash, so that only it is lost.
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                file.write_all(b"\n")?;
                size += 1;
            }
        }
        Ok((BufWriter::new(file), size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Protocol;
    use crate::export::read_history;

    fn flow(id: &str) -> Flow {
        let now = Utc::now();
        Flow {
            id: id.to_owned(),
            protocol: Protocol::Tcp,
            local_ip: "192.0.2.10".to_owned(),
            local_port: 50_000,
            remote_ip: None,
            remote_port: None,
            state: "LISTEN".to_owned(),
            listening: true,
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

    fn changes(ids: &[&str]) -> Changes {
        Changes {
            flows: ids.iter().map(|id| flow(id)).collect(),
            alerts: Vec::new(),
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kuro-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn log_rotates_and_survives_a_cut_off_line() {
        let dir = temp_dir("log");
        let path = dir.join("nested").join("kuro.jsonl");
        // Room for one record per file.
        let mut log = JsonlLog::new(&path, 600);
        log.append(&changes(&["a", "b"])).unwrap();
        assert!(rotated_path(&path).is_file());
        drop(log);

        let mut text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1);
        text.push_str("{\"type\":\"flow\",\"ts\"");
        fs::write(&path, text).unwrap();
        JsonlLog::new(&path, 1 << 20)
            .append(&changes(&["c"]))
            .unwrap();

        let history = read_history(&path).unwrap();
        let ids: Vec<_> = history.flows.iter().map(|flow| flow.id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
        assert_eq!(history.skipped, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_log_failure_is_reported_once_and_collection_continues() {
        let dir = temp_dir("fail");
        // The log path is a directory, so it cannot be opened as a file.
        fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.capture.mode = crate::config::ModeSetting::Socket;
        config.daemon.log_path = dir.clone();
        config.daemon.interval_ms = 20;
        let (sender, reports) = mpsc::channel();
        let daemon = Daemon::start(&config, Lang::En, move |e| {
            let _ = sender.send(e.clone());
        })
        .unwrap();
        let first = daemon.latest();
        assert_eq!(first.status.mode, CaptureMode::Socket);
        assert_eq!(
            first.status.mode_note.as_deref(),
            Some("mode.note.socket_selected")
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while Arc::ptr_eq(&first, &daemon.latest()) {
            assert!(Instant::now() < deadline, "collection stopped");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(daemon);
        assert_eq!(reports.iter().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
