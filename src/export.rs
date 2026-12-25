//! JSON and CSV export, and reading the JSONL history back.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind};
use std::path::{Path, PathBuf};

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use crate::i18n::LocalizedError;
use crate::mapper::Flow;
use crate::rules::Alert;

const FLOW_COLUMNS: [&str; 20] = [
    "id",
    "protocol",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "state",
    "listening",
    "pid",
    "process",
    "exe_path",
    "service",
    "remote_host",
    "packets",
    "bytes",
    "byte_rate",
    "dns_query",
    "hex_preview",
    "first_seen",
    "last_seen",
];

const ALERT_COLUMNS: [&str; 8] = [
    "id", "ts", "rule", "severity", "message", "flow_id", "pid", "process",
];

/// Flows as CSV with a header row.
pub fn flows_to_csv(flows: &[Flow]) -> Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(FLOW_COLUMNS)?;
    for flow in flows {
        writer.write_record([
            cell(&flow.id),
            flow.protocol.as_str().to_owned(),
            cell(&flow.local_ip),
            flow.local_port.to_string(),
            optional_cell(&flow.remote_ip),
            number(flow.remote_port),
            cell(&flow.state),
            flow.listening.to_string(),
            number(flow.pid),
            optional_cell(&flow.process),
            optional_cell(&flow.exe_path),
            optional_cell(&flow.service),
            optional_cell(&flow.remote_host),
            number(flow.packets),
            number(flow.bytes),
            number(flow.byte_rate),
            optional_cell(&flow.dns_query),
            optional_cell(&flow.hex_preview),
            timestamp(flow.first_seen),
            timestamp(flow.last_seen),
        ])?;
    }
    Ok(writer.into_inner()?)
}

/// Alerts as CSV with a header row.
pub fn alerts_to_csv(alerts: &[Alert]) -> Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(ALERT_COLUMNS)?;
    for alert in alerts {
        writer.write_record([
            cell(&alert.id),
            timestamp(alert.ts),
            cell(&alert.rule),
            alert.severity.as_str().to_owned(),
            cell(&alert.message),
            optional_cell(&alert.flow_id),
            number(alert.pid),
            optional_cell(&alert.process),
        ])?;
    }
    Ok(writer.into_inner()?)
}

/// Flows as a JSON array.
pub fn flows_to_json(flows: &[Flow]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(flows)?)
}

/// Alerts as a JSON array.
pub fn alerts_to_json(alerts: &[Alert]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(alerts)?)
}

/// Keeps a spreadsheet from running text such as a DNS name as a formula.
fn cell(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    }
}

fn optional_cell(text: &Option<String>) -> String {
    text.as_deref().map(cell).unwrap_or_default()
}

fn number(value: Option<impl ToString>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

fn timestamp(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Records read back from the JSONL log, oldest first.
#[derive(Debug, Default)]
pub struct History {
    /// The latest record of each flow.
    pub flows: Vec<Flow>,
    pub alerts: Vec<Alert>,
    /// Lines that could not be read, for example after a power loss.
    pub skipped: usize,
}

#[derive(Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "lowercase")]
enum Record {
    Flow(Flow),
    Alert(Alert),
}

/// Reads the rotated log, if there is one, and then the current log.
pub fn read_history(log_path: &Path) -> Result<History> {
    let mut history = History::default();
    let mut found = false;
    for path in [rotated_path(log_path), log_path.to_owned()] {
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(read_error(&path, &error)),
        };
        found = true;
        for line in BufReader::new(file).split(b'\n') {
            let line = line.map_err(|error| read_error(&path, &error))?;
            if line.trim_ascii().is_empty() {
                continue;
            }
            match serde_json::from_slice(&line) {
                Ok(Record::Flow(flow)) => history.flows.push(flow),
                Ok(Record::Alert(alert)) => history.alerts.push(alert),
                Err(_) => history.skipped += 1,
            }
        }
    }
    if !found {
        let path = log_path.display();
        return Err(LocalizedError::new("error.history_missing", &[("path", &path)]).into());
    }
    let mut seen = HashSet::new();
    history.flows.reverse();
    history.flows.retain(|flow| seen.insert(flow.id.clone()));
    history.flows.reverse();
    Ok(history)
}

fn read_error(path: &Path, error: &io::Error) -> anyhow::Error {
    LocalizedError::new(
        "error.config_read",
        &[("path", &path.display()), ("reason", error)],
    )
    .into()
}

/// Where a full log is moved: `kuro.jsonl` becomes `kuro.1.jsonl`.
pub fn rotated_path(log_path: &Path) -> PathBuf {
    let mut name = log_path.file_stem().unwrap_or_default().to_os_string();
    name.push(".1");
    if let Some(extension) = log_path.extension() {
        name.push(".");
        name.push(extension);
    }
    log_path.with_file_name(name)
}

/// Writes a file, creating missing parent directories.
pub fn write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Protocol;
    use crate::rules::Severity;

    fn flow(id: &str, process: &str) -> Flow {
        let ts = DateTime::from_timestamp_millis(1_700_000_000_123).unwrap();
        Flow {
            id: id.into(),
            protocol: Protocol::Dns,
            local_ip: "192.0.2.1".into(),
            local_port: 50000,
            remote_ip: Some("192.0.2.53".into()),
            remote_port: Some(53),
            state: "OPEN".into(),
            listening: false,
            pid: Some(7),
            process: Some(process.into()),
            exe_path: None,
            service: None,
            remote_host: None,
            requests: None,
            packets: Some(2),
            bytes: Some(150),
            byte_rate: None,
            dns_query: Some("=cmd.example".into()),
            hex_preview: None,
            first_seen: ts,
            last_seen: ts,
        }
    }

    #[test]
    fn csv_quotes_text_and_neutralizes_formulas() {
        let data = flows_to_csv(&[flow("a", "odd, \"name\"\n.exe")]).unwrap();
        let mut reader = csv::Reader::from_reader(&data[..]);
        assert_eq!(reader.headers().unwrap(), &FLOW_COLUMNS[..]);
        let row = reader.records().next().unwrap().unwrap();
        assert_eq!(&row[9], "odd, \"name\"\n.exe");
        assert_eq!(&row[16], "'=cmd.example");
        assert_eq!(&row[15], "", "missing values stay empty");
        assert_eq!(&row[18], "2023-11-14T22:13:20.123Z");
        for text in ["+1", "-1", "@a", "\tx", "\rx"] {
            assert!(cell(text).starts_with('\''));
        }
    }

    #[test]
    fn json_round_trips() {
        let flows = vec![flow("a", "app.exe")];
        let data = flows_to_json(&flows).unwrap();
        assert_eq!(serde_json::from_slice::<Vec<Flow>>(&data).unwrap(), flows);
    }

    #[test]
    fn history_merges_rotated_logs_and_skips_bad_lines() {
        let dir = std::env::temp_dir().join(format!("kuro-history-{}", std::process::id()));
        let log = dir.join("nested").join("kuro.jsonl");
        let line = |kind: &str, data: serde_json::Value| {
            format!(
                "{}\n",
                serde_json::json!({"type": kind, "ts": Utc::now(), "data": data})
            )
        };
        let alert = Alert {
            id: "1".into(),
            ts: Utc::now(),
            rule: "external_ip".into(),
            severity: Severity::Info,
            key: "alert.external_ip".into(),
            params: Default::default(),
            message: "-text".into(),
            flow_id: None,
            pid: None,
            process: None,
        };
        let old = line("flow", serde_json::to_value(flow("a", "old.exe")).unwrap())
            + &line("flow", serde_json::to_value(flow("b", "b.exe")).unwrap());
        let mut new = line("flow", serde_json::to_value(flow("a", "new.exe")).unwrap())
            + &line("alert", serde_json::to_value(&alert).unwrap());
        new.push_str("{\"type\":\"flow\",\"da");
        assert!(read_history(&log).is_err(), "no log yet");
        write_file(&rotated_path(&log), old.as_bytes()).unwrap();
        write_file(&log, new.as_bytes()).unwrap();
        let history = read_history(&log);
        fs::remove_dir_all(&dir).unwrap();
        let history = history.unwrap();
        let names: Vec<_> = history
            .flows
            .iter()
            .map(|f| f.process.as_deref().unwrap())
            .collect();
        assert_eq!(names, ["b.exe", "new.exe"]);
        assert_eq!(history.skipped, 1);
        assert_eq!(history.alerts, [alert]);
        let csv = String::from_utf8(alerts_to_csv(&history.alerts).unwrap()).unwrap();
        assert!(csv.contains(",'-text,"));
    }

    #[test]
    fn rotated_name_keeps_the_extension() {
        assert_eq!(
            rotated_path(Path::new("kuro.jsonl")),
            Path::new("kuro.1.jsonl")
        );
        assert_eq!(rotated_path(Path::new("log")), Path::new("log.1"));
    }
}
