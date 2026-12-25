//! Rule evaluation and alerts.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{Cidr, RulesConfig};
use crate::i18n::{self, Lang};
use crate::mapper::{Flow, is_external};

/// Subjects remembered for deduplication. The oldest is dropped beyond this.
const MAX_SUBJECTS: usize = 10_000;

const UNKNOWN_PROCESS: &str = "alert.unknown_process";
const LONG_NAME: &str = "alert.reason.long_name";
const LONG_LABEL: &str = "alert.reason.long_label";
const HIGH_ENTROPY: &str = "alert.reason.high_entropy";

/// Importance of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    /// The name used in exports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

/// One rule match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub ts: DateTime<Utc>,
    /// `external_ip`, `high_byte_rate`, `watched_ports` or `dns_anomaly`.
    pub rule: String,
    pub severity: Severity,
    /// Locale key of the message template.
    pub key: String,
    /// Placeholder values; a value starting with `alert.` is itself a locale key.
    pub params: BTreeMap<String, String>,
    /// The message in the server language.
    pub message: String,
    pub flow_id: Option<String>,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

/// Evaluates the configured rules and remembers what it already reported.
pub struct RuleEngine {
    cfg: RulesConfig,
    lang: Lang,
    allow: Vec<Cidr>,
    cooldown: TimeDelta,
    /// When each (rule, subject) last raised an alert.
    raised: HashMap<(&'static str, String), DateTime<Utc>>,
    sequence: u64,
}

impl RuleEngine {
    /// Creates an engine for a validated configuration.
    pub fn new(cfg: &RulesConfig, lang: Lang) -> Self {
        let cooldown = i64::try_from(cfg.cooldown_secs.max(1))
            .ok()
            .and_then(TimeDelta::try_seconds)
            .unwrap_or(TimeDelta::MAX);
        Self {
            cfg: cfg.clone(),
            lang,
            allow: (cfg.external_ip.allow_cidrs.iter())
                .filter_map(|cidr| cidr.parse().ok())
                .collect(),
            cooldown,
            raised: HashMap::new(),
            sequence: 0,
        }
    }

    /// Returns new alerts. A subject stays quiet until its cooldown has passed.
    pub fn evaluate(&mut self, flows: &[Flow], now: DateTime<Utc>) -> Vec<Alert> {
        let cooldown = self.cooldown;
        self.raised.retain(|_, at| now - *at < cooldown);
        let mut alerts = Vec::new();
        for flow in flows {
            alerts.extend(self.external_ip(flow, now));
            alerts.extend(self.high_byte_rate(flow, now));
            alerts.extend(self.watched_ports(flow, now));
            if let Some(name) = &flow.dns_query {
                alerts.extend(self.evaluate_dns(flow, name, now));
            }
        }
        alerts
    }

    /// Checks one queried name. A flow holds only its latest name, so the
    /// collector passes the others of a tick here.
    pub fn evaluate_dns(&mut self, flow: &Flow, name: &str, now: DateTime<Utc>) -> Option<Alert> {
        let rule = &self.cfg.dns_anomaly;
        if !rule.enabled {
            return None;
        }
        let name = name.trim_end_matches('.');
        let longest = name.split('.').max_by_key(|label| label.chars().count())?;
        let reason = if name.chars().count() > rule.max_name_len {
            LONG_NAME
        } else if longest.chars().count() > rule.max_label_len {
            LONG_LABEL
        } else if entropy(longest) > rule.entropy_threshold {
            HIGH_ENTROPY
        } else {
            return None;
        };
        let severity = rule.severity;
        // Tunnels use a new random name for every query, so the parent domain is the subject.
        let labels: Vec<_> = name.split('.').collect();
        let parent = labels[labels.len().saturating_sub(2)..].join(".");
        self.raise(
            "dns_anomaly",
            "alert.dns_anomaly",
            severity,
            format!("{}|{}|{reason}", who(flow), parent.to_lowercase()),
            flow,
            &[("domain", name), ("reason", reason)],
            now,
        )
    }

    /// Reports a password that was sent without encryption.
    pub fn exposed_password(
        &mut self,
        flow: &Flow,
        host: &str,
        now: DateTime<Utc>,
    ) -> Option<Alert> {
        let rule = &self.cfg.exposed_password;
        if !rule.enabled {
            return None;
        }
        let severity = rule.severity;
        self.raise(
            "exposed_password",
            "alert.exposed_password",
            severity,
            format!("{}|{}", who(flow), host.to_lowercase()),
            flow,
            &[("host", host)],
            now,
        )
    }

    /// Subjects that raised an alert within the cooldown window.
    pub fn active_count(&self, now: DateTime<Utc>) -> u32 {
        let active = self.raised.values().filter(|at| now - **at < self.cooldown);
        u32::try_from(active.count()).unwrap_or(u32::MAX)
    }

    fn external_ip(&mut self, flow: &Flow, now: DateTime<Utc>) -> Option<Alert> {
        let rule = &self.cfg.external_ip;
        // The system no longer knows the owner of a finished connection, so an
        // allowed process could not be recognised.
        let orphaned = flow.pid.is_none() && matches!(&*flow.state, "TIME_WAIT" | "CLOSED");
        if !rule.enabled || orphaned {
            return None;
        }
        let text = flow.remote_ip.as_deref()?;
        let ip: IpAddr = text.parse().ok()?;
        let allowed = self.allow.iter().any(|cidr| cidr.contains(ip))
            || flow.process.as_ref().is_some_and(|name| {
                let name = name.to_lowercase();
                (rule.allow_processes.iter()).any(|allowed| allowed.to_lowercase() == name)
            });
        if allowed || !is_external(ip) {
            return None;
        }
        let severity = rule.severity;
        let port = flow.remote_port.unwrap_or_default().to_string();
        let place = match &flow.remote_host {
            Some(host) => format!("{host} ({text})"),
            None => text.to_owned(),
        };
        self.raise(
            "external_ip",
            "alert.external_ip",
            severity,
            format!("{}|{ip}", who(flow)),
            flow,
            &[("ip", &place), ("port", &port)],
            now,
        )
    }

    fn high_byte_rate(&mut self, flow: &Flow, now: DateTime<Utc>) -> Option<Alert> {
        let rule = &self.cfg.high_byte_rate;
        let rate = flow.byte_rate?;
        let limit = rule.bytes_per_sec as f64;
        if !rule.enabled || rate <= limit {
            return None;
        }
        let severity = rule.severity;
        self.raise(
            "high_byte_rate",
            "alert.high_byte_rate",
            severity,
            flow.id.clone(),
            flow,
            &[
                ("ip", flow.remote_ip.as_deref().unwrap_or("*")),
                ("rate", &format_bytes(rate)),
                ("limit", &format_bytes(limit)),
            ],
            now,
        )
    }

    fn watched_ports(&mut self, flow: &Flow, now: DateTime<Utc>) -> Option<Alert> {
        let rule = &self.cfg.watched_ports;
        if !rule.enabled {
            return None;
        }
        let severity = rule.severity;
        if let (Some(ip), Some(port)) = (&flow.remote_ip, flow.remote_port) {
            if !rule.ports.contains(&port) {
                return None;
            }
            return self.raise(
                "watched_ports",
                "alert.watched_ports",
                severity,
                format!("{}|{ip}|{port}", who(flow)),
                flow,
                &[("ip", ip), ("port", &port.to_string())],
                now,
            );
        }
        if !flow.listening || !rule.ports.contains(&flow.local_port) {
            return None;
        }
        self.raise(
            "watched_ports",
            "alert.watched_ports_listen",
            severity,
            format!("listen|{}|{}", who(flow), flow.local_port),
            flow,
            &[("port", &flow.local_port.to_string())],
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn raise(
        &mut self,
        rule: &'static str,
        key: &str,
        severity: Severity,
        subject: String,
        flow: &Flow,
        extra: &[(&str, &str)],
        now: DateTime<Utc>,
    ) -> Option<Alert> {
        let subject = (rule, subject);
        let quiet = (self.raised.get(&subject)).is_some_and(|at| now - *at < self.cooldown);
        if quiet {
            return None;
        }
        if self.raised.len() >= MAX_SUBJECTS {
            let oldest = self.raised.iter().min_by_key(|(_, at)| **at);
            if let Some(oldest) = oldest.map(|(subject, _)| subject.clone()) {
                self.raised.remove(&oldest);
            }
        }
        self.raised.insert(subject, now);
        self.sequence += 1;

        let process = flow.process.as_deref().unwrap_or(UNKNOWN_PROCESS);
        let pid = flow
            .pid
            .map_or_else(|| "?".to_owned(), |pid| pid.to_string());
        let mut params: BTreeMap<String, String> = (extra.iter())
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        params.insert("process".to_owned(), process.to_owned());
        params.insert("pid".to_owned(), pid);
        Some(Alert {
            id: format!("{}-{}", now.timestamp_millis(), self.sequence),
            ts: now,
            rule: rule.to_owned(),
            severity,
            message: render(self.lang, key, &params),
            key: key.to_owned(),
            params,
            flow_id: Some(flow.id.clone()),
            pid: flow.pid,
            process: flow.process.clone(),
        })
    }
}

/// The alert text in a language, translating values that are locale keys.
fn render(lang: Lang, key: &str, params: &BTreeMap<String, String>) -> String {
    let params: Vec<_> = (params.iter())
        .map(|(name, value)| {
            let value = match value.as_str() {
                key @ (UNKNOWN_PROCESS | LONG_NAME | LONG_LABEL | HIGH_ENTROPY) => {
                    i18n::t(lang, key)
                }
                text => text,
            };
            (name.as_str(), value)
        })
        .collect();
    i18n::tf(lang, key, &params)
}

/// The process name, so that several instances of a program alert once.
fn who(flow: &Flow) -> String {
    match (&flow.process, flow.pid) {
        (Some(name), _) => name.to_lowercase(),
        (None, Some(pid)) => format!("pid {pid}"),
        (None, None) => "?".to_owned(),
    }
}

/// Shannon entropy in bits per character.
fn entropy(text: &str) -> f64 {
    let mut counts: HashMap<char, u32> = HashMap::new();
    for c in text.chars().flat_map(char::to_lowercase) {
        *counts.entry(c).or_default() += 1;
    }
    let total = f64::from(counts.values().sum::<u32>());
    (counts.values())
        .map(|count| {
            let p = f64::from(*count) / total;
            -p * p.log2()
        })
        .sum()
}

fn format_bytes(bytes: f64) -> String {
    let mut value = bytes;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1000.0 {
            let decimals = usize::from(unit != "B");
            return format!("{value:.decimals$} {unit}");
        }
        value /= 1000.0;
    }
    format!("{value:.1} TB")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Protocol;

    // Public resolver addresses: the documentation ranges are not external.
    const EXTERNAL: &str = "9.9.9.9";

    fn flow(process: Option<&str>, remote: Option<(&str, u16)>) -> Flow {
        let now = Utc::now();
        Flow {
            id: format!("TCP|192.168.0.2:50000|{remote:?}"),
            protocol: Protocol::Tcp,
            local_ip: "192.168.0.2".into(),
            local_port: 50000,
            remote_ip: remote.map(|(ip, _)| ip.into()),
            remote_port: remote.map(|(_, port)| port),
            state: "ESTABLISHED".into(),
            listening: false,
            pid: process.map(|_| 42),
            process: process.map(Into::into),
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

    fn engine() -> RuleEngine {
        RuleEngine::new(&RulesConfig::default(), Lang::En)
    }

    #[test]
    fn external_ip_alerts_once_per_cooldown() {
        let mut engine = engine();
        let flows = [flow(Some("tool.exe"), Some((EXTERNAL, 443)))];
        let now = Utc::now();
        let alerts = engine.evaluate(&flows, now);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule, "external_ip");
        assert_eq!(
            alerts[0].message,
            "tool.exe (PID 42) connected to external address 9.9.9.9, port 443"
        );
        assert!(
            engine
                .evaluate(&flows, now + TimeDelta::seconds(299))
                .is_empty()
        );
        assert_eq!(engine.active_count(now + TimeDelta::seconds(299)), 1);
        assert_eq!(engine.active_count(now + TimeDelta::seconds(300)), 0);
        assert_eq!(
            engine.evaluate(&flows, now + TimeDelta::seconds(300)).len(),
            1
        );
    }

    #[test]
    fn external_ip_respects_allow_lists() {
        let mut cfg = RulesConfig::default();
        cfg.external_ip.allow_cidrs = vec!["9.9.9.0/24".into()];
        let mut engine = RuleEngine::new(&cfg, Lang::En);
        let flows = [
            flow(Some("tool.exe"), Some((EXTERNAL, 443))),
            flow(Some("Chrome.EXE"), Some(("1.1.1.1", 443))),
        ];
        assert!(engine.evaluate(&flows, Utc::now()).is_empty());
    }

    #[test]
    fn finished_connections_without_owner_are_ignored() {
        let mut orphan = flow(None, Some((EXTERNAL, 443)));
        orphan.state = "TIME_WAIT".into();
        assert!(engine().evaluate(&[orphan], Utc::now()).is_empty());
    }

    #[test]
    fn watched_ports_cover_peers_and_listeners() {
        let mut listener = flow(None, None);
        listener.local_port = 4444;
        listener.listening = true;
        let mut unwatched = flow(Some("app.exe"), None);
        unwatched.listening = true;
        let flows = [
            flow(Some("chrome.exe"), Some(("10.0.0.5", 23))),
            listener,
            unwatched,
        ];
        let alerts = engine().evaluate(&flows, Utc::now());
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].key, "alert.watched_ports");
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(
            alerts[1].message,
            "Unknown process (PID ?) is listening on watched port 4444"
        );
    }

    #[test]
    fn high_byte_rate_needs_a_measured_rate_above_the_limit() {
        let mut fast = flow(Some("chrome.exe"), Some(("10.0.0.5", 443)));
        let now = Utc::now();
        assert!(
            engine()
                .evaluate(std::slice::from_ref(&fast), now)
                .is_empty()
        );
        fast.byte_rate = Some(10_000_000.0);
        assert!(
            engine()
                .evaluate(std::slice::from_ref(&fast), now)
                .is_empty()
        );
        fast.byte_rate = Some(12_400_000.0);
        let alerts = engine().evaluate(&[fast], now);
        assert_eq!(alerts[0].params["rate"], "12.4 MB");
        assert_eq!(alerts[0].params["limit"], "10.0 MB");
    }

    #[test]
    fn dns_anomalies_have_a_reason_and_group_by_parent_domain() {
        let mut engine = engine();
        let source = flow(Some("chrome.exe"), Some(("192.168.0.1", 53)));
        let now = Utc::now();
        let mut check = |name: &str| engine.evaluate_dns(&source, name, now);
        assert!(check("www.example.com").is_none());
        assert!(check("").is_none());
        let long_name = format!("{}example.com", "abc.".repeat(20));
        assert_eq!(check(&long_name).unwrap().params["reason"], LONG_NAME);
        let long_label = format!("{}.example.org", "ab".repeat(21));
        assert_eq!(check(&long_label).unwrap().params["reason"], LONG_LABEL);
        let random = check("q7x2kf9zv1mb4tw8jc3.example.net").unwrap();
        assert!(random.message.ends_with("the name looks random"));
        assert!(
            check("z8y3lg0aw2nc5ux9kd4.example.net").is_none(),
            "same parent"
        );
    }

    #[test]
    fn disabled_rules_stay_silent() {
        let mut cfg = RulesConfig::default();
        cfg.external_ip.enabled = false;
        cfg.watched_ports.enabled = false;
        let mut engine = RuleEngine::new(&cfg, Lang::En);
        let flows = [flow(Some("tool.exe"), Some((EXTERNAL, 23)))];
        assert!(engine.evaluate(&flows, Utc::now()).is_empty());
    }

    #[test]
    fn messages_follow_the_language() {
        let mut engine = RuleEngine::new(&RulesConfig::default(), Lang::De);
        let alerts = engine.evaluate(&[flow(None, Some((EXTERNAL, 443)))], Utc::now());
        assert!(
            alerts[0]
                .message
                .starts_with(i18n::t(Lang::De, UNKNOWN_PROCESS))
        );
    }
}
