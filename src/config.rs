//! Configuration file: structure, defaults and validation.

use std::fmt::Display;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::i18n::{Lang, tf};
use crate::rules::Severity;

/// The documented default configuration that `kuro setup` writes.
pub const EXAMPLE: &str = include_str!("../kuro.toml.example");

/// Everything `kuro.toml` can set.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Unset lets `KURO_LANG` decide.
    pub language: Option<Lang>,
    pub capture: CaptureConfig,
    pub contents: ContentsConfig,
    pub daemon: DaemonConfig,
    pub web: WebConfig,
    pub rules: RulesConfig,
}

/// How network activity is collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModeSetting {
    Auto,
    Socket,
    Pcap,
}

/// The `[capture]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    pub mode: ModeSetting,
    /// Interface name, description or address; empty selects one automatically.
    pub interface: String,
    pub snaplen: u32,
    pub promiscuous: bool,
    pub retention_secs: u64,
    pub max_flows: usize,
    /// Also capture connections between programs on this computer.
    pub loopback: bool,
    /// Memory for packet contents; 0 keeps none.
    pub packet_memory_mb: u64,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            mode: ModeSetting::Auto,
            interface: String::new(),
            snaplen: 65_535,
            promiscuous: false,
            retention_secs: 60,
            max_flows: 2_000,
            loopback: true,
            packet_memory_mb: 64,
        }
    }
}

/// The `[contents]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContentsConfig {
    /// Memory for web requests; 0 does not read them.
    pub memory_mb: u64,
    /// Browser for the readable window; empty selects one automatically.
    pub browser: String,
    /// A key log that the user's own programs write.
    pub key_log: String,
}

impl Default for ContentsConfig {
    fn default() -> Self {
        Self {
            memory_mb: 64,
            browser: String::new(),
            key_log: String::new(),
        }
    }
}

/// The `[daemon]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub interval_ms: u64,
    pub log_path: PathBuf,
    pub max_log_mb: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1_000,
            log_path: PathBuf::from("kuro.jsonl"),
            max_log_mb: 50,
        }
    }
}

/// The `[web]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    /// A loopback address or `localhost`; validation rejects everything else.
    pub host: String,
    pub port: u16,
    /// Empty serves the embedded dashboard.
    pub assets_dir: String,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_owned(),
            port: 8787,
            assets_dir: String::new(),
        }
    }
}

impl WebConfig {
    /// The address to listen on, or `None` if the host is not loopback.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let ip = if self.host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            self.host.parse().ok()?
        };
        ip.is_loopback().then(|| SocketAddr::new(ip, self.port))
    }

    /// The dashboard URL.
    pub fn url(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(ip) => format!("http://{}", SocketAddr::new(ip, self.port)),
            Err(_) => format!("http://{}:{}", self.host, self.port),
        }
    }
}

/// The `[rules]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    pub cooldown_secs: u64,
    pub external_ip: ExternalIpRule,
    pub high_byte_rate: HighByteRateRule,
    pub watched_ports: WatchedPortsRule,
    pub dns_anomaly: DnsAnomalyRule,
    pub exposed_password: ExposedPasswordRule,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: 300,
            external_ip: ExternalIpRule::default(),
            high_byte_rate: HighByteRateRule::default(),
            watched_ports: WatchedPortsRule::default(),
            dns_anomaly: DnsAnomalyRule::default(),
            exposed_password: ExposedPasswordRule::default(),
        }
    }
}

/// The `[rules.external_ip]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExternalIpRule {
    pub enabled: bool,
    pub severity: Severity,
    pub allow_cidrs: Vec<String>,
    pub allow_processes: Vec<String>,
}

impl Default for ExternalIpRule {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Warning,
            allow_cidrs: Vec::new(),
            allow_processes: [
                "chrome.exe",
                "msedge.exe",
                "msedgewebview2.exe",
                "firefox.exe",
                "brave.exe",
                "opera.exe",
                "vivaldi.exe",
                "svchost.exe",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    }
}

/// The `[rules.high_byte_rate]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HighByteRateRule {
    pub enabled: bool,
    pub severity: Severity,
    pub bytes_per_sec: u64,
}

impl Default for HighByteRateRule {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Warning,
            bytes_per_sec: 10_000_000,
        }
    }
}

/// The `[rules.watched_ports]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchedPortsRule {
    pub enabled: bool,
    pub severity: Severity,
    pub ports: Vec<u16>,
}

impl Default for WatchedPortsRule {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Critical,
            ports: vec![21, 23, 3389, 4444, 5900, 6667],
        }
    }
}

/// The `[rules.dns_anomaly]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsAnomalyRule {
    pub enabled: bool,
    pub severity: Severity,
    pub max_name_len: usize,
    pub max_label_len: usize,
    pub entropy_threshold: f64,
}

impl Default for DnsAnomalyRule {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Warning,
            max_name_len: 80,
            max_label_len: 40,
            entropy_threshold: 4.0,
        }
    }
}

/// The `[rules.exposed_password]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExposedPasswordRule {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for ExposedPasswordRule {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Critical,
        }
    }
}

/// An IP network such as `192.0.2.0/24`. A bare address is a single host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: u128,
    mask: u128,
    v4: bool,
}

/// Address family and address bits, left-aligned in 128 bits.
fn bits(ip: IpAddr) -> (bool, u128) {
    match ip.to_canonical() {
        IpAddr::V4(ip) => (true, u128::from(ip.to_bits()) << 96),
        IpAddr::V6(ip) => (false, ip.to_bits()),
    }
}

impl Cidr {
    /// Whether the network contains the address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (v4, bits) = bits(ip);
        v4 == self.v4 && bits & self.mask == self.network
    }
}

/// The text is not an IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCidr;

impl FromStr for Cidr {
    type Err = InvalidCidr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match s.trim().split_once('/') {
            Some((address, prefix)) => {
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(InvalidCidr);
                }
                (
                    address,
                    Some(prefix.parse::<u32>().map_err(|_| InvalidCidr)?),
                )
            }
            None => (s.trim(), None),
        };
        let ip: IpAddr = address.parse().map_err(|_| InvalidCidr)?;
        let (v4, address_bits) = bits(ip);
        let width = if v4 { 32 } else { 128 };
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return Err(InvalidCidr);
        }
        let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
        Ok(Self {
            network: address_bits & mask,
            mask,
            v4,
        })
    }
}

/// Why a configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file exists but could not be read.
    Read { path: String, reason: String },
    /// The file is not valid TOML or does not match the expected structure.
    Parse {
        path: String,
        key: &'static str,
        line: usize,
        text: String,
    },
    /// A value is out of range.
    Value {
        path: String,
        key: String,
        value: String,
        expected: &'static str,
        limit: String,
    },
    /// `web.host` would expose the dashboard to the network.
    NonLoopback { host: String },
}

impl ConfigError {
    /// The message in the given language.
    pub fn render(&self, lang: Lang) -> String {
        let invalid = |path: &str, reason: &str| {
            tf(
                lang,
                "error.config_invalid",
                &[("path", path), ("reason", reason)],
            )
        };
        match self {
            Self::Read { path, reason } => tf(
                lang,
                "error.config_read",
                &[("path", path), ("reason", reason)],
            ),
            Self::Parse {
                path,
                key,
                line,
                text,
            } => invalid(
                path,
                &tf(lang, key, &[("line", &line.to_string()), ("text", text)]),
            ),
            Self::Value {
                path,
                key,
                value,
                expected,
                limit,
            } => invalid(
                path,
                &tf(
                    lang,
                    "error.config_value",
                    &[
                        ("key", key),
                        ("value", value),
                        ("expected", &tf(lang, expected, &[("limit", limit)])),
                    ],
                ),
            ),
            Self::NonLoopback { host } => tf(lang, "error.non_loopback", &[("host", host)]),
        }
    }
}

impl Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(Lang::En))
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Reads and validates a file. `Ok(None)` means that it does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ConfigError::Read {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                });
            }
        };
        let name = path.display().to_string();
        let config = Self::parse(&text, &name)?;
        config.validate(&name)?;
        Ok(Some(config))
    }

    /// Parses TOML text without validating the values.
    fn parse(text: &str, path: &str) -> Result<Self, ConfigError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        toml::from_str(text).map_err(|e| {
            let message = e.message();
            let key = if message.starts_with("unknown field") {
                "error.config_unknown_key"
            } else if ["invalid type", "invalid value", "unknown variant"]
                .iter()
                .any(|start| message.starts_with(start))
            {
                "error.config_bad_value"
            } else {
                "error.config_syntax"
            };
            let start = e.span().map_or(0, |span| span.start);
            let before = text.get(..start).unwrap_or_default();
            let line = before.matches('\n').count() + 1;
            ConfigError::Parse {
                path: path.to_owned(),
                key,
                line,
                text: text
                    .lines()
                    .nth(line - 1)
                    .unwrap_or_default()
                    .trim()
                    .chars()
                    .take(120)
                    .collect(),
            }
        })
    }

    /// Checks every value. Nothing is adjusted silently.
    pub fn validate(&self, path: &str) -> Result<(), ConfigError> {
        let invalid = |key: &str, value: &dyn Display, expected: &'static str, limit: String| {
            Err(ConfigError::Value {
                path: path.to_owned(),
                key: key.to_owned(),
                value: value.to_string(),
                expected,
                limit,
            })
        };
        let ranges = [
            (
                "capture.snaplen",
                u64::from(self.capture.snaplen),
                64,
                262_144,
            ),
            (
                "capture.retention_secs",
                self.capture.retention_secs,
                1,
                86_400,
            ),
            (
                "capture.max_flows",
                self.capture.max_flows as u64,
                1,
                100_000,
            ),
            (
                "daemon.interval_ms",
                self.daemon.interval_ms,
                250,
                3_600_000,
            ),
            (
                "capture.packet_memory_mb",
                self.capture.packet_memory_mb,
                0,
                4_096,
            ),
            ("contents.memory_mb", self.contents.memory_mb, 0, 4_096),
            ("daemon.max_log_mb", self.daemon.max_log_mb, 1, 1_048_576),
            ("web.port", u64::from(self.web.port), 1, 65_535),
            (
                "rules.cooldown_secs",
                self.rules.cooldown_secs,
                1,
                31_536_000,
            ),
            (
                "rules.high_byte_rate.bytes_per_sec",
                self.rules.high_byte_rate.bytes_per_sec,
                1,
                u64::MAX,
            ),
            (
                "rules.dns_anomaly.max_name_len",
                self.rules.dns_anomaly.max_name_len as u64,
                1,
                255,
            ),
            (
                "rules.dns_anomaly.max_label_len",
                self.rules.dns_anomaly.max_label_len as u64,
                1,
                63,
            ),
        ];
        for (key, value, min, max) in ranges {
            if !(min..=max).contains(&value) {
                return invalid(
                    key,
                    &value,
                    "error.expected.range",
                    if max == u64::MAX {
                        format!("≥ {min}")
                    } else {
                        format!("{min}–{max}")
                    },
                );
            }
        }
        if self.daemon.log_path.file_name().is_none() {
            return invalid(
                "daemon.log_path",
                &self.daemon.log_path.display(),
                "error.expected.file",
                String::new(),
            );
        }
        if !self.contents.browser.is_empty() && !Path::new(&self.contents.browser).is_file() {
            return invalid(
                "contents.browser",
                &self.contents.browser,
                "error.expected.file",
                String::new(),
            );
        }
        if self.web.socket_addr().is_none() {
            return Err(ConfigError::NonLoopback {
                host: self.web.host.clone(),
            });
        }
        if !self.web.assets_dir.is_empty() && !Path::new(&self.web.assets_dir).is_dir() {
            return invalid(
                "web.assets_dir",
                &self.web.assets_dir,
                "error.expected.directory",
                String::new(),
            );
        }
        for cidr in &self.rules.external_ip.allow_cidrs {
            if cidr.parse::<Cidr>().is_err() {
                return invalid(
                    "rules.external_ip.allow_cidrs",
                    cidr,
                    "error.expected.cidr",
                    String::new(),
                );
            }
        }
        if self.rules.watched_ports.ports.contains(&0) {
            return invalid(
                "rules.watched_ports.ports",
                &0,
                "error.expected.range",
                "1–65535".to_owned(),
            );
        }
        let entropy = self.rules.dns_anomaly.entropy_threshold;
        if !(entropy > 0.0 && entropy <= 8.0) {
            return invalid(
                "rules.dns_anomaly.entropy_threshold",
                &entropy,
                "error.expected.range",
                "0.1–8".to_owned(),
            );
        }
        Ok(())
    }
}

/// The language set in a file, even if the rest of the file is unusable.
pub fn peek_language(path: &Path) -> Option<Lang> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    match text.parse::<toml::Table>() {
        Ok(table) => table.get("language")?.as_str()?.parse().ok(),
        // Broken TOML: take the first top-level `language = "xx"` line.
        Err(_) => text
            .lines()
            .take_while(|line| !line.trim_start().starts_with('['))
            .find_map(|line| {
                let (key, value) = line.split_once('=')?;
                let value = value.split('#').next()?.trim().trim_matches(['"', '\'']);
                (key.trim() == "language").then(|| value.parse().ok())?
            }),
    }
}

/// The example configuration with the given language selected.
pub fn example_with_language(lang: Lang) -> String {
    EXAMPLE.replacen("language = \"en\"", &format!("language = \"{lang}\""), 1)
}

/// Picks the language: flag, then file, then `KURO_LANG`, then English.
pub fn resolve_language(flag: Option<Lang>, file: Option<Lang>) -> Lang {
    flag.or(file)
        .or_else(|| std::env::var("KURO_LANG").ok()?.parse().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str) -> Result<Config, ConfigError> {
        let config = Config::parse(text, "kuro.toml")?;
        config.validate("kuro.toml")?;
        Ok(config)
    }

    #[test]
    fn the_example_documents_the_defaults() {
        let expected = Config {
            language: Some(Lang::En),
            ..Config::default()
        };
        assert_eq!(check(EXAMPLE).unwrap(), expected);
        assert_eq!(check("").unwrap(), Config::default());
        for lang in Lang::ALL {
            let config = check(&example_with_language(lang)).unwrap();
            assert_eq!(config.language, Some(lang));
        }
    }

    #[test]
    fn only_loopback_hosts_are_accepted() {
        for host in ["127.0.0.1", "::1", "localhost"] {
            let text = format!("[web]\nhost = \"{host}\"");
            assert!(check(&text).is_ok(), "{host}");
        }
        for host in ["0.0.0.0", "::", "192.0.2.1", "example.com", ""] {
            let host = host.to_owned();
            let text = format!("[web]\nhost = \"{host}\"");
            assert_eq!(check(&text), Err(ConfigError::NonLoopback { host }));
        }
    }

    #[test]
    fn invalid_values_are_rejected_with_a_reason() {
        for (text, needle) in [
            ("[daemon]\ninterval_ms = 249", "daemon.interval_ms"),
            ("[web]\nport = 0", "web.port"),
            ("[web]\nport = 70000", "line 2: port = 70000"),
            ("[web]\nprot = 1", "unknown key on line 2: prot = 1"),
            ("\n[capture\n", "syntax error on line 2"),
            (
                "[rules.external_ip]\nallow_cidrs = [\"192.0.2.0/33\"]",
                "192.0.2.0/33",
            ),
            ("[rules.watched_ports]\nports = [0]", "watched_ports"),
            (
                "[rules.dns_anomaly]\nentropy_threshold = nan",
                "entropy_threshold",
            ),
        ] {
            let message = check(text).unwrap_err().render(Lang::En);
            assert!(message.contains(needle), "{message}");
        }
    }

    #[test]
    fn cidrs_match_by_prefix() {
        let contains = |cidr: &str, ip: &str| {
            let cidr: Cidr = cidr.parse().unwrap();
            cidr.contains(ip.parse().unwrap())
        };
        assert!(contains("192.0.2.0/24", "192.0.2.255"));
        assert!(contains("192.0.2.0/24", "::ffff:192.0.2.1"));
        assert!(!contains("192.0.2.0/24", "192.0.3.0"));
        assert!(contains("192.0.2.7", "192.0.2.7"));
        assert!(contains("2001:db8::/32", "2001:db8:1::1"));
        assert!(contains("0.0.0.0/0", "8.8.8.8"));
        assert!(!contains("0.0.0.0/0", "::1"));
        for bad in ["", "192.0.2.0/", "192.0.2.0/+8", "::/129", "example.com/8"] {
            assert_eq!(bad.parse::<Cidr>(), Err(InvalidCidr), "{bad}");
        }
    }

    #[test]
    fn language_order_is_flag_then_file() {
        assert_eq!(resolve_language(Some(Lang::De), Some(Lang::Tr)), Lang::De);
        assert_eq!(resolve_language(None, Some(Lang::Tr)), Lang::Tr);
    }
}
