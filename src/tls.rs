//! Reads TLS connections whose keys the program itself has handed over.
//!
//! Browsers can write the keys of their own connections to a key log file.
//! With those keys the captured records can be decrypted; without them they
//! cannot, and KURO does not try to get around that.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};

use crate::capture::be16;

pub type Random = [u8; 32];

/// Connections whose keys are remembered.
const MAX_CONNECTIONS: usize = 50_000;

/// Bytes read from the key log at a time.
const MAX_READ: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Label {
    /// TLS 1.2 master secret.
    Master,
    ClientEarly,
    ClientHandshake,
    ServerHandshake,
    ClientData,
    ServerData,
}

impl Label {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "CLIENT_RANDOM" => Self::Master,
            "CLIENT_EARLY_TRAFFIC_SECRET" => Self::ClientEarly,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Self::ClientHandshake,
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Self::ServerHandshake,
            "CLIENT_TRAFFIC_SECRET_0" => Self::ClientData,
            "SERVER_TRAFFIC_SECRET_0" => Self::ServerData,
            _ => return None,
        })
    }
}

/// Keys read from key log files (the `SSLKEYLOGFILE` format).
#[derive(Default)]
pub struct KeyLog {
    files: Vec<LogFile>,
    secrets: HashMap<Random, Vec<(Label, Vec<u8>)>>,
    order: VecDeque<Random>,
}

struct LogFile {
    path: PathBuf,
    position: u64,
    /// The start of a line that was not complete yet.
    rest: Vec<u8>,
}

impl KeyLog {
    pub fn watch(&mut self, path: PathBuf) {
        if !self.files.iter().any(|file| file.path == path) {
            self.files.push(LogFile {
                path,
                position: 0,
                rest: Vec::new(),
            });
        }
    }

    /// Whether there is a file that keys can come from.
    pub fn is_active(&self) -> bool {
        !self.files.is_empty()
    }

    /// Number of connections with known keys.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    /// Reads what programs have added to the files.
    pub fn refresh(&mut self) {
        let mut files = std::mem::take(&mut self.files);
        for file in &mut files {
            if let Some(added) = read_added(&file.path, &mut file.position) {
                file.rest.extend(added);
                let end = file
                    .rest
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .map_or(0, |i| i + 1);
                let lines: Vec<u8> = file.rest.drain(..end).collect();
                self.add_lines(&String::from_utf8_lossy(&lines));
            }
        }
        self.files = files;
    }

    pub fn add_lines(&mut self, text: &str) {
        for line in text.lines() {
            let mut words = line.split_ascii_whitespace();
            let (Some(label), Some(random), Some(secret)) =
                (words.next(), words.next(), words.next())
            else {
                continue;
            };
            let (Some(label), Some(random), Some(secret)) = (
                Label::parse(label),
                unhex(random).and_then(|random| Random::try_from(random).ok()),
                unhex(secret).filter(|secret| matches!(secret.len(), 32 | 48)),
            ) else {
                continue;
            };
            let secrets = self.secrets.entry(random).or_insert_with(|| {
                self.order.push_back(random);
                Vec::new()
            });
            secrets.retain(|(known, _)| *known != label);
            secrets.push((label, secret));
        }
        while self.order.len() > MAX_CONNECTIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.secrets.remove(&oldest);
            }
        }
    }

    fn get(&self, random: &Random, label: Label) -> Option<&[u8]> {
        let secrets = self.secrets.get(random)?;
        let found = secrets.iter().find(|(known, _)| *known == label)?;
        Some(&found.1)
    }
}

fn read_added(path: &Path, position: &mut u64) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len < *position {
        // The file was replaced.
        *position = 0;
    }
    if len == *position {
        return None;
    }
    file.seek(SeekFrom::Start(*position)).ok()?;
    let mut added = Vec::new();
    file.take(MAX_READ).read_to_end(&mut added).ok()?;
    *position += added.len() as u64;
    Some(added)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128,
    Aes256,
    ChaCha,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Suite {
    cipher: Cipher,
    sha384: bool,
}

impl Suite {
    fn find(id: u16) -> Option<Self> {
        let (cipher, sha384) = match id {
            0x1301 | 0x009c | 0x009e | 0xc02b | 0xc02f => (Cipher::Aes128, false),
            0x1302 | 0x009d | 0x009f | 0xc02c | 0xc030 => (Cipher::Aes256, true),
            0x1303 | 0xcca8 | 0xcca9 | 0xccaa => (Cipher::ChaCha, false),
            _ => return None,
        };
        Some(Self { cipher, sha384 })
    }

    fn key_len(self) -> usize {
        if self.cipher == Cipher::Aes128 {
            16
        } else {
            32
        }
    }

    /// HKDF-Expand-Label with an empty context.
    fn expand(self, secret: &[u8], label: &str, len: usize) -> Option<Vec<u8>> {
        let mut info = (len as u16).to_be_bytes().to_vec();
        info.push(6 + label.len() as u8);
        info.extend(b"tls13 ");
        info.extend(label.as_bytes());
        info.push(0);
        let mut out = vec![0; len];
        if self.sha384 {
            Hkdf::<Sha384>::from_prk(secret)
                .ok()?
                .expand(&info, &mut out)
                .ok()?;
        } else {
            Hkdf::<Sha256>::from_prk(secret)
                .ok()?
                .expand(&info, &mut out)
                .ok()?;
        }
        Some(out)
    }

    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! run {
            ($hash:ty) => {{
                let mut mac = <Hmac<$hash> as hmac::KeyInit>::new_from_slice(key)
                    .expect("HMAC takes keys of any length");
                parts.iter().for_each(|part| mac.update(part));
                mac.finalize().into_bytes().to_vec()
            }};
        }
        if self.sha384 {
            run!(Sha384)
        } else {
            run!(Sha256)
        }
    }

    /// The key block of TLS 1.2.
    fn key_block(self, master: &[u8], server: &Random, client: &Random, len: usize) -> Vec<u8> {
        let seed = [b"key expansion".as_slice(), server, client].concat();
        let mut a = self.hmac(master, &[&seed]);
        let mut out = Vec::new();
        while out.len() < len {
            out.extend(self.hmac(master, &[&a, &seed]));
            a = self.hmac(master, &[&a]);
        }
        out.truncate(len);
        out
    }
}

/// The keys of one direction.
struct Keys {
    suite: Suite,
    key: Vec<u8>,
    iv: Vec<u8>,
    /// TLS 1.3 traffic secret, from which the next keys follow.
    secret: Vec<u8>,
    seq: u64,
}

impl Keys {
    fn from_secret(suite: Suite, secret: &[u8]) -> Option<Self> {
        Some(Self {
            suite,
            key: suite.expand(secret, "key", suite.key_len())?,
            iv: suite.expand(secret, "iv", 12)?,
            secret: secret.to_vec(),
            seq: 0,
        })
    }

    /// Decrypts a record. Only a success advances the record number.
    fn open(&mut self, header: &[u8], body: &[u8], tls13: bool) -> Option<Vec<u8>> {
        let mut nonce = [0u8; 12];
        let mut aad = header.to_vec();
        let mut message = body;
        if !tls13 {
            let explicit = if self.suite.cipher == Cipher::ChaCha {
                0
            } else {
                8
            };
            message = body.get(explicit..)?;
            let len = u16::try_from(message.len().checked_sub(16)?).ok()?;
            aad = [&self.seq.to_be_bytes(), &header[..3], &len.to_be_bytes()].concat();
            if explicit > 0 {
                nonce[..4].copy_from_slice(self.iv.get(..4)?);
                nonce[4..].copy_from_slice(&body[..8]);
            }
        }
        if tls13 || self.suite.cipher == Cipher::ChaCha {
            nonce.copy_from_slice(self.iv.get(..12)?);
            for (byte, seq) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
                *byte ^= seq;
            }
        }
        let payload = Payload {
            msg: message,
            aad: &aad,
        };
        let nonce = &nonce.into();
        let plain = match self.suite.cipher {
            Cipher::Aes128 => Aes128Gcm::new_from_slice(&self.key)
                .ok()?
                .decrypt(nonce, payload),
            Cipher::Aes256 => Aes256Gcm::new_from_slice(&self.key)
                .ok()?
                .decrypt(nonce, payload),
            Cipher::ChaCha => {
                (ChaCha20Poly1305::new_from_slice(&self.key).ok()?).decrypt(nonce, payload)
            }
        }
        .ok()?;
        self.seq += 1;
        Some(plain)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// The bytes are not TLS, or do not fit the keys.
    Broken,
    /// The cipher is not one KURO can read.
    Unsupported,
}

/// Decrypted bytes and when they arrived.
pub type Part = (DateTime<Utc>, Vec<u8>);

#[derive(Default)]
struct Direction {
    records: Vec<u8>,
    /// When the bytes up to each length of `records` arrived.
    times: VecDeque<(usize, DateTime<Utc>)>,
    /// Handshake messages can be split over records.
    handshake: Vec<u8>,
    keys: Option<Keys>,
    /// Data keys in use, rather than handshake keys.
    has_data_keys: bool,
    /// Reading data sent before the handshake was complete.
    early: bool,
}

/// One TLS connection.
#[derive(Default)]
pub struct Tls {
    client: Direction,
    server: Direction,
    client_random: Option<Random>,
    server_random: Option<Random>,
    suite: Option<Suite>,
    tls13: bool,
}

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;

/// A server random that marks a request to start over.
const RETRY: [u8; 8] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11];

impl Tls {
    pub fn client_random(&self) -> Option<&Random> {
        self.client_random.as_ref()
    }

    /// Whether the keys of this connection are known.
    pub fn has_keys(&self, keys: &KeyLog) -> bool {
        (self.client_random.as_ref()).is_some_and(|random| keys.secrets.contains_key(random))
    }

    pub fn version(&self) -> &'static str {
        if self.tls13 { "TLS 1.3" } else { "TLS 1.2" }
    }

    /// Bytes waiting for keys or for the rest of a record.
    pub fn waiting(&self) -> usize {
        self.client.records.len() + self.server.records.len()
    }

    pub fn feed(&mut self, side: Side, data: &[u8], ts: DateTime<Utc>) {
        let direction = self.side(side);
        direction.records.extend(data);
        direction.times.push_back((direction.records.len(), ts));
    }

    fn side(&mut self, side: Side) -> &mut Direction {
        match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        }
    }

    /// Decrypts the records that have arrived, with the time each was complete.
    /// Records stay in line while their keys are missing.
    pub fn read(&mut self, side: Side, keys: &KeyLog) -> Result<Vec<Part>, Problem> {
        let mut parts = Vec::new();
        let mut at = 0;
        let records = std::mem::take(&mut self.side(side).records);
        let result = loop {
            let Some(header) = records.get(at..at + 5) else {
                break Ok(());
            };
            if !(20..=24).contains(&header[0]) || header[1] != 3 {
                break Err(Problem::Broken);
            }
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if len > 16_384 + 2_048 {
                break Err(Problem::Broken);
            }
            let Some(body) = records.get(at + 5..at + 5 + len) else {
                break Ok(());
            };
            let mut out = Vec::new();
            match self.record(side, header, body, keys, &mut out) {
                Ok(true) => {
                    at += 5 + len;
                    let times = &mut self.side(side).times;
                    while times.len() > 1 && times[0].0 < at {
                        times.pop_front();
                    }
                    if let (false, Some((_, ts))) = (out.is_empty(), times.front()) {
                        parts.push((*ts, out));
                    }
                }
                Ok(false) => break Ok(()),
                Err(problem) => break Err(problem),
            }
        };
        let direction = self.side(side);
        direction.records = records[at..].to_vec();
        direction
            .times
            .iter_mut()
            .for_each(|(end, _)| *end = end.saturating_sub(at));
        result.map(|()| parts)
    }

    /// Handles a record. Returns false if it has to wait.
    fn record(
        &mut self,
        side: Side,
        header: &[u8],
        body: &[u8],
        keys: &KeyLog,
        out: &mut Vec<u8>,
    ) -> Result<bool, Problem> {
        let kind = header[0];
        if self.client_random.is_some()
            && self.server_random.is_none()
            && side == Side::Client
            && kind != HANDSHAKE
        {
            // The cipher is chosen by the server's answer.
            return Ok(false);
        }
        if self.server_random.is_some() && self.suite.is_none() {
            return Err(Problem::Unsupported);
        }
        if self.tls13 {
            if kind == CHANGE_CIPHER_SPEC || (kind == HANDSHAKE && self.side(side).keys.is_none()) {
                // The first has no meaning any more; the second is a repeated hello.
                return Ok(true);
            }
            return self.record13(side, header, body, keys, out);
        }
        if kind == CHANGE_CIPHER_SPEC {
            let Some(new) = self.keys12(side, keys) else {
                return Ok(false);
            };
            self.side(side).keys = Some(new);
            return Ok(true);
        }
        let plain = match &mut self.side(side).keys {
            Some(keys) => keys.open(header, body, false).ok_or(Problem::Broken)?,
            None => body.to_vec(),
        };
        match kind {
            HANDSHAKE if self.side(side).keys.is_none() => {
                self.side(side).handshake.extend(plain);
                while let Some((kind, message)) = self.next_message(side) {
                    self.hello(kind, &message)?;
                }
            }
            DATA => out.extend(plain),
            _ => {}
        }
        Ok(true)
    }

    fn record13(
        &mut self,
        side: Side,
        header: &[u8],
        body: &[u8],
        log: &KeyLog,
        out: &mut Vec<u8>,
    ) -> Result<bool, Problem> {
        let (Some(suite), Some(random)) = (self.suite, self.client_random) else {
            return Err(Problem::Broken);
        };
        let (handshake, data) = match side {
            Side::Client => (Label::ClientHandshake, Label::ClientData),
            Side::Server => (Label::ServerHandshake, Label::ServerData),
        };
        let load = |label| {
            log.get(&random, label)
                .and_then(|s| Keys::from_secret(suite, s))
        };
        if header[0] == ALERT {
            return Ok(true);
        }
        let direction = self.side(side);
        if direction.keys.is_none() {
            // The keys for data can be written a moment later than the others.
            let Some(keys) = load(if direction.has_data_keys {
                data
            } else {
                handshake
            }) else {
                return Ok(false);
            };
            direction.keys = Some(keys);
        }
        let Some(keys) = &mut direction.keys else {
            return Ok(false);
        };
        let plain = match keys.open(header, body, true) {
            Some(plain) => plain,
            None if side == Side::Client && !direction.has_data_keys && keys.seq == 0 => {
                // Data can be sent along with the hello, under its own key.
                let Some(mut early) = load(Label::ClientEarly) else {
                    return Err(Problem::Broken);
                };
                let plain = early.open(header, body, true).ok_or(Problem::Broken)?;
                direction.keys = Some(early);
                direction.early = true;
                plain
            }
            None => return Err(Problem::Broken),
        };
        // The real type follows the content, before any padding.
        let Some(end) = plain.iter().rposition(|&byte| byte != 0) else {
            return Err(Problem::Broken);
        };
        match plain[end] {
            DATA => out.extend(&plain[..end]),
            HANDSHAKE => {
                direction.handshake.extend(&plain[..end]);
                while let Some((kind, _)) = self.next_message(side) {
                    let direction = self.side(side);
                    let next = match kind {
                        // End of early data: the handshake follows.
                        5 if direction.early => {
                            direction.early = false;
                            load(handshake)
                        }
                        // Finished: data follows.
                        20 if !direction.has_data_keys => {
                            direction.has_data_keys = true;
                            load(data)
                        }
                        // Key update.
                        24 => {
                            let secret = &direction.keys.as_ref().ok_or(Problem::Broken)?.secret;
                            (suite.expand(secret, "traffic upd", secret.len()))
                                .and_then(|secret| Keys::from_secret(suite, &secret))
                        }
                        _ => continue,
                    };
                    direction.keys = next;
                }
            }
            _ => {}
        }
        Ok(true)
    }

    fn keys12(&self, side: Side, log: &KeyLog) -> Option<Keys> {
        let (suite, client) = (self.suite?, self.client_random?);
        let master = log.get(&client, Label::Master)?;
        let (key, iv) = match suite.cipher {
            Cipher::ChaCha => (suite.key_len(), 12),
            _ => (suite.key_len(), 4),
        };
        let block = suite.key_block(master, &self.server_random?, &client, 2 * (key + iv));
        let second = usize::from(side == Side::Server);
        let take = |at: usize, len: usize| block[at + second * len..][..len].to_vec();
        Some(Keys {
            suite,
            key: take(0, key),
            iv: take(2 * key, iv),
            secret: Vec::new(),
            seq: 0,
        })
    }

    fn next_message(&mut self, side: Side) -> Option<(u8, Vec<u8>)> {
        let buffer = &mut self.side(side).handshake;
        let [kind, a, b, c, ..] = *buffer.as_slice() else {
            return None;
        };
        let end = 4 + u32::from_be_bytes([0, a, b, c]) as usize;
        if buffer.len() < end {
            return None;
        }
        let message = buffer.drain(..end).skip(4).collect();
        Some((kind, message))
    }

    fn hello(&mut self, kind: u8, message: &[u8]) -> Result<(), Problem> {
        let random = || message.get(2..34).and_then(|r| Random::try_from(r).ok());
        match kind {
            1 if self.client_random.is_none() => {
                self.client_random = Some(random().ok_or(Problem::Broken)?);
            }
            2 => {
                let random = random().ok_or(Problem::Broken)?;
                if random[..8] == RETRY {
                    return Ok(());
                }
                self.server_random = Some(random);
                let (suite, tls13) = server_choice(message).ok_or(Problem::Broken)?;
                self.tls13 = tls13;
                self.suite = Suite::find(suite);
            }
            _ => {}
        }
        Ok(())
    }
}

/// The cipher suite of a ServerHello and whether it selects TLS 1.3.
fn server_choice(message: &[u8]) -> Option<(u16, bool)> {
    const SUPPORTED_VERSIONS: u16 = 43;
    let mut at = 35 + usize::from(*message.get(34)?);
    let suite = be16(message, at)?;
    at += 5; // suite, compression and length of the extensions
    while let (Some(kind), Some(len)) = (be16(message, at), be16(message, at + 2)) {
        if kind == SUPPORTED_VERSIONS {
            return Some((suite, be16(message, at + 4)? == 0x0304));
        }
        at += 4 + usize::from(len);
    }
    Some((suite, false))
}

#[cfg(test)]
pub mod tests {
    use std::sync::{Arc, Mutex};

    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, ServerConnection, SupportedProtocolVersion};

    use super::*;

    #[derive(Debug, Default)]
    struct Log(Mutex<String>);

    impl rustls::KeyLog for Log {
        fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            let line = format!("{label} {} {}\n", hex(random), hex(secret));
            self.0.lock().unwrap().push_str(&line);
        }
    }

    /// Runs a real connection. Returns what each side sent, in order, and the
    /// key log.
    pub fn record(
        version: &'static SupportedProtocolVersion,
        suite: rustls::CipherSuite,
        client_data: &[u8],
        server_data: &[u8],
    ) -> (Vec<(Side, Vec<u8>)>, String) {
        let made = rcgen::generate_simple_self_signed(["shop.example.com".to_owned()]).unwrap();
        let cert = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        #[allow(deprecated)] // the older key exchange is enough here
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites.retain(|s| s.suite() == suite);
        let provider = Arc::new(provider);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let log = Arc::new(Log::default());
        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.key_log = log.clone();
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
        let name = ServerName::try_from("shop.example.com").unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        let mut sent = Vec::new();
        let mut written = false;
        for _ in 0..20 {
            let mut bytes = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut bytes).unwrap();
            }
            let mut read = bytes.as_slice();
            while !read.is_empty() {
                server.read_tls(&mut read).unwrap();
                server.process_new_packets().unwrap();
            }
            sent.push((Side::Client, bytes));
            let mut bytes = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut bytes).unwrap();
            }
            let mut read = bytes.as_slice();
            while !read.is_empty() {
                client.read_tls(&mut read).unwrap();
                client.process_new_packets().unwrap();
                let _ = std::io::copy(&mut client.reader(), &mut std::io::sink());
            }
            sent.push((Side::Server, bytes));
            if !written && !client.is_handshaking() && !server.is_handshaking() {
                use std::io::Write as _;
                written = true;
                client.writer().write_all(client_data).unwrap();
                server.writer().write_all(server_data).unwrap();
                client.refresh_traffic_keys().ok();
                client.writer().write_all(b"!").unwrap();
            }
        }
        let log = log.0.lock().unwrap().clone();
        (sent, log)
    }

    fn read(tls: &mut Tls, side: Side, keys: &KeyLog) -> Vec<u8> {
        let parts = tls.read(side, keys).unwrap();
        parts.into_iter().flat_map(|(_, data)| data).collect()
    }

    #[test]
    fn reads_real_connections_with_their_keys() {
        use rustls::CipherSuite as S;
        use rustls::version::{TLS12, TLS13};
        let answer = vec![b'x'; 50_000];
        for (version, suite) in [
            (&TLS13, S::TLS13_AES_128_GCM_SHA256),
            (&TLS13, S::TLS13_AES_256_GCM_SHA384),
            (&TLS13, S::TLS13_CHACHA20_POLY1305_SHA256),
            (&TLS12, S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
            (&TLS12, S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
            (&TLS12, S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
        ] {
            let (sent, log) = record(version, suite, b"hello", &answer);
            let mut keys = KeyLog::default();
            let mut tls = Tls::default();
            let mut got = [Vec::new(), Vec::new()];
            // The keys arrive late, and the bytes in small pieces.
            for (side, bytes) in &sent {
                for piece in bytes.chunks(701) {
                    tls.feed(*side, piece, Utc::now());
                    for side in [Side::Client, Side::Server] {
                        got[side as usize].extend(read(&mut tls, side, &keys));
                    }
                }
            }
            assert!(got.iter().all(Vec::is_empty), "{suite:?}");
            assert!(!tls.has_keys(&keys));
            keys.add_lines(&log);
            assert!(tls.has_keys(&keys));
            for side in [Side::Client, Side::Server] {
                got[side as usize].extend(read(&mut tls, side, &keys));
            }
            assert_eq!(got[0], b"hello!", "{suite:?}");
            assert_eq!(got[1], answer, "{suite:?}");
        }
    }

    #[test]
    fn wrong_keys_and_noise_are_refused() {
        let suite = rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
        let (sent, log) = record(&rustls::version::TLS13, suite, b"hello", b"world");
        let mut keys = KeyLog::default();
        // Every secret is changed; the client random stays.
        let changed: String = (log.lines())
            .map(|line| format!("{}00\n", &line[..line.len() - 2]))
            .collect();
        keys.add_lines(&changed);
        keys.add_lines("garbage\nCLIENT_RANDOM zz zz\nCLIENT_RANDOM 00 00 00\n\u{fc}");
        assert_eq!(keys.len(), 1);
        let mut tls = Tls::default();
        let mut failed = false;
        for (side, bytes) in &sent {
            tls.feed(*side, bytes, Utc::now());
            failed |= tls.read(*side, &keys) == Err(Problem::Broken);
        }
        assert!(failed);
        let mut tls = Tls::default();
        tls.feed(Side::Client, b"GET / HTTP/1.1\r\n", Utc::now());
        assert_eq!(tls.read(Side::Client, &keys), Err(Problem::Broken));
    }

    #[test]
    fn the_key_log_is_followed_as_it_grows() {
        let path = std::env::temp_dir().join(format!("kuro-keys-{}.log", std::process::id()));
        let line = |byte: u8| {
            let hex = |b: u8, n| format!("{b:02x}").repeat(n);
            format!("CLIENT_RANDOM {} {}\n", hex(byte, 32), hex(byte, 48))
        };
        let mut keys = KeyLog::default();
        keys.watch(path.clone());
        keys.refresh();
        assert!(keys.is_active() && keys.len() == 0);
        let second = line(2);
        std::fs::write(&path, line(1) + &second[..40]).unwrap();
        keys.refresh();
        assert_eq!(keys.len(), 1);
        std::fs::write(&path, line(1) + &second).unwrap();
        keys.refresh();
        assert_eq!(keys.len(), 2);
        std::fs::remove_file(&path).unwrap();
        keys.refresh();
        assert_eq!(keys.len(), 2);
    }
}
