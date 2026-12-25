//! Requests in the form the dashboard and HAR files need.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use crate::http::{Headers, Message, header};
use crate::requests::{Entry, Requests};

/// Requests listed per answer.
const MAX_ROWS: usize = 2_000;

/// Text shown of one body.
const MAX_TEXT: usize = 1024 * 1024;

/// Bytes shown of a body that is neither text nor an image.
const HEX_PREVIEW: usize = 1024;

/// One line of the list.
#[derive(Serialize)]
pub struct Row<'a> {
    id: u64,
    client: String,
    server: String,
    started: DateTime<Utc>,
    duration_ms: i64,
    protocol: &'a str,
    tls: Option<&'a str>,
    process: Option<&'a str>,
    method: &'a str,
    scheme: &'a str,
    host: &'a str,
    path: &'a str,
    status: Option<u16>,
    mime: Option<&'a str>,
    /// Bytes received in the body, as sent over the network.
    size: u64,
    sent: u64,
    messages: usize,
    done: bool,
}

impl<'a> Row<'a> {
    pub fn new(id: u64, entry: &'a Entry) -> Self {
        let exchange = &entry.exchange;
        Self {
            id,
            client: entry.ends.0.to_string(),
            server: entry.ends.1.to_string(),
            started: exchange.started,
            duration_ms: (exchange.changed - exchange.started).num_milliseconds(),
            protocol: exchange.protocol,
            tls: entry.tls,
            process: entry.process.as_deref(),
            method: &exchange.method,
            scheme: &exchange.scheme,
            host: &exchange.host,
            path: &exchange.path,
            status: exchange.status,
            mime: mime(&exchange.response.headers),
            size: exchange.response.len,
            sent: exchange.request.len,
            messages: exchange.frames.len(),
            done: exchange.response.done,
        }
    }
}

#[derive(Serialize)]
pub struct List<'a> {
    /// To ask only for later changes next time.
    revision: u64,
    /// Whether the readable browser window is open.
    window: bool,
    /// Requests with a lower number are no longer in memory.
    first: Option<u64>,
    requests: Vec<Row<'a>>,
}

/// The requests that changed after a revision, oldest first.
pub fn list(requests: &Requests, after: u64, window: bool) -> List<'_> {
    let changed = requests.iter().rev();
    let mut rows: Vec<_> = changed
        .filter(|(_, entry)| entry.revision > after)
        .take(MAX_ROWS)
        .map(|(id, entry)| Row::new(id, entry))
        .collect();
    rows.reverse();
    List {
        revision: requests.revision(),
        window,
        first: requests.iter().next().map(|(id, _)| id),
        requests: rows,
    }
}

#[derive(Serialize)]
pub struct Detail<'a> {
    #[serde(flatten)]
    row: Row<'a>,
    request: Part<'a>,
    response: Part<'a>,
    frames: Vec<FrameView<'a>>,
}

#[derive(Serialize)]
struct Part<'a> {
    headers: &'a Headers,
    body: Body,
}

#[derive(Serialize)]
struct FrameView<'a> {
    ts: DateTime<Utc>,
    outgoing: bool,
    text: Option<&'a str>,
    len: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum BodyKind {
    None,
    Text,
    /// Base64, ready for a `data:` address.
    Image,
    /// The first bytes in hexadecimal.
    Binary,
}

#[derive(Serialize)]
struct Body {
    kind: BodyKind,
    mime: Option<String>,
    /// Length after unpacking.
    len: usize,
    data: String,
    /// Not everything is shown.
    cut: bool,
}

pub fn detail(id: u64, entry: &Entry) -> Detail<'_> {
    let exchange = &entry.exchange;
    Detail {
        row: Row::new(id, entry),
        request: Part {
            headers: &exchange.request.headers,
            body: body(&exchange.request),
        },
        response: Part {
            headers: &exchange.response.headers,
            body: body(&exchange.response),
        },
        frames: (exchange.frames.iter())
            .map(|frame| FrameView {
                ts: frame.ts,
                outgoing: frame.outgoing,
                text: frame.text.as_deref(),
                len: frame.len,
            })
            .collect(),
    }
}

/// A file extension that suits a body.
pub fn extension(message: &Message) -> &'static str {
    let mime = mime(&message.headers).unwrap_or_default();
    match mime.to_ascii_lowercase().as_str() {
        "application/json" => "json",
        "text/html" => "html.txt",
        "text/css" => "css",
        "text/javascript" | "application/javascript" => "js.txt",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/avif" => "avif",
        "application/pdf" => "pdf",
        mime if mime.starts_with("text/") => "txt",
        _ => "bin",
    }
}

/// The media type without parameters.
fn mime(headers: &Headers) -> Option<&str> {
    let value = header(headers, "content-type")?;
    value.split(';').next().map(str::trim)
}

fn body(message: &Message) -> Body {
    let data = message.unpacked();
    let mime = mime(&message.headers).map(str::to_ascii_lowercase);
    let incomplete = (message.body.len() as u64) < message.len;
    let known = mime.as_deref().unwrap_or_default();
    if data.is_empty() {
        return Body {
            kind: BodyKind::None,
            mime,
            len: 0,
            data: String::new(),
            cut: false,
        };
    }
    let len = data.len();
    if matches!(
        known,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "image/svg+xml"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
            | "image/bmp"
    ) && !incomplete
    {
        return Body {
            kind: BodyKind::Image,
            len,
            data: BASE64_STANDARD.encode(&data),
            cut: false,
            mime,
        };
    }
    let shown = &data[..len.min(MAX_TEXT)];
    if is_text(known, shown) {
        return Body {
            kind: BodyKind::Text,
            mime,
            len,
            data: String::from_utf8_lossy(shown).into_owned(),
            cut: incomplete || shown.len() < len,
        };
    }
    let mut hex = String::new();
    for byte in &data[..len.min(HEX_PREVIEW)] {
        let _ = write!(hex, "{byte:02x}");
    }
    Body {
        kind: BodyKind::Binary,
        mime,
        len,
        data: hex,
        cut: incomplete || len > HEX_PREVIEW,
    }
}

fn is_text(mime: &str, data: &[u8]) -> bool {
    let start = &data[..data.len().min(4096)];
    let valid = match std::str::from_utf8(start) {
        Ok(_) => true,
        // A character may be cut in two at the end.
        Err(e) => e.error_len().is_none(),
    };
    let control = |b: &u8| *b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t');
    let declared = mime.starts_with("text/") || mime.ends_with("json") || mime.ends_with("xml");
    (valid || declared) && !start.iter().any(control)
}

/// The requests as an HTTP Archive, which browsers and other tools can open.
pub fn har<'a>(entries: impl Iterator<Item = &'a Entry>) -> Value {
    let entries: Vec<_> = entries
        .filter(|e| !e.exchange.method.is_empty())
        .map(har_entry)
        .collect();
    json!({"log": {
        "version": "1.2",
        "creator": {"name": "KURO", "version": env!("CARGO_PKG_VERSION")},
        "entries": entries,
    }})
}

fn har_entry(entry: &Entry) -> Value {
    let exchange = &entry.exchange;
    let headers = |headers: &Headers| -> Vec<Value> {
        let pair = |(name, value): &(String, String)| json!({"name": name, "value": value});
        headers.iter().map(pair).collect()
    };
    let time = (exchange.changed - exchange.started).num_milliseconds();
    let url = format!("{}://{}{}", exchange.scheme, exchange.host, exchange.path);
    let query: Vec<Value> = (exchange.path.split_once('?'))
        .map_or("", |(_, query)| query)
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
    let mut request = json!({
        "method": exchange.method,
        "url": url,
        "httpVersion": exchange.protocol,
        "cookies": [],
        "headers": headers(&exchange.request.headers),
        "queryString": query,
        "headersSize": -1,
        "bodySize": exchange.request.len,
    });
    if !exchange.request.body.is_empty() {
        request["postData"] = json!({
            "mimeType": mime(&exchange.request.headers).unwrap_or_default(),
            "text": String::from_utf8_lossy(&exchange.request.unpacked()),
        });
    }
    let data = exchange.response.unpacked();
    let mut content = json!({
        "size": data.len(),
        "mimeType": mime(&exchange.response.headers).unwrap_or_default(),
    });
    match String::from_utf8(data) {
        Ok(text) => content["text"] = text.into(),
        Err(e) => {
            content["text"] = BASE64_STANDARD.encode(e.as_bytes()).into();
            content["encoding"] = "base64".into();
        }
    }
    json!({
        "startedDateTime": exchange.started.to_rfc3339_opts(SecondsFormat::Millis, true),
        "time": time,
        "request": request,
        "response": {
            "status": exchange.status.unwrap_or(0),
            "statusText": "",
            "httpVersion": exchange.protocol,
            "cookies": [],
            "headers": headers(&exchange.response.headers),
            "content": content,
            "redirectURL": header(&exchange.response.headers, "location").unwrap_or_default(),
            "headersSize": -1,
            "bodySize": exchange.response.len,
        },
        "cache": {},
        "timings": {"send": 0, "wait": time, "receive": 0},
        "serverIPAddress": entry.ends.1.ip().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(mime: &str, data: &[u8]) -> Message {
        Message {
            headers: vec![("Content-Type".to_owned(), mime.to_owned())],
            body: data.to_vec(),
            len: data.len() as u64,
            done: true,
        }
    }

    #[test]
    fn bodies_are_shown_by_what_they_hold() {
        for (mime, data, kind) in [
            (
                "application/json; charset=utf-8",
                b"{}".as_slice(),
                BodyKind::Text,
            ),
            ("application/octet-stream", b"plain words", BodyKind::Text),
            ("text/plain", b"caf\xe9", BodyKind::Text),
            (
                "application/octet-stream",
                b"caf\xe9 \xff",
                BodyKind::Binary,
            ),
            ("application/grpc", b"\0\0\0\0\x05hello", BodyKind::Binary),
            ("image/png", b"\x89PNG", BodyKind::Image),
            ("image/unknown", b"\x89PNG", BodyKind::Binary),
            ("text/html", b"", BodyKind::None),
        ] {
            assert_eq!(body(&message(mime, data)).kind, kind, "{mime}");
        }
        // Part of an image cannot be shown as one.
        let mut half = message("image/png", b"\x89PNG");
        half.len = 100;
        assert_eq!(body(&half).kind, BodyKind::Binary);
    }
}
