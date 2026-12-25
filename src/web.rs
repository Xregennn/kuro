//! Local dashboard: embedded assets, a read-only JSON API and the WebSocket.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;
use tower_http::services::ServeDir;

use crate::capture::{Protocol, SharedStore, Transport};
use crate::config::Config;
use crate::daemon::Snapshot;
use crate::export;
use crate::i18n::{self, Lang, LocalizedError};
use crate::packets::{self, Kind, StoredPacket};
use crate::requests::{Entry, Reader, lock};
use crate::{browser, contents};

const INDEX: &str = include_str!("../web/index.html");
const STYLES: &str = include_str!("../web/styles.css");
const SCRIPT: &str = include_str!("../web/app.js");

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const JSON: &str = "application/json";
const CSV: &str = "text/csv; charset=utf-8";
const PCAP: &str = "application/vnd.tcpdump.pcap";

/// Packets listed per request.
const MAX_PACKET_ROWS: usize = 500;

const SECURITY_HEADERS: [(HeaderName, &str); 4] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
         connect-src 'self' ws://127.0.0.1:* ws://localhost:*; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::CACHE_CONTROL, "no-store"),
];

/// A client that takes longer than this to accept a message is dropped.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// How long open requests may take to finish after shutdown begins.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Clients have nothing to send, so incoming messages stay tiny.
const MAX_INCOMING: usize = 4096;

#[derive(Clone)]
struct App {
    rx: watch::Receiver<Arc<Snapshot>>,
    store: SharedStore,
    reader: Arc<Reader>,
    stop: watch::Receiver<bool>,
}

impl App {
    fn snapshot(&self) -> Arc<Snapshot> {
        self.rx.borrow().clone()
    }
}

/// Opens the listening socket, so that a busy port is reported before start-up.
pub async fn bind(cfg: &Config) -> anyhow::Result<TcpListener> {
    let Some(address) = cfg.web.socket_addr() else {
        return Err(LocalizedError::new("error.non_loopback", &[("host", &cfg.web.host)]).into());
    };
    TcpListener::bind(address).await.map_err(|error| {
        if error.kind() == ErrorKind::AddrInUse {
            LocalizedError::new("error.port_in_use", &[("port", &address.port())]).into()
        } else {
            let params: [(&str, &dyn std::fmt::Display); 2] =
                [("address", &address), ("reason", &error)];
            LocalizedError::new("error.bind_failed", &params).into()
        }
    })
}

/// Serves the dashboard until `shutdown` resolves.
pub async fn serve(
    cfg: Arc<Config>,
    listener: TcpListener,
    rx: watch::Receiver<Arc<Snapshot>>,
    store: SharedStore,
    reader: Arc<Reader>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let (stop_tx, stop) = watch::channel(false);
    let mut stopped = stop.clone();
    let mut graceful = stop.clone();
    let app = router(
        &cfg,
        App {
            rx,
            store,
            reader,
            stop,
        },
    );
    tokio::spawn(async move {
        shutdown.await;
        stop_tx.send_replace(true);
    });
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        let _ = graceful.wait_for(|stop| *stop).await;
    });
    tokio::select! {
        result = server => result?,
        () = async {
            let _ = stopped.wait_for(|stop| *stop).await;
            tokio::time::sleep(SHUTDOWN_GRACE).await;
        } => {}
    }
    Ok(())
}

fn router(cfg: &Config, app: App) -> Router {
    let router = Router::new()
        .route("/locales/{file}", get(locale))
        .route(
            "/api/status",
            get(async |State(app): State<App>| json(&app.snapshot().status)),
        )
        .route(
            "/api/flows",
            get(async |State(app): State<App>| json(&app.snapshot().flows)),
        )
        .route(
            "/api/alerts",
            get(async |State(app): State<App>| json(&app.snapshot().alerts)),
        )
        .route(
            "/api/history",
            get(async |State(app): State<App>| json(&*app.snapshot().history)),
        )
        .route("/api/export", get(export_data))
        .route("/api/packets", get(list_packets))
        .route("/api/packet", get(show_packet))
        .route("/api/pcap", get(download_packets))
        .route("/api/requests", get(list_requests))
        .route("/api/request", get(show_request))
        .route("/api/body", get(download_body))
        .route("/api/har", get(download_har))
        .route("/api/browser", post(open_window))
        .route("/api/clear", post(clear_requests))
        .route("/ws", get(websocket));
    let router = if cfg.web.assets_dir.is_empty() {
        router
            .route("/", get(async || asset(HTML, INDEX)))
            .route("/styles.css", get(async || asset(CSS, STYLES)))
            .route("/app.js", get(async || asset(JS, SCRIPT)))
            .fallback(async || StatusCode::NOT_FOUND)
    } else {
        router.fallback_service(ServeDir::new(&cfg.web.assets_dir))
    };
    // Added last, so it also covers the fallback and error responses.
    router.layer(middleware::from_fn(guard)).with_state(app)
}

/// The only paths that change something, and the header they require. A page
/// of another site cannot send it without permission, which is never given.
const ACTIONS: [&str; 2] = ["/api/browser", "/api/clear"];
const ACTION_HEADER: &str = "x-kuro";

fn is_allowed_action(request: &Request) -> bool {
    *request.method() == Method::POST && ACTIONS.contains(&request.uri().path())
}

/// Rejects foreign hosts and actions from other sites, and sets the security
/// headers. Everything but the few actions is read-only.
async fn guard(request: Request, next: Next) -> Response {
    let mut response = if !is_local_host(request.headers()) {
        StatusCode::FORBIDDEN.into_response()
    } else if is_allowed_action(&request) {
        let headers = request.headers();
        if is_same_origin(headers) && headers.contains_key(ACTION_HEADER) {
            next.run(request).await
        } else {
            StatusCode::FORBIDDEN.into_response()
        }
    } else if !matches!(*request.method(), Method::GET | Method::HEAD) {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response()
    } else {
        next.run(request).await
    };
    for (name, value) in SECURITY_HEADERS {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The value of a header that must occur exactly once.
fn single(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// Whether `Host` names this computer. DNS rebinding makes a foreign website
/// reach the server, but the browser still sends that website's name.
fn is_local_host(headers: &HeaderMap) -> bool {
    single(headers, header::HOST).is_some_and(is_loopback_authority)
}

fn is_loopback_authority(authority: &str) -> bool {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, port)) => match port.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
            None => return false,
        },
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    port.is_none_or(|port| port.parse::<u16>().is_ok())
        && (host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

/// Whether a WebSocket or an action comes from the dashboard itself. Browsers always send
/// `Origin`; programs that are not browsers may leave it out.
fn is_same_origin(headers: &HeaderMap) -> bool {
    if !headers.contains_key(header::ORIGIN) {
        return true;
    }
    match (
        single(headers, header::ORIGIN),
        single(headers, header::HOST),
    ) {
        (Some(origin), Some(host)) => origin
            .strip_prefix("http://")
            .is_some_and(|origin| origin.eq_ignore_ascii_case(host)),
        _ => false,
    }
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

fn json(value: &impl Serialize) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => ([(header::CONTENT_TYPE, JSON)], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn locale(Path(file): Path<String>) -> Response {
    match file
        .strip_suffix(".json")
        .and_then(|code| code.parse::<Lang>().ok())
    {
        Some(lang) => asset(JSON, i18n::raw(lang)),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn export_data(
    State(app): State<App>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let snapshot = app.snapshot();
    let lang = snapshot.status.lang.parse().unwrap_or(Lang::En);
    let param = |name: &str| query.get(name).map_or("", String::as_str);
    let invalid = |name: &str| {
        let text = i18n::tf(
            lang,
            "error.invalid_value",
            &[("arg", name), ("value", param(name))],
        );
        (StatusCode::BAD_REQUEST, text).into_response()
    };
    let (format, csv) = match param("format") {
        "json" => ("json", false),
        "csv" => ("csv", true),
        _ => return invalid("format"),
    };
    let kind = param("kind");
    let id = query.get("id");
    let (count, data) = match kind {
        "flows" => {
            let selected: Vec<_> = (snapshot.flows.iter())
                .filter(|flow| id.is_none_or(|id| *id == flow.id))
                .cloned()
                .collect();
            let data = if csv {
                export::flows_to_csv(&selected)
            } else {
                export::flows_to_json(&selected)
            };
            (selected.len(), data)
        }
        "alerts" => {
            let selected: Vec<_> = (snapshot.alerts.iter())
                .filter(|alert| id.is_none() || id == alert.flow_id.as_ref())
                .cloned()
                .collect();
            let data = if csv {
                export::alerts_to_csv(&selected)
            } else {
                export::alerts_to_json(&selected)
            };
            (selected.len(), data)
        }
        _ => return invalid("kind"),
    };
    if let Some(id) = id.filter(|_| count == 0) {
        let text = i18n::tf(lang, "error.unknown_flow", &[("id", id)]);
        return (StatusCode::NOT_FOUND, text).into_response();
    }
    let Ok(data) = data else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let disposition = format!("attachment; filename=\"kuro-{kind}-{stamp}.{format}\"");
    let headers = [
        (
            header::CONTENT_TYPE,
            if csv { CSV } else { JSON }.to_owned(),
        ),
        (header::CONTENT_DISPOSITION, disposition),
    ];
    (headers, data).into_response()
}

#[derive(Deserialize)]
struct PacketQuery {
    /// Flow identifier.
    id: String,
    /// Only packets with a higher number.
    #[serde(default)]
    after: u64,
}

#[derive(Serialize)]
struct PacketRow {
    seq: u64,
    ts: DateTime<Utc>,
    outgoing: bool,
    len: u32,
    payload_len: usize,
    kind: Kind,
    info: String,
}

impl PacketRow {
    fn new(packet: &StoredPacket, outgoing: bool) -> Self {
        let (kind, info) = packets::describe(packet);
        Self {
            seq: packet.seq,
            ts: packet.ts,
            outgoing,
            len: packet.len,
            payload_len: packet.payload().len(),
            kind,
            info,
        }
    }
}

/// Passes on the stored packets of a flow, newest first, or answers 404.
fn with_packets<T>(
    app: &App,
    id: &str,
    read: impl FnOnce(&mut dyn Iterator<Item = (&StoredPacket, bool)>) -> T,
) -> Result<T, StatusCode> {
    let snapshot = app.snapshot();
    let flow = snapshot.flows.iter().find(|flow| flow.id == id);
    let flow = flow.ok_or(StatusCode::NOT_FOUND)?;
    let address = |ip: &str, port| Some(SocketAddr::new(ip.parse().ok()?, port));
    let local = address(&flow.local_ip, flow.local_port).ok_or(StatusCode::NOT_FOUND)?;
    let remote = match (&flow.remote_ip, flow.remote_port) {
        (Some(ip), Some(port)) => address(ip, port),
        _ => None,
    };
    let store = lock(&app.store);
    // DNS runs over both; a flow uses one of them.
    let transports = match flow.protocol {
        Protocol::Tcp => [Some(Transport::Tcp), None],
        Protocol::Udp => [Some(Transport::Udp), None],
        Protocol::Dns => [Some(Transport::Udp), Some(Transport::Tcp)],
    };
    let mut packets = (transports.into_iter().flatten())
        .flat_map(|transport| store.of_flow(transport, local, remote));
    Ok(read(&mut packets))
}

/// The most recent packets of a flow, oldest first.
async fn list_packets(State(app): State<App>, Query(query): Query<PacketQuery>) -> Response {
    let rows = with_packets(&app, &query.id, |packets| {
        let mut rows: Vec<_> = packets
            .take_while(|(packet, _)| packet.seq > query.after)
            .take(MAX_PACKET_ROWS)
            .map(|(packet, outgoing)| PacketRow::new(packet, outgoing))
            .collect();
        rows.reverse();
        rows
    });
    rows.map_or_else(IntoResponse::into_response, |rows| json(&rows))
}

#[derive(Deserialize)]
struct SeqQuery {
    seq: u64,
}

#[derive(Serialize)]
struct PacketContents {
    seq: u64,
    kind: Kind,
    info: String,
    /// Length on the wire; longer than the data if the packet was cut.
    len: u32,
    /// Bytes of IP and transport header at the start of `hex`.
    payload_at: usize,
    hex: String,
    text: Option<String>,
}

/// The contents of one packet.
async fn show_packet(State(app): State<App>, Query(query): Query<SeqQuery>) -> Response {
    let Some(packet) = lock(&app.store).get(query.seq).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (kind, info) = packets::describe(&packet);
    let mut hex = String::with_capacity(packet.data.len() * 2);
    for byte in packet.data.iter() {
        let _ = write!(hex, "{byte:02x}");
    }
    json(&PacketContents {
        seq: packet.seq,
        kind,
        info,
        len: packet.len,
        payload_at: packet.payload_at,
        hex,
        text: packets::readable_text(&packet),
    })
}

/// The stored packets of a flow as a capture file for Wireshark.
async fn download_packets(State(app): State<App>, Query(query): Query<PacketQuery>) -> Response {
    let file = with_packets(&app, &query.id, |packets| {
        let mut found: Vec<_> = packets.map(|(packet, _)| packet).collect();
        found.reverse();
        packets::to_pcap(found.into_iter())
    });
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let disposition = format!("attachment; filename=\"kuro-{stamp}.pcap\"");
    let headers = [
        (header::CONTENT_TYPE, PCAP.to_owned()),
        (header::CONTENT_DISPOSITION, disposition),
    ];
    file.map_or_else(IntoResponse::into_response, |file| {
        (headers, file).into_response()
    })
}

#[derive(Deserialize)]
struct AfterQuery {
    #[serde(default)]
    after: u64,
}

/// The requests that are new or have changed.
async fn list_requests(State(app): State<App>, Query(query): Query<AfterQuery>) -> Response {
    let window = app.reader.is_window_open();
    json(&contents::list(
        &lock(&app.reader.requests),
        query.after,
        window,
    ))
}

#[derive(Deserialize)]
struct RequestQuery {
    id: u64,
}

/// Unpacking a body can take a moment, so it runs beside the other answers.
async fn with_request(
    app: App,
    id: u64,
    read: impl FnOnce(&Entry) -> Response + Send + 'static,
) -> Response {
    let task = tokio::task::spawn_blocking(move || {
        let requests = lock(&app.reader.requests);
        (requests.get(id)).map_or_else(|| StatusCode::NOT_FOUND.into_response(), read)
    });
    (task.await).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Headers and bodies of one request.
async fn show_request(State(app): State<App>, Query(query): Query<RequestQuery>) -> Response {
    with_request(app, query.id, move |entry| {
        json(&contents::detail(query.id, entry))
    })
    .await
}

#[derive(Deserialize)]
struct BodyQuery {
    id: u64,
    /// The body that was sent instead of the one received.
    #[serde(default)]
    sent: bool,
}

fn attachment(content_type: &str, name: &str, data: Vec<u8>) -> Response {
    let headers = [
        (header::CONTENT_TYPE, content_type.to_owned()),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        ),
    ];
    (headers, data).into_response()
}

/// One body as a file. It is never served under its own type, which could
/// make the browser run it.
async fn download_body(State(app): State<App>, Query(query): Query<BodyQuery>) -> Response {
    with_request(app, query.id, move |entry| {
        let (name, message) = if query.sent {
            ("request", &entry.exchange.request)
        } else {
            ("response", &entry.exchange.response)
        };
        let name = format!("kuro-{name}-{}.{}", query.id, contents::extension(message));
        attachment("application/octet-stream", &name, message.unpacked())
    })
    .await
}

#[derive(Deserialize)]
struct HarQuery {
    id: Option<u64>,
}

/// All requests, or one, as an HTTP Archive.
async fn download_har(State(app): State<App>, Query(query): Query<HarQuery>) -> Response {
    let task = tokio::task::spawn_blocking(move || {
        let requests = lock(&app.reader.requests);
        let wanted =
            (requests.iter()).filter(|(id, _)| query.id.is_none_or(|wanted| wanted == *id));
        serde_json::to_vec(&contents::har(wanted.map(|(_, entry)| entry)))
    });
    let Ok(Ok(data)) = task.await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let name = format!("kuro-{}.har", Utc::now().format("%Y%m%d-%H%M%S"));
    attachment(JSON, &name, data)
}

async fn clear_requests(State(app): State<App>) -> StatusCode {
    lock(&app.reader.requests).clear();
    StatusCode::NO_CONTENT
}

/// Opens a browser window whose traffic can be read.
async fn open_window(State(app): State<App>) -> StatusCode {
    let task = tokio::task::spawn_blocking(move || app.reader.open_window());
    match task.await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(browser::Error::NotFound)) => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn websocket(
    State(app): State<App>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if !is_same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match upgrade {
        Ok(upgrade) => upgrade
            .max_message_size(MAX_INCOMING)
            .max_frame_size(MAX_INCOMING)
            .on_upgrade(move |socket| stream(socket, app)),
        Err(rejection) => rejection.into_response(),
    }
}

#[derive(Serialize)]
struct Push<'a> {
    r#type: &'static str,
    #[serde(flatten)]
    snapshot: &'a Snapshot,
}

/// Sends the current snapshot, and then each new one. A client that falls
/// behind skips snapshots instead of building up a queue.
async fn stream(mut socket: WebSocket, mut app: App) {
    app.rx.mark_changed();
    loop {
        tokio::select! {
            // The block drops the guard, which must not be held across an await.
            () = async { drop(app.stop.wait_for(|stop| *stop).await) } => break,
            changed = app.rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let snapshot = app.rx.borrow_and_update().clone();
                let push = Push { r#type: "snapshot", snapshot: &snapshot };
                let Ok(text) = serde_json::to_string(&push) else { break };
                if !matches!(timeout(SEND_TIMEOUT, socket.send(Message::text(text))).await, Ok(Ok(()))) {
                    return;
                }
            }
            // Pings are answered by the library while the socket is read.
            message = socket.recv() => match message {
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
        }
    }
    let _ = timeout(
        Duration::from_millis(500),
        socket.send(Message::Close(None)),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::capture::CaptureMode;
    use crate::daemon::{Kpis, Status};
    use crate::mapper::Flow;
    use crate::packets::PacketStore;

    fn snapshot() -> Snapshot {
        let now = Utc::now();
        Snapshot {
            status: Status {
                version: "test".into(),
                running: true,
                mode: CaptureMode::Socket,
                mode_note: None,
                lang: "en".into(),
                started_at: now,
                uptime_secs: 0,
                kpis: Kpis::default(),
            },
            flows: vec![Flow {
                id: "TCP|192.0.2.1:80|*".into(),
                protocol: Protocol::Tcp,
                local_ip: "192.0.2.1".into(),
                local_port: 80,
                remote_ip: None,
                remote_port: None,
                state: "LISTEN".into(),
                listening: true,
                pid: Some(1),
                process: Some("app.exe".into()),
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
            }],
            alerts: Vec::new(),
            history: Arc::default(),
        }
    }

    fn store() -> SharedStore {
        let mut store = PacketStore::new(1 << 20);
        for (from, payload) in [(1024, "GET /hello HTTP/1.1\r\n\r\n"), (9, "other")] {
            store.push(StoredPacket {
                seq: 0,
                ts: Utc::now(),
                transport: Transport::Tcp,
                src: SocketAddr::from(([198, 51, 100, 7], from)),
                dst: SocketAddr::from(([192, 0, 2, 1], if from == 9 { 81 } else { 80 })),
                len: 40,
                flags: 0,
                payload_at: 0,
                header_len: 0,
                data: payload.as_bytes().into(),
            });
        }
        Arc::new(std::sync::Mutex::new(store))
    }

    fn reader() -> Arc<Reader> {
        Reader::start(&store(), &Config::default().contents)
    }

    struct Server {
        port: u16,
        stop: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<anyhow::Result<()>>,
        _tx: watch::Sender<Arc<Snapshot>>,
    }

    async fn start() -> Server {
        let mut cfg = Config::default();
        cfg.web.port = 0;
        let listener = bind(&cfg).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = watch::channel(Arc::new(snapshot()));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let shutdown = async { drop(stopped.await) };
        let task = tokio::spawn(serve(
            Arc::new(cfg),
            listener,
            rx,
            store(),
            reader(),
            shutdown,
        ));
        Server {
            port,
            stop,
            task,
            _tx: tx,
        }
    }

    impl Server {
        async fn raw(&self, request: String) -> String {
            let mut socket = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).into_owned()
        }

        async fn get(&self, path: &str) -> String {
            self.raw(format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                self.port
            ))
            .await
        }

        async fn upgrade(&self, origin: &str) -> (TcpStream, String) {
            let mut socket = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
            let request = format!(
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{origin}Connection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                self.port
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut data = Vec::new();
            let mut chunk = [0; 4096];
            // Until the headers are complete and, after an upgrade, the first snapshot arrived.
            loop {
                let read = socket.read(&mut chunk).await.unwrap();
                data.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&data);
                let upgraded = text.starts_with("HTTP/1.1 101");
                if read == 0
                    || (text.contains("\r\n\r\n") && !upgraded)
                    || text.contains("\"alerts\":[]}")
                {
                    return (socket, text.into_owned());
                }
            }
        }
    }

    #[test]
    fn only_loopback_hosts_are_local() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:8787",
            "localhost:1",
            "LOCALHOST",
            "[::1]",
            "[::1]:80",
        ] {
            assert!(is_loopback_authority(host), "{host}");
        }
        for host in [
            "",
            "example.com",
            "127.0.0.1.evil.example",
            "localhost.evil.example:8787",
            "127.0.0.1@evil.example",
            "evil.example:80@127.0.0.1",
            "192.168.0.1:8787",
            "0.0.0.0",
            "[::1",
            "[::1]evil",
            "[::2]",
            "127.0.0.1:x",
            "127.0.0.1:80:80",
            "::1",
        ] {
            assert!(!is_loopback_authority(host), "{host}");
        }
    }

    #[tokio::test]
    async fn serves_assets_and_api_with_security_headers() {
        let server = start().await;
        for path in [
            "/",
            "/styles.css",
            "/app.js",
            "/locales/en.json",
            "/locales/tr.json",
            "/locales/de.json",
            "/api/status",
            "/api/flows",
            "/api/alerts",
        ] {
            let response = server.get(path).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{path}: {response}");
            assert!(
                response.contains("content-security-policy: default-src 'none'"),
                "{path}"
            );
        }
        for path in ["/missing", "/locales/fr.json", "/locales/..%2Fen.json"] {
            let response = server.get(path).await;
            assert!(response.starts_with("HTTP/1.1 404"), "{path}");
            assert!(
                response.contains("x-content-type-options: nosniff"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_foreign_hosts_and_writes() {
        let server = start().await;
        for (request, status) in [
            ("GET / HTTP/1.1\r\nHost: evil.example\r\n", 403),
            ("GET /missing HTTP/1.1\r\nHost: evil.example\r\n", 403),
            ("GET /api/flows HTTP/1.0\r\n", 403),
            ("POST /api/flows HTTP/1.1\r\nHost: localhost\r\n", 405),
            ("DELETE /missing HTTP/1.1\r\nHost: localhost\r\n", 405),
        ] {
            let response = server
                .raw(format!("{request}Connection: close\r\n\r\n"))
                .await;
            assert!(
                response.contains(&format!(" {status} ")),
                "{request}: {response}"
            );
            assert!(response.contains("content-security-policy"), "{request}");
        }
    }

    #[tokio::test]
    async fn export_checks_its_parameters() {
        let server = start().await;
        let csv = server
            .get("/api/export?format=csv&kind=flows&id=TCP%7C192.0.2.1%3A80%7C*")
            .await;
        assert!(csv.starts_with("HTTP/1.1 200"), "{csv}");
        assert!(csv.contains("content-disposition: attachment; filename=\"kuro-flows-"));
        assert!(csv.contains("app.exe"));
        assert!(
            server
                .get("/api/export?format=json&kind=alerts")
                .await
                .ends_with("[]")
        );
        for (query, status) in [
            ("format=xml&kind=flows", 400),
            ("format=csv", 400),
            ("", 400),
            ("format=csv&kind=flows&id=nope", 404),
        ] {
            let response = server.get(&format!("/api/export?{query}")).await;
            assert!(
                response.contains(&format!(" {status} ")),
                "{query}: {response}"
            );
        }
    }

    #[tokio::test]
    async fn packet_contents_are_served_per_flow() {
        let server = start().await;
        let id = "id=TCP%7C192.0.2.1%3A80%7C*";
        let list = server.get(&format!("/api/packets?{id}")).await;
        assert!(list.contains("\"info\":\"GET /hello HTTP/1.1\""), "{list}");
        assert!(list.contains("\"outgoing\":false") && !list.contains("other"));
        assert!(
            server
                .get(&format!("/api/packets?{id}&after=1"))
                .await
                .ends_with("[]")
        );
        let packet = server.get("/api/packet?seq=1").await;
        assert!(packet.contains("\"hex\":\"474554202f") && packet.contains("\"text\":\"GET"));
        let file = server.get(&format!("/api/pcap?{id}")).await;
        assert!(file.contains(".pcap\"") && file.contains("GET /hello") && !file.contains("other"));
        for (path, status) in [
            ("/api/packets?id=nope", 404),
            ("/api/packets", 400),
            ("/api/pcap?id=nope", 404),
            ("/api/packet?seq=99", 404),
            ("/api/packet?seq=x", 400),
        ] {
            let response = server.get(path).await;
            assert!(
                response.contains(&format!(" {status} ")),
                "{path}: {response}"
            );
        }
    }

    #[tokio::test]
    async fn websocket_checks_origin_and_stops_with_the_server() {
        let server = start().await;
        let port = server.port;
        for origin in [
            "http://evil.example",
            "null",
            "https://127.0.0.1",
            "http://127.0.0.1:1",
        ] {
            let (_, response) = server.upgrade(&format!("Origin: {origin}\r\n")).await;
            assert!(response.starts_with("HTTP/1.1 403"), "{origin}: {response}");
        }
        let (socket, response) = server
            .upgrade(&format!("Origin: http://127.0.0.1:{port}\r\n"))
            .await;
        assert!(
            response.contains("{\"type\":\"snapshot\",\"status\":"),
            "{response}"
        );
        server.stop.send(()).unwrap();
        let stopped = timeout(Duration::from_secs(4), server.task).await;
        stopped
            .expect("shutdown must not wait for clients")
            .unwrap()
            .unwrap();
        drop(socket);
    }

    #[tokio::test]
    async fn a_busy_port_is_reported() {
        let server = start().await;
        let mut cfg = Config::default();
        cfg.web.port = server.port;
        let error = bind(&cfg).await.unwrap_err();
        assert!(error.to_string().contains("already in use"), "{error}");
        cfg.web.host = "0.0.0.0".into();
        assert!(bind(&cfg).await.is_err());
    }
}
