# KURO

KURO shows which processes on your computer are using the network. It collects connections, listening ports and alerts in the background and presents them in a dashboard at `http://127.0.0.1:8787`. It runs entirely on your machine.

[![KURO in action: live connections, traffic per app, packet contents and alerts](docs/kuro.webp)](docs/kuro.mp4)

<sub>Demo with made-up data. Select it to open the full-quality video.</sub>

- Maps each connection to its process, Windows service, PID, executable, state and port
- Shows the names of remote servers, learned from DNS, TLS and HTTP traffic
- Explains in plain language what a connection is doing, step by step
- Opens any connection down to its packets: text, hex and headers, with a `.pcap` download for Wireshark
- Lists web requests with headers and content, including HTTPS from a separate browser window you open for it
- Charts traffic live and groups it by app
- Lists locked ports: ports held by a process that is listening on or bound to them
- Raises alerts from rules you configure: external addresses, high transfer rates, watched ports, unusual DNS queries and passwords sent without encryption
- Keeps a local JSONL history and exports to JSON or CSV
- Speaks English, Turkish and German in both the CLI and the dashboard

The terminal is for setup and starting. Everyday use happens in the browser.

## System requirements

| | Minimum | Recommended |
|---|---|---|
| Operating system | Windows 10 (64-bit) | Windows 11 (64-bit) |
| Memory | 4 GB | 8 GB |
| Free disk space | 2 GB for building | 4 GB, with room for logs and exports |
| Build tools | Current stable Rust, MSVC C++ build tools | The same |
| Capture driver | None (socket mode) | [Npcap](https://npcap.com/#download) (packet capture) |
| Privileges | Standard user | Administrator, if Npcap is restricted to administrators or you want details of protected processes |
| Browser | A current version of Edge, Chrome or Firefox | The same |

KURO is developed for Windows first. The code is written to be portable to Linux and macOS, where packet capture uses libpcap and needs its headers at build time. Those platforms are untested.

## Quick start

```powershell
git clone https://github.com/Xregennn/kuro.git
cd kuro
cargo build --release
.\target\release\kuro.exe setup
.\target\release\kuro.exe
```

To see packet contents, install [Npcap](https://npcap.com/#download) first. KURO finds it at startup.

Then open <http://127.0.0.1:8787>. Press Ctrl+C in the terminal to stop.

The commands below assume `kuro` is on your `PATH`. `kuro setup` is optional: without a `kuro.toml`, KURO uses its defaults.

## Usage

| Command | Purpose |
|---|---|
| `kuro` | Collect and serve the dashboard |
| `kuro web --port 8790 --open` | The same, on another port, and open the browser |
| `kuro setup` | Create `kuro.toml`; add `--force` to overwrite an existing file |
| `kuro status` | Show the status of the running instance; add `--port` if it uses another port |
| `kuro daemon --duration 60` | Collect without the dashboard; omit `--duration` to run until Ctrl+C |
| `kuro export --format csv --output exports/flows.csv` | Export the current connections |
| `kuro export --format json --output exports/alerts.json --kind alerts --source history` | Export alerts from the log |

`--lang en|tr|de` and `--config <path>` work with every command. `kuro export` also accepts `--id <flow id>` and `--limit <n>`. Run `kuro --help` for the full list.

You can also export from the dashboard, including a single connection from its details panel.

## Capture modes

KURO captures packets when Npcap is installed and uses socket mode otherwise. You do not need the Npcap SDK or a special build.

| | Packet capture | Socket mode |
|---|---|---|
| Needs Npcap | Yes | No |
| Processes, ports, connection states | Yes | Yes |
| Total traffic chart | Yes | Yes |
| Bytes and packets per connection | Yes | No |
| Server names and DNS queries | Yes | No |
| Packet contents and `.pcap` download | Yes | No |
| Web requests | Yes | No |
| High transfer rate, DNS and exposed password rules | Active | Inactive |

**Packet capture** covers the main network interface and, on Windows, connections between programs on the same computer. If the interface cannot be opened, KURO falls back to socket mode and the dashboard states the reason.

**Socket mode** reads the operating system's connection table and works without a driver or administrator rights. Its traffic totals come from the network interface counters.

To build without capture support, use `cargo build --release --no-default-features`.

### What you can read in a packet

- **Unencrypted traffic**, such as HTTP and DNS, is shown as text.
- **Encrypted traffic**, such as HTTPS, stays encrypted. KURO shows the server name and the raw bytes. It does not break the encryption and can only read connections whose keys it has been given.

### Reading HTTPS requests

In the **Requests** view, **Open readable browser** starts a separate Chrome, Edge, Brave or Chromium window with an empty profile. That window shares its connection keys with KURO, so its requests appear in the list with headers and content. You can save them as a HAR file or copy one as a cURL command. Your normal browser is not touched, and the profile and keys are deleted when the window or KURO closes.

For your own programs, set `key_log` under `[contents]` to the file they write through `SSLKEYLOGFILE`.

### Connections without a process

Very short connections can end before the system reports who opened them. KURO checks the owner as soon as it sees the first packet and remembers it for a minute, so few are missed. A TCP connection that was already closing when KURO started has no owner any more and is listed as a closed connection.

## Configuration

`kuro setup` writes `kuro.toml` to the current directory. [`kuro.toml.example`](kuro.toml.example) documents every key and its default.

| Section | Controls |
|---|---|
| `language` | Interface language |
| `[capture]` | Mode, interface, retention, flow limit and memory for packet contents |
| `[contents]` | Memory for web requests, browser and key log |
| `[daemon]` | Update interval, log path and log size |
| `[web]` | Loopback address, port and optional asset directory |
| `[rules]` | Alert cooldown, plus one subsection per rule |

Unknown keys and invalid values are reported as errors at startup.

## Languages

KURO supports English (`en`), Turkish (`tr`) and German (`de`). It uses the first language it finds in this order:

1. `--lang`
2. `language` in `kuro.toml`
3. The `KURO_LANG` environment variable
4. English

The dashboard has its own language switcher. Translations live in `locales/`, and all three files share the same keys.

## Privacy and security

- **Loopback only.** The server binds to a loopback address. The configuration rejects any other host.
- **Request checks.** Requests with a foreign `Host` header and WebSocket connections from a foreign `Origin` are refused, which guards against DNS rebinding and other websites reading your data.
- **Nearly read-only API.** The HTTP interface cannot change settings or connections. Its only two actions open the readable browser and clear the request list, and other websites cannot trigger them.
- **No telemetry.** KURO makes no external requests of its own. The dashboard loads no fonts, scripts or images from elsewhere.
- **Packet contents stay in memory.** They are never written to the log, the oldest are dropped at 64 MB, and all are gone when KURO stops. Set `packet_memory_mb = 0` to keep none. A `.pcap` file is only created when you download it, and it can contain passwords from unencrypted traffic.
- **Web requests stay in memory** too, up to 64 MB. They can contain passwords and session cookies, so take care with saved HAR files and cURL commands. Set `memory_mb = 0` under `[contents]` to turn this off.
- **Local files.** History is stored unencrypted in `kuro.jsonl`. The log and exports contain process names and IP addresses, so review them before sharing.

There is no login: any program running on your computer can read the dashboard, including packet contents and web requests, while KURO is running. Capture traffic only on networks where you are allowed to.

## Project layout

```text
kuro/
├── Cargo.toml
├── docs/                 Demo video
├── kuro.toml.example     Documented default configuration
├── locales/              en.json, tr.json, de.json
├── src/
│   ├── main.rs           CLI
│   ├── i18n.rs           Translations and language selection
│   ├── config.rs         Configuration and validation
│   ├── capture.rs        Packet parsing, capture and socket fallback
│   ├── npcap.rs          Npcap, loaded at run time
│   ├── packets.rs        Packet memory, decoding and pcap files
│   ├── requests.rs       Web requests, rebuilt from packets
│   ├── tls.rs            TLS decryption with known keys
│   ├── http.rs           HTTP/1, HTTP/2 and WebSocket
│   ├── hpack.rs          HTTP/2 header compression
│   ├── contents.rs       Bodies and HAR files
│   ├── browser.rs        The readable browser window
│   ├── owners.rs         Socket owners and Windows services
│   ├── mapper.rs         Flow, process and port mapping
│   ├── rules.rs          Alert rules
│   ├── daemon.rs         Collection loop and JSONL log
│   ├── export.rs         JSON and CSV export
│   └── web.rs            HTTP API, WebSocket and dashboard assets
└── web/                  index.html, styles.css, app.js
```

## License

[MIT](LICENSE)
