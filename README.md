# KURO

KURO shows which processes on your computer are using the network. It collects connections, listening ports and alerts in the background and presents them in a dashboard at `http://127.0.0.1:8787`. It runs entirely on your machine.

- Maps each connection to its process, PID, executable, state and port
- Lists locked ports: ports held by a process that is listening on or bound to them
- Raises alerts from rules you configure: external addresses, high transfer rates, watched ports and unusual DNS queries
- Keeps a local JSONL history and exports to JSON or CSV
- Speaks English, Turkish and German in both the CLI and the dashboard

The terminal is for setup and starting. Everyday use happens in the browser.

## System requirements

| | Minimum | Recommended |
|---|---|---|
| Operating system | Windows 10 (64-bit) | Windows 11 (64-bit) |
| Memory | 4 GB | 8 GB |
| Free disk space | 2 GB for building | 4 GB, with room for logs and exports |
| Build tools | Current stable Rust, MSVC C++ build tools | The same, plus the Npcap SDK for packet capture |
| Capture driver | None (socket mode) | Npcap runtime (packet capture) |
| Privileges | Standard user | Administrator, if Npcap is restricted to administrators or you want details of protected processes |
| Browser | A current version of Edge, Chrome or Firefox | The same |

KURO is developed for Windows first. The code is written to be portable to Linux and macOS, where packet capture uses libpcap instead of Npcap.

## Quick start

```powershell
git clone https://github.com/Xregennn/kuro.git
cd kuro
cargo build --release
.\target\release\kuro.exe setup
.\target\release\kuro.exe
```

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

| | Socket mode | Packet capture |
|---|---|---|
| Build | Default | `--features pcap` |
| Needs Npcap | No | Yes |
| Processes, ports, connection states | Yes | Yes |
| Bytes and packets per flow | No | Yes |
| DNS names | No | Yes |
| Hex preview | No | Yes |
| High transfer rate and DNS rules | Inactive | Active |

**Socket mode** is what the default build uses. It reads the operating system's connection table and works without Npcap or administrator rights. It has no per-flow bytes, DNS names or hex previews, and KURO shows those fields as unavailable. Connections that open and close between two updates can be missed. The overall packet rate comes from the network interface counters.

**Packet capture** needs two things on Windows:

1. At build time, the [Npcap SDK](https://npcap.com/#download), with its `Lib\x64` directory on `LIB`:

   ```powershell
   $env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
   cargo build --release --features pcap
   ```

2. At run time, the Npcap runtime from the same page.

If the runtime is missing or the interface cannot be opened, KURO falls back to socket mode automatically and the dashboard states the reason.

## Configuration

`kuro setup` writes `kuro.toml` to the current directory. [`kuro.toml.example`](kuro.toml.example) documents every key and its default.

| Section | Controls |
|---|---|
| `language` | Interface language |
| `[capture]` | Mode, interface, retention and flow limit |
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
- **Read-only API.** The HTTP interface accepts only `GET` and cannot change settings or connections.
- **No telemetry.** KURO makes no external requests. The dashboard loads no fonts, scripts or images from elsewhere.
- **Local files.** History is stored unencrypted in `kuro.jsonl`. The log and exports contain process names and IP addresses, so review them before sharing.

There is no login: any program running on your computer can read the dashboard while KURO is running. Capture traffic only on networks where you are allowed to.

## Project layout

```text
kuro/
├── Cargo.toml
├── build.rs              Delay-loads the Npcap library on Windows
├── kuro.toml.example     Documented default configuration
├── locales/              en.json, tr.json, de.json
├── src/
│   ├── main.rs           CLI
│   ├── i18n.rs           Translations and language selection
│   ├── config.rs         Configuration and validation
│   ├── capture.rs        Packet parsing, capture and socket fallback
│   ├── mapper.rs         Flow, process and port mapping
│   ├── rules.rs          Alert rules
│   ├── daemon.rs         Collection loop and JSONL log
│   ├── export.rs         JSON and CSV export
│   └── web.rs            HTTP API, WebSocket and dashboard assets
└── web/                  index.html, styles.css, app.js
```

## License

[MIT](LICENSE)
