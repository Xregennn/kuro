//! KURO: local network observability with a web dashboard.
//!
//! The terminal only sets up, starts and queries KURO; everything else happens
//! in the dashboard. All output is localized.

mod browser;
mod capture;
mod config;
mod contents;
mod daemon;
mod export;
mod hpack;
mod http;
mod i18n;
mod mapper;
#[cfg(all(windows, feature = "pcap"))]
mod npcap;
mod owners;
mod packets;
mod requests;
mod rules;
mod tls;
mod web;

use std::ffi::OsString;
use std::fmt::Display;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Local;
use clap::builder::StyledStr;
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Arg, ArgAction, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use tokio::sync::watch;

use crate::capture::CaptureMode;
use crate::config::{Config, ConfigError};
use crate::daemon::{Daemon, Snapshot, Status};
use crate::i18n::{Lang, LocalizedError, t, tf};

/// How long open dashboard connections may delay the exit.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

// Descriptions are added by `localize`, so that they follow the language.
#[derive(Parser)]
#[command(name = "kuro", version)]
struct Cli {
    #[arg(long, global = true, value_enum, value_name = "LANG")]
    lang: Option<Lang>,
    #[arg(long, global = true, value_name = "PATH", default_value = "kuro.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Web(WebArgs),
    Daemon {
        #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..=31_536_000))]
        duration: Option<u64>,
    },
    Setup {
        #[arg(long)]
        force: bool,
    },
    Status {
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
    },
    Export(ExportArgs),
    Help {
        command: Option<String>,
    },
}

#[derive(clap::Args, Default)]
struct WebArgs {
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(long)]
    open: bool,
}

#[derive(clap::Args)]
struct ExportArgs {
    #[arg(long, value_enum, value_name = "FORMAT")]
    format: Format,
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
    #[arg(long, value_enum, value_name = "KIND", default_value_t = Kind::Flows)]
    kind: Kind,
    #[arg(long, value_enum, value_name = "SOURCE", default_value_t = Source::Live)]
    source: Source,
    #[arg(long, value_name = "ID")]
    id: Option<String>,
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    limit: Option<u32>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Csv,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Kind {
    Flows,
    Alerts,
}

#[derive(Clone, Copy, ValueEnum)]
enum Source {
    Live,
    History,
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let (flag, config_path) = scan_args(&args);
    let lang = config::resolve_language(flag, config::peek_language(&config_path));

    let mut command = localize(Cli::command(), "kuro", lang);
    let cli = match command
        .try_get_matches_from_mut(args)
        .and_then(|matches| Cli::from_arg_matches(&matches))
    {
        Ok(cli) => cli,
        Err(e) => return usage_error(&e, lang),
    };

    let result = match cli.command {
        None => run_web(&cli.config, &WebArgs::default(), lang),
        Some(Command::Web(args)) => run_web(&cli.config, &args, lang),
        Some(Command::Daemon { duration }) => run_daemon(&cli.config, duration, lang),
        Some(Command::Setup { force }) => run_setup(&cli.config, force, cli.lang, lang),
        Some(Command::Status { port }) => run_status(&cli.config, port, lang),
        Some(Command::Export(args)) => run_export(&cli.config, &args, lang),
        Some(Command::Help { command: name }) => return print_help(command, name, lang),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            print_error(&describe(&e, lang), lang);
            ExitCode::FAILURE
        }
    }
}

/// Prints a line. A closed pipe is not worth a panic.
fn say(line: impl Display) {
    let _ = writeln!(io::stdout(), "{line}");
}

fn print_error(message: &str, lang: Lang) {
    let _ = writeln!(io::stderr(), "{}: {message}", t(lang, "error.prefix"));
}

/// The message of an error in the user's language, where one exists.
fn describe(error: &anyhow::Error, lang: Lang) -> String {
    if let Some(e) = error.downcast_ref::<LocalizedError>() {
        e.render(lang)
    } else if let Some(e) = error.downcast_ref::<ConfigError>() {
        e.render(lang)
    } else {
        format!("{error:#}")
    }
}

// ---------------------------------------------------------------- arguments

/// Finds `--lang` and `--config` before clap runs, since help and usage errors
/// already need the language.
fn scan_args(args: &[OsString]) -> (Option<Lang>, PathBuf) {
    let mut lang = None;
    let mut config = None;
    let mut args = args.iter().skip(1).map(|arg| arg.to_string_lossy());
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (&*arg, None),
        };
        if name != "--lang" && name != "--config" {
            continue;
        }
        let Some(value) = value.or_else(|| args.next().map(|value| value.into_owned())) else {
            break;
        };
        if name == "--lang" {
            lang = lang.or(value.parse().ok());
        } else {
            config = config.or(Some(PathBuf::from(value)));
        }
    }
    (lang, config.unwrap_or_else(|| "kuro.toml".into()))
}

/// Replaces all built-in clap texts, for the command and its subcommands.
fn localize(command: clap::Command, path: &str, lang: Lang) -> clap::Command {
    let is_root = !path.contains(' ');
    let name = command.get_name().to_owned();
    let required: String = command
        .get_arguments()
        .filter(|arg| arg.is_required_set())
        // `Arg` implements `Display`, but panics before clap has built the command.
        .filter_map(|arg| {
            Some(format!(
                " --{} <{}>",
                arg.get_long()?,
                arg.get_value_names()?.first()?
            ))
        })
        .collect();
    let has_positional = command.get_positionals().next().is_some();
    let mut usage = format!("{path} {}{required}", t(lang, "help.placeholder.options"));
    if is_root || has_positional {
        usage = format!("{usage} {}", t(lang, "help.placeholder.command"));
    }

    let mut template = format!(
        "{{about}}\n\n{}: {{usage}}\n\n",
        t(lang, "help.heading.usage")
    );
    if is_root {
        let heading = t(lang, "help.heading.commands");
        template += &format!("{heading}:\n{{subcommands}}\n\n");
    }
    if has_positional {
        let heading = t(lang, "help.heading.arguments");
        template += &format!("{heading}:\n{{positionals}}\n\n");
    }
    template += &format!("{}:\n{{options}}\n", t(lang, "help.heading.options"));

    let mut command = command
        .about(if is_root {
            t(lang, "help.about")
        } else {
            t(lang, &format!("help.cmd.{name}"))
        })
        .override_usage(usage)
        .help_template(template)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .mut_args(|arg| localize_arg(arg, lang))
        .mut_subcommands(|sub| {
            let path = format!("{path} {}", sub.get_name());
            localize(sub, &path, lang)
        })
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .help(t(lang, "help.opt.help")),
        );
    if is_root {
        command = command.arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .help(t(lang, "help.opt.version")),
        );
    }
    command
}

fn localize_arg(arg: Arg, lang: Lang) -> Arg {
    if arg.is_positional() {
        let name = t(lang, "help.placeholder.command").trim_matches(['[', ']']);
        return arg.value_name(name).help(t(lang, "help.cmd.help"));
    }
    let mut help = t(lang, &format!("help.opt.{}", arg.get_id())).to_owned();
    let takes_values = arg.get_action().takes_values();
    if takes_values {
        let possible: Vec<_> = arg
            .get_possible_values()
            .iter()
            .map(|value| value.get_name().to_owned())
            .collect();
        if !possible.is_empty() {
            let values = possible.join(", ");
            help += " ";
            help += &tf(lang, "help.possible_values", &[("values", &values)]);
        }
        if let [default] = arg.get_default_values() {
            help += " ";
            help += &tf(
                lang,
                "help.default",
                &[("value", &default.to_string_lossy())],
            );
        }
    }
    // clap rejects these two settings on flags.
    arg.help(StyledStr::from(help))
        .hide_default_value(takes_values)
        .hide_possible_values(takes_values)
}

/// `kuro help [COMMAND]`.
fn print_help(mut command: clap::Command, name: Option<String>, lang: Lang) -> ExitCode {
    command.build();
    let target = match &name {
        None => Some(&mut command),
        Some(name) => command.find_subcommand_mut(name),
    };
    if let Some(target) = target {
        let _ = write!(io::stdout(), "{}", target.render_help());
        return ExitCode::SUCCESS;
    }
    let name = name.unwrap_or_default();
    usage_failure(&tf(lang, "error.unknown_command", &[("arg", &name)]), lang)
}

fn usage_failure(message: &str, lang: Lang) -> ExitCode {
    print_error(message, lang);
    let _ = writeln!(io::stderr(), "{}", t(lang, "error.help_hint"));
    ExitCode::from(2)
}

/// Handles clap's result for `--help`, `--version` and invalid command lines.
fn usage_error(error: &clap::Error, lang: Lang) -> ExitCode {
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = write!(io::stdout(), "{}", error.render());
        return ExitCode::SUCCESS;
    }
    let context = |kind| match error.get(kind) {
        Some(ContextValue::String(text)) => text.clone(),
        Some(ContextValue::Strings(texts)) => texts.join(", "),
        _ => String::new(),
    };
    let arg = context(ContextKind::InvalidArg);
    let value = context(ContextKind::InvalidValue);
    let with_arg = |key| tf(lang, key, &[("arg", &arg)]);
    let message = match error.kind() {
        ErrorKind::InvalidSubcommand => {
            let name = context(ContextKind::InvalidSubcommand);
            tf(lang, "error.unknown_command", &[("arg", &name)])
        }
        ErrorKind::UnknownArgument => with_arg("error.unknown_argument"),
        ErrorKind::MissingRequiredArgument => with_arg("error.missing_argument"),
        ErrorKind::ArgumentConflict => with_arg("error.argument_conflict"),
        ErrorKind::NoEquals | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            with_arg("error.missing_value")
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            if value.is_empty() {
                with_arg("error.missing_value")
            } else if arg.starts_with("--lang") {
                tf(lang, "error.invalid_language", &[("value", &value)])
            } else {
                let params = [("value", value.as_str()), ("arg", arg.as_str())];
                tf(lang, "error.invalid_value", &params)
            }
        }
        _ => t(lang, "error.invalid_arguments").to_owned(),
    };
    usage_failure(&message, lang)
}

// ------------------------------------------------------------ configuration

/// Loads the file, or the defaults if there is none. Returns whether it exists.
fn load_config(path: &Path, port: Option<u16>) -> Result<(Config, bool)> {
    let loaded = Config::load(path)?;
    let found = loaded.is_some();
    let mut config = loaded.unwrap_or_default();
    if let Some(port) = port {
        config.web.port = port;
        config.validate(&path.display().to_string())?;
    }
    Ok((config, found))
}

// ------------------------------------------------------------- web and daemon

fn run_web(path: &Path, args: &WebArgs, lang: Lang) -> Result<()> {
    let (config, found) = load_config(path, args.port)?;
    let config = Arc::new(config);
    run_async(async {
        let mut shutdown = shutdown_signal()?;
        // Bind first: nothing may claim to be running if the port is taken.
        let listener = web::bind(&config)
            .await
            .map_err(|e| bind_error(e, &config))?;
        announce(path, found, lang);
        let daemon = start_daemon(&config, lang).await?;

        let url = config.web.url();
        say(tf(lang, "cli.dashboard", &[("url", &url)]));
        print_mode(&daemon.latest(), &config, lang);
        say(t(lang, "cli.stop_hint"));

        let mut stop = shutdown.clone();
        let mut server = tokio::spawn(web::serve(
            Arc::clone(&config),
            listener,
            daemon.subscribe(),
            daemon.packets(),
            daemon.reader(),
            async move {
                let _ = stop.wait_for(|stop| *stop).await;
            },
        ));
        if args.open && open_browser(&url).is_err() {
            say(tf(lang, "cli.open_failed", &[("url", &url)]));
        }

        let result = tokio::select! {
            result = &mut server => result
                .unwrap_or_else(|e| Err(e.into()))
                .map_err(|e| server_error(&e)),
            _ = shutdown.wait_for(|stop| *stop) => {
                say(t(lang, "cli.stopping"));
                // Open dashboards must not keep the process alive.
                if tokio::time::timeout(SHUTDOWN_GRACE, &mut server).await.is_err() {
                    server.abort();
                }
                Ok(())
            }
        };
        finish(daemon, lang).await;
        result
    })
}

fn server_error(error: &anyhow::Error) -> anyhow::Error {
    let reason = format!("{error:#}");
    LocalizedError::new("error.server_failed", &[("reason", &reason)]).into()
}

fn run_daemon(path: &Path, duration: Option<u64>, lang: Lang) -> Result<()> {
    let (config, found) = load_config(path, None)?;
    let config = Arc::new(config);
    run_async(async {
        let mut shutdown = shutdown_signal()?;
        announce(path, found, lang);
        let daemon = start_daemon(&config, lang).await?;
        say(t(lang, "cli.daemon_started"));
        print_mode(&daemon.latest(), &config, lang);
        if let Some(seconds) = duration {
            let seconds = seconds.to_string();
            say(tf(lang, "cli.daemon_duration", &[("seconds", &seconds)]));
        }
        say(t(lang, "cli.stop_hint"));

        let elapsed = async {
            match duration {
                Some(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = elapsed => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
        say(t(lang, "cli.stopping"));
        finish(daemon, lang).await;
        Ok(())
    })
}

fn run_async(task: impl Future<Output = Result<()>>) -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(task);
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

fn announce(path: &Path, config_found: bool, lang: Lang) {
    let version = env!("CARGO_PKG_VERSION");
    say(tf(lang, "cli.starting", &[("version", version)]));
    if !config_found {
        let path = path.display().to_string();
        say(tf(lang, "cli.config_defaults", &[("path", &path)]));
    }
}

fn mode_name(mode: CaptureMode, lang: Lang) -> &'static str {
    match mode {
        CaptureMode::Pcap => t(lang, "mode.pcap"),
        CaptureMode::Socket => t(lang, "mode.socket"),
    }
}

fn print_mode(snapshot: &Snapshot, config: &Config, lang: Lang) {
    let mode = mode_name(snapshot.status.mode, lang);
    say(tf(lang, "cli.mode", &[("mode", mode)]));
    if let Some(note) = &snapshot.status.mode_note {
        say(t(lang, note));
    }
    let path = config.daemon.log_path.display().to_string();
    say(tf(lang, "cli.log", &[("path", &path)]));
}

async fn start_daemon(config: &Arc<Config>, lang: Lang) -> Result<Daemon> {
    let config = Arc::clone(config);
    tokio::task::spawn_blocking(move || {
        Daemon::start(&config, lang, move |e| print_error(&e.render(lang), lang))
    })
    .await?
}

/// Stops collecting, which flushes the log, and prints a summary.
async fn finish(daemon: Daemon, lang: Lang) {
    let snapshot = daemon.latest();
    let _ = tokio::task::spawn_blocking(move || drop(daemon)).await;
    let flows = snapshot.flows.len().to_string();
    let alerts = snapshot.alerts.len().to_string();
    let params = [("flows", flows.as_str()), ("alerts", alerts.as_str())];
    say(tf(lang, "cli.summary", &params));
    say(t(lang, "cli.stopped"));
}

/// Turns true when the user or the system asks the process to stop.
fn shutdown_signal() -> Result<watch::Receiver<bool>> {
    let (sender, receiver) = watch::channel(false);
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let mut interrupt = windows::ctrl_c()?;
        let mut break_key = windows::ctrl_break()?;
        let mut close = windows::ctrl_close()?;
        let mut system = windows::ctrl_shutdown()?;
        tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = break_key.recv() => {}
                _ = close.recv() => {}
                _ = system.recv() => {}
            }
            sender.send_replace(true);
        });
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
            sender.send_replace(true);
        });
    }
    Ok(receiver)
}

fn bind_error(error: anyhow::Error, config: &Config) -> anyhow::Error {
    if error.is::<LocalizedError>() {
        return error;
    }
    let in_use = error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|e| e.kind() == io::ErrorKind::AddrInUse);
    if in_use {
        return LocalizedError::new("error.port_in_use", &[("port", &config.web.port)]).into();
    }
    let address = format!("{}:{}", config.web.host, config.web.port);
    let reason = format!("{error:#}");
    LocalizedError::new(
        "error.bind_failed",
        &[("address", &address), ("reason", &reason)],
    )
    .into()
}

/// Opens a URL with the system handler. No shell is involved.
fn open_browser(url: &str) -> io::Result<()> {
    use std::process::{Command, Stdio};

    #[cfg(windows)]
    let mut command = {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let mut command = Command::new(Path::new(&root).join("System32").join("rundll32.exe"));
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

// --------------------------------------------------------------------- setup

fn run_setup(path: &Path, force: bool, flag: Option<Lang>, lang: Lang) -> Result<()> {
    let exists = path.exists();
    if exists && !force {
        return Err(LocalizedError::new("error.file_exists", &[("path", &path.display())]).into());
    }
    let choice = match flag {
        None if io::stdin().is_terminal() => prompt_language(lang)?,
        _ => lang,
    };
    export::write_file(path, config::example_with_language(choice).as_bytes())
        .map_err(|e| write_error(path, &e))?;

    let key = if exists {
        "setup.overwritten"
    } else {
        "setup.written"
    };
    say(tf(choice, key, &[("path", &path.display().to_string())]));
    say(tf(choice, "setup.language", &[("lang", choice.code())]));
    let url = Config::default().web.url();
    say(tf(choice, "setup.next", &[("url", &url)]));
    Ok(())
}

fn write_error(path: &Path, reason: &io::Error) -> LocalizedError {
    LocalizedError::new(
        "error.write_failed",
        &[("path", &path.display()), ("reason", reason)],
    )
}

/// Asks until the answer is valid. An empty answer or closed input means English.
fn prompt_language(lang: Lang) -> Result<Lang> {
    let mut input = io::stdin().lock();
    loop {
        let mut stdout = io::stdout();
        let _ = write!(stdout, "{}", t(lang, "setup.prompt_language"));
        let _ = stdout.flush();
        let mut line = String::new();
        input.read_line(&mut line)?;
        if line.trim().is_empty() {
            return Ok(Lang::En);
        }
        match line.parse() {
            Ok(choice) => return Ok(choice),
            Err(_) => say(t(lang, "setup.invalid_choice")),
        }
    }
}

// -------------------------------------------------------------------- status

fn run_status(path: &Path, port: Option<u16>, lang: Lang) -> Result<()> {
    let (config, _) = load_config(path, port)?;
    let status = fetch_status(&config)?;
    let kpis = &status.kpis;

    say(tf(lang, "status.running", &[("url", &config.web.url())]));
    let mut rows = vec![
        ("status.version", printable(&status.version)),
        ("status.mode", mode_name(status.mode, lang).to_owned()),
    ];
    if let Some(note) = &status.mode_note {
        rows.push(("status.note", t(lang, note).to_owned()));
    }
    let started = status.started_at.with_timezone(&Local);
    let (hours, rest) = (status.uptime_secs / 3_600, status.uptime_secs % 3_600);
    rows.extend([
        ("status.language", printable(&status.lang)),
        (
            "status.started",
            started.format("%Y-%m-%d %H:%M:%S").to_string(),
        ),
        (
            "status.uptime",
            format!("{hours:02}:{:02}:{:02}", rest / 60, rest % 60),
        ),
        ("status.processes", kpis.active_processes.to_string()),
        ("status.locked_ports", kpis.locked_ports.to_string()),
        ("status.packets", format!("{:.1}", kpis.packets_per_sec)),
        ("status.alerts", kpis.active_alerts.to_string()),
    ]);
    let width = rows
        .iter()
        .map(|(key, _)| t(lang, key).chars().count())
        .max()
        .unwrap_or(0);
    for (key, value) in rows {
        say(format!("  {:width$}  {value}", t(lang, key)));
    }
    Ok(())
}

/// Whatever answers on the port is not trusted with terminal control codes.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Asks the running instance for its status over plain HTTP.
fn fetch_status(config: &Config) -> Result<Status> {
    const TIMEOUT: Duration = Duration::from_secs(2);

    let port = config.web.port;
    let bad_response = || LocalizedError::new("error.bad_response", &[("port", &port)]);
    let stream = config
        .web
        .socket_addr()
        .and_then(|address| TcpStream::connect_timeout(&address, TIMEOUT).ok())
        .ok_or_else(|| LocalizedError::new("error.not_running", &[("port", &port)]))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let response = http_get(stream, port).map_err(|_| bad_response())?;
    let body = http_body(&response).ok_or_else(bad_response)?;
    Ok(serde_json::from_slice(&body).map_err(|_| bad_response())?)
}

/// Sends the request and reads until the server closes the connection.
fn http_get(mut stream: TcpStream, port: u16) -> io::Result<Vec<u8>> {
    const DEADLINE: Duration = Duration::from_secs(5);
    const MAX_RESPONSE: usize = 1024 * 1024;

    let request = format!(
        "GET /api/status HTTP/1.1\r\nHost: localhost:{port}\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    let started = Instant::now();
    let mut response = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        match stream.read(&mut buffer)? {
            0 => return Ok(response),
            len => response.extend_from_slice(&buffer[..len]),
        }
        if response.len() > MAX_RESPONSE || started.elapsed() > DEADLINE {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

/// The body of a complete `200` response with a known length or in chunks.
fn http_body(response: &[u8]) -> Option<Vec<u8>> {
    let split = response.windows(4).position(|bytes| bytes == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&response[..split]).ok()?;
    let mut body = &response[split + 4..];
    let mut lines = head.split("\r\n");
    let mut status_line = lines.next()?.split(' ');
    if !status_line.next()?.starts_with("HTTP/1.") || status_line.next()? != "200" {
        return None;
    }
    let header = |name: &str| {
        lines.clone().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut out = Vec::new();
        loop {
            let end = body.windows(2).position(|bytes| bytes == b"\r\n")?;
            let size = std::str::from_utf8(&body[..end]).ok()?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            body = &body[end + 2..];
            if size == 0 {
                return Some(out);
            }
            out.extend_from_slice(body.get(..size)?);
            body = body.get(size.checked_add(2)?..)?;
        }
    }
    match header("content-length") {
        Some(len) => body.get(..len.parse().ok()?).map(<[u8]>::to_vec),
        None => Some(body.to_vec()),
    }
}

// -------------------------------------------------------------------- export

fn run_export(path: &Path, args: &ExportArgs, lang: Lang) -> Result<()> {
    let (config, _) = load_config(path, None)?;
    let (mut flows, mut alerts) = match args.source {
        Source::Live => {
            say(t(lang, "export.collecting"));
            let snapshot = daemon::collect_once(&config, lang)?;
            (snapshot.flows, snapshot.alerts)
        }
        Source::History => {
            let log = &config.daemon.log_path;
            let mut history = export::read_history(log)?;
            let shown = log.display().to_string();
            say(tf(lang, "export.reading", &[("path", &shown)]));
            if history.skipped > 0 {
                let count = history.skipped.to_string();
                say(tf(lang, "export.skipped", &[("count", &count)]));
            }
            // Newest first, as in the live view.
            history.flows.reverse();
            history.alerts.reverse();
            (history.flows, history.alerts)
        }
    };

    if let Some(id) = &args.id {
        flows.retain(|flow| flow.id == *id);
        alerts.retain(|alert| alert.flow_id.as_deref() == Some(id));
        if args.kind == Kind::Flows && flows.is_empty() {
            return Err(LocalizedError::new("error.unknown_flow", &[("id", id)]).into());
        }
    }
    let limit = args.limit.map_or(usize::MAX, |limit| limit as usize);
    flows.truncate(limit);
    alerts.truncate(limit);

    let (count, data) = match args.kind {
        Kind::Flows => (
            flows.len(),
            match args.format {
                Format::Json => export::flows_to_json(&flows),
                Format::Csv => export::flows_to_csv(&flows),
            },
        ),
        Kind::Alerts => (
            alerts.len(),
            match args.format {
                Format::Json => export::alerts_to_json(&alerts),
                Format::Csv => export::alerts_to_csv(&alerts),
            },
        ),
    };
    let data = data.map_err(|e| {
        LocalizedError::new("error.export_failed", &[("reason", &format!("{e:#}"))])
    })?;
    export::write_file(&args.output, &data).map_err(|e| write_error(&args.output, &e))?;

    if count == 0 {
        say(t(lang, "export.empty"));
    }
    let count = count.to_string();
    let output = fs::canonicalize(&args.output).unwrap_or_else(|_| args.output.clone());
    let output = output.display().to_string();
    // Windows adds a `\\?\` prefix that is of no use to the reader.
    let output = output.strip_prefix(r"\\?\").unwrap_or(&output);
    say(tf(
        lang,
        "export.done",
        &[("count", &count), ("path", output)],
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_language_and_config_before_parsing() {
        let scan = |line: &str| {
            let args: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            scan_args(&args)
        };
        assert_eq!(
            scan("kuro export --lang de --config=a.toml"),
            (Some(Lang::De), "a.toml".into())
        );
        assert_eq!(scan("kuro --lang=xx"), (None, "kuro.toml".into()));
        assert_eq!(scan("kuro --lang"), (None, "kuro.toml".into()));
        assert_eq!(scan("kuro -- --lang tr"), (None, "kuro.toml".into()));
    }

    #[test]
    fn help_is_fully_localized() {
        localize(Cli::command(), "kuro", Lang::En).debug_assert();
        for lang in [Lang::Tr, Lang::De] {
            let mut command = localize(Cli::command(), "kuro", lang);
            command.build();
            let mut pages = vec![command.render_help().to_string()];
            for sub in command.get_subcommands_mut() {
                pages.push(sub.render_help().to_string());
            }
            assert_eq!(pages.len(), 7);
            for page in pages {
                assert!(page.contains(t(lang, "help.heading.options")), "{page}");
                for english in ["Usage:", "[default", "possible values", "Print", "[missing"] {
                    assert!(!page.contains(english), "{english} in {page}");
                }
            }
        }
    }

    #[test]
    fn decodes_http_responses() {
        let body = |text: &str| http_body(text.as_bytes());
        let length = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       1\r\n{\r\n1\r\n}\r\n0\r\n\r\n";
        for good in [length, chunked] {
            assert_eq!(body(good).as_deref(), Some(&b"{}"[..]));
        }
        for bad in [
            "",
            "SSH-2.0-x\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n{",
        ] {
            assert_eq!(body(bad), None, "{bad:?}");
        }
    }
}
