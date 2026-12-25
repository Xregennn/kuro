//! Opens a separate browser window whose traffic KURO can read.
//!
//! The window gets its own empty profile and writes the keys of its own
//! connections to a file. The user's normal browser is not touched. Profile
//! and keys are deleted when the window or KURO is closed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::requests::{SharedKeys, lock};

const PREFIX: &str = "kuro-browser-";
const KEYS: &str = "keys.log";

pub struct Window {
    program: PathBuf,
    child: Child,
    /// Ends the browser with KURO, even if KURO is killed.
    _tie: Option<tie::Tie>,
    dir: PathBuf,
}

/// The first browser found, or the configured one.
fn find(configured: &str) -> Option<PathBuf> {
    if !configured.is_empty() {
        return Some(PathBuf::from(configured)).filter(|path| path.is_file());
    }
    candidates().into_iter().find(|path| path.is_file())
}

#[cfg(windows)]
fn candidates() -> Vec<PathBuf> {
    const PROGRAMS: [&str; 3] = [
        r"Google\Chrome\Application\chrome.exe",
        r"Microsoft\Edge\Application\msedge.exe",
        r"BraveSoftware\Brave-Browser\Application\brave.exe",
    ];
    let roots: Vec<_> = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    (PROGRAMS.iter())
        .flat_map(|program| roots.iter().map(move |root| root.join(program)))
        .collect()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<PathBuf> {
    [
        "Google Chrome",
        "Microsoft Edge",
        "Chromium",
        "Brave Browser",
    ]
    .iter()
    .map(|name| PathBuf::from(format!("/Applications/{name}.app/Contents/MacOS/{name}")))
    .collect()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn candidates() -> Vec<PathBuf> {
    const PROGRAMS: [&str; 5] = [
        "google-chrome",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "brave-browser",
    ];
    let path = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<_> = std::env::split_paths(&path).collect();
    (PROGRAMS.iter())
        .flat_map(|program| dirs.iter().map(move |dir| dir.join(program)))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    Failed,
}

/// Opens a window. The keys it writes are followed from now on.
pub fn open(configured: &str, keys: &SharedKeys) -> Result<Window, Error> {
    let program = find(configured).ok_or(Error::NotFound)?;
    let dir = make_dir().map_err(|_| Error::Failed)?;
    match launch(&program, &dir) {
        Ok(child) => {
            lock(keys).watch(dir.join(KEYS));
            Ok(Window {
                program,
                _tie: tie::Tie::new(&child),
                child,
                dir,
            })
        }
        Err(_) => {
            let _ = fs::remove_dir_all(&dir);
            Err(Error::Failed)
        }
    }
}

fn launch(program: &Path, dir: &Path) -> io::Result<Child> {
    Command::new(program)
        .env("SSLKEYLOGFILE", dir.join(KEYS))
        .arg(format!("--user-data-dir={}", dir.join("profile").display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            // KURO reads HTTP/2 and older, so the window does without HTTP/3.
            "--disable-quic",
            "--disable-features=EncryptedClientHello",
            "--new-window",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

fn make_dir() -> io::Result<PathBuf> {
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let time = time.unwrap_or_default().as_nanos();
    let dir = std::env::temp_dir().join(format!("{PREFIX}{}-{time}", std::process::id()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    // Fails if the directory exists, so nobody can prepare it.
    builder.create(&dir)?;
    Ok(dir)
}

impl Window {
    /// Asks the running browser for one more window.
    pub fn open_another(&self) -> Result<(), Error> {
        // The new process hands over to the running one and ends.
        launch(&self.program, &self.dir).map_or(Err(Error::Failed), |_| Ok(()))
    }

    /// Whether the window is still open.
    pub fn is_open(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // The keys go first; they must not outlive KURO.
        let _ = fs::remove_file(self.dir.join(KEYS));
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Helper processes hold files for a moment longer.
        let started = Instant::now();
        while !remove(&self.dir) && started.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn remove(dir: &Path) -> bool {
    match fs::remove_dir_all(dir) {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

/// Deletes what an earlier run left behind after a crash.
pub fn clean_up() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(PREFIX)) else {
            continue;
        };
        let pid = rest
            .split('-')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok());
        if pid.is_some_and(|pid| pid != std::process::id() && !crate::mapper::is_running(pid)) {
            let _ = fs::remove_file(entry.path().join(KEYS));
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(windows)]
mod tie {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::Child;
    use std::ptr;

    const EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const KILL_ON_JOB_CLOSE: u32 = 0x2000;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io_counters: [u64; 6],
        memory: [usize; 4],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    }

    /// A job object. Windows closes it when KURO ends and then ends the
    /// processes in it.
    pub struct Tie {
        _job: OwnedHandle,
    }

    impl Tie {
        pub fn new(child: &Child) -> Option<Self> {
            let limits = ExtendedLimits {
                basic: BasicLimits {
                    flags: KILL_ON_JOB_CLOSE,
                    ..BasicLimits::default()
                },
                ..ExtendedLimits::default()
            };
            // SAFETY: the job handle is owned here from its creation, the
            // structure has the layout of JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            // and its size is passed along, and the child handle is open.
            unsafe {
                let raw = CreateJobObjectW(ptr::null(), ptr::null());
                if raw.is_null() {
                    return None;
                }
                let job = OwnedHandle::from_raw_handle(raw);
                let set = SetInformationJobObject(
                    raw,
                    EXTENDED_LIMIT_INFORMATION,
                    (&raw const limits).cast(),
                    size_of::<ExtendedLimits>() as u32,
                );
                let assigned =
                    set != 0 && AssignProcessToJobObject(raw, child.as_raw_handle()) != 0;
                assigned.then_some(Self { _job: job })
            }
        }
    }
}

#[cfg(not(windows))]
mod tie {
    use std::process::Child;

    pub struct Tie;

    impl Tie {
        pub fn new(_child: &Child) -> Option<Self> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_browser_is_reported() {
        let keys = SharedKeys::default();
        let error = open("no/such/browser.exe", &keys).err();
        assert_eq!(error, Some(Error::NotFound));
        assert!(!lock(&keys).is_active());
    }
}
