//! Finds out which process owns a socket.
//!
//! Many sockets live for less than one collection interval; a DNS lookup, for
//! example, takes milliseconds. A thread therefore reads the socket table
//! several times a second and remembers the owners for a while.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::capture::{SocketEntry, Transport, read_sockets};
use crate::mapper::{ProcessCache, ProcessInfo};

const SAMPLE_INTERVAL: Duration = Duration::from_millis(200);

/// Pause after a requested sample, so that many new connections cost little.
const MIN_INTERVAL: Duration = Duration::from_millis(20);

/// How long owners are remembered after their socket was last seen.
const MEMORY: Duration = Duration::from_secs(60);

pub type SocketIndex = HashMap<(Transport, SocketAddr), Vec<u32>>;

#[derive(Default)]
struct Memory {
    processes: ProcessCache,
    sockets: HashMap<(Transport, SocketAddr), (Vec<u32>, Instant)>,
    pids: HashMap<u32, Instant>,
}

impl Memory {
    fn sample(&mut self) -> Result<Vec<SocketEntry>, netstat2::error::Error> {
        let sockets = read_sockets()?;
        let now = Instant::now();
        let mut index = SocketIndex::new();
        for socket in &sockets {
            if let Some(pid) = socket.pid {
                let pids = index.entry((socket.transport, socket.local)).or_default();
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
                self.pids.insert(pid, now);
            }
        }
        for (key, pids) in index {
            self.sockets.insert(key, (pids, now));
        }
        self.sockets.retain(|_, (_, seen)| now - *seen < MEMORY);
        self.pids.retain(|_, seen| now - *seen < MEMORY);
        let pids: HashSet<u32> = self.pids.keys().copied().collect();
        self.processes.refresh(&pids);
        Ok(sockets)
    }
}

/// The current sockets and the recent owners.
pub struct Sample {
    pub sockets: Vec<SocketEntry>,
    pub recent: SocketIndex,
    pub processes: HashMap<u32, ProcessInfo>,
}

/// Asks for a sample as soon as a new conversation is seen, because its socket
/// may be gone a few milliseconds later.
#[derive(Clone)]
pub struct Waker(mpsc::SyncSender<()>);

impl Waker {
    pub fn wake(&self) {
        // A full channel means that a sample is already due.
        let _ = self.0.try_send(());
    }
}

/// Watches socket owners until dropped.
pub struct Owners {
    memory: Arc<Mutex<Memory>>,
    stop: Arc<AtomicBool>,
    waker: Waker,
    thread: Option<JoinHandle<()>>,
}

impl Owners {
    pub fn start() -> Self {
        let memory = Arc::new(Mutex::new(Memory::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (wake, woken) = mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("kuro-owners".to_owned())
            .spawn({
                let memory = Arc::clone(&memory);
                let stop = Arc::clone(&stop);
                move || {
                    loop {
                        let result = woken.recv_timeout(SAMPLE_INTERVAL);
                        if stop.load(Ordering::Relaxed)
                            || result == Err(RecvTimeoutError::Disconnected)
                        {
                            break;
                        }
                        // The next sample may work; the collector reports errors.
                        let _ = memory
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .sample();
                        if result.is_ok() {
                            std::thread::sleep(MIN_INTERVAL);
                        }
                    }
                }
            });
        Self {
            memory,
            stop,
            waker: Waker(wake),
            // Without the thread, only short-lived sockets are missed.
            thread: thread.ok(),
        }
    }

    /// Lets the capture ask for a look at the sockets right now.
    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }

    pub fn sample(&self) -> Result<Sample, netstat2::error::Error> {
        let mut memory = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Sample {
            sockets: memory.sample()?,
            recent: (memory.sockets.iter())
                .map(|(key, (pids, _))| (*key, pids.clone()))
                .collect(),
            processes: memory.processes.known().clone(),
        })
    }
}

impl Drop for Owners {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.waker.wake();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Names of the Windows services running in each process, which tell the many
/// `svchost.exe` processes apart.
#[cfg(windows)]
pub fn services() -> HashMap<u32, String> {
    use std::ffi::c_void;
    use std::{mem, ptr};

    #[repr(C)]
    struct Service {
        name: *const u16,
        display_name: *const u16,
        // Type, state, controls, exit codes, checkpoint, hint, PID, flags.
        status: [u32; 9],
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
        fn CloseServiceHandle(handle: *mut c_void) -> i32;
        fn EnumServicesStatusExW(
            manager: *mut c_void,
            level: u32,
            kind: u32,
            state: u32,
            buffer: *mut u8,
            size: u32,
            needed: *mut u32,
            count: *mut u32,
            resume: *mut u32,
            group: *const u16,
        ) -> i32;
    }
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 4;
    const SERVICE_WIN32: u32 = 0x30;
    const SERVICE_ACTIVE: u32 = 1;
    const BUFFER: usize = 256 * 1024; // the documented maximum

    let mut names: HashMap<u32, Vec<String>> = HashMap::new();
    // SAFETY: null selects this computer and its active database.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager.is_null() {
        return HashMap::new();
    }
    // u64 elements align the buffer for `Service`.
    let mut buffer = vec![0u64; BUFFER / 8];
    let mut resume = 0;
    loop {
        let (mut needed, mut count) = (0, 0);
        // SAFETY: the buffer is writable and has the given size.
        let done = unsafe {
            EnumServicesStatusExW(
                manager,
                0,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buffer.as_mut_ptr().cast(),
                BUFFER as u32,
                &mut needed,
                &mut count,
                &mut resume,
                ptr::null(),
            )
        };
        let count = (count as usize).min(BUFFER / mem::size_of::<Service>());
        // SAFETY: the call filled `count` entries at the start of the buffer.
        let services =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<Service>(), count) };
        for service in services {
            // SAFETY: names are NUL-terminated strings inside the buffer.
            let name = unsafe {
                let len = (0..256)
                    .take_while(|&i| *service.display_name.add(i) != 0)
                    .count();
                String::from_utf16_lossy(std::slice::from_raw_parts(service.display_name, len))
            };
            let pid = service.status[7];
            if pid != 0 {
                names.entry(pid).or_default().push(name);
            }
        }
        if done != 0 || count == 0 || resume == 0 {
            break;
        }
    }
    // SAFETY: the handle is valid and not used afterwards.
    unsafe { CloseServiceHandle(manager) };
    (names.into_iter())
        .map(|(pid, mut names)| {
            names.sort();
            (pid, names.join(", "))
        })
        .collect()
}

#[cfg(not(windows))]
pub fn services() -> HashMap<u32, String> {
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_the_owner_of_a_closed_socket() {
        let owners = Owners::start();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        owners.sample().unwrap();
        drop(socket);
        let sample = owners.sample().unwrap();
        assert!(!sample.sockets.iter().any(|entry| entry.local == local));
        let pid = std::process::id();
        assert_eq!(sample.recent[&(Transport::Udp, local)], [pid]);
        assert!(sample.processes[&pid].name.is_some());
    }

    #[cfg(windows)]
    #[test]
    fn lists_running_services() {
        let services = services();
        assert!(!services.is_empty());
        assert!(services.values().all(|name| !name.is_empty()));
    }
}
