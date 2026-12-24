//! Npcap, loaded at run time.
//!
//! KURO builds without the Npcap SDK and starts without Npcap: the few
//! functions it needs are looked up in `wpcap.dll` once capture begins.

use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};

const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x100;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const ERRBUF_SIZE: usize = 256;
const KERNEL_BUFFER: c_int = 8 * 1024 * 1024;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
}

#[repr(C)]
struct RawDevice {
    next: *mut RawDevice,
    name: *const c_char,
    description: *const c_char,
    addresses: *const RawAddress,
    flags: u32,
}

#[repr(C)]
struct RawAddress {
    next: *const RawAddress,
    address: *const u8,
    netmask: *const u8,
    broadcast: *const u8,
    destination: *const u8,
}

#[repr(C)]
struct RawHeader {
    seconds: i32,
    microseconds: i32,
    captured: u32,
    length: u32,
}

type Pcap = c_void;

struct Api {
    find_all: unsafe extern "C" fn(*mut *mut RawDevice, *mut c_char) -> c_int,
    free_all: unsafe extern "C" fn(*mut RawDevice),
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut Pcap,
    set_snaplen: unsafe extern "C" fn(*mut Pcap, c_int) -> c_int,
    set_promisc: unsafe extern "C" fn(*mut Pcap, c_int) -> c_int,
    set_timeout: unsafe extern "C" fn(*mut Pcap, c_int) -> c_int,
    set_immediate_mode: unsafe extern "C" fn(*mut Pcap, c_int) -> c_int,
    set_buffer_size: unsafe extern "C" fn(*mut Pcap, c_int) -> c_int,
    activate: unsafe extern "C" fn(*mut Pcap) -> c_int,
    datalink: unsafe extern "C" fn(*mut Pcap) -> c_int,
    next_ex: unsafe extern "C" fn(*mut Pcap, *mut *const RawHeader, *mut *const u8) -> c_int,
    close: unsafe extern "C" fn(*mut Pcap),
}

/// The library, or `None` if Npcap is not installed.
fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(load).as_ref()
}

fn system_directory() -> Option<PathBuf> {
    let mut buffer = [0u16; 1024];
    // SAFETY: the pointer and length describe a writable buffer.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    let path = buffer.get(..len as usize).filter(|path| !path.is_empty())?;
    Some(OsString::from_wide(path).into())
}

// The field each symbol is assigned to gives its type.
#[allow(clippy::missing_transmute_annotations)]
fn load() -> Option<Api> {
    let system = system_directory()?;
    // Only the system directory is searched. Npcap has its own folder there;
    // the second path is its WinPcap-compatible mode.
    let module = [system.join("Npcap"), system]
        .iter()
        .map(|dir| dir.join("wpcap.dll"))
        .filter(|dll| dll.is_file())
        .find_map(|dll| {
            let name: Vec<u16> = OsStr::encode_wide(dll.as_os_str()).chain([0]).collect();
            let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
            // SAFETY: `name` is an absolute, NUL-terminated path.
            let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), flags) };
            (!module.is_null()).then_some(module)
        })?;

    macro_rules! symbol {
        ($name:literal) => {{
            // SAFETY: the module stays loaded for the life of the process.
            let address = unsafe { GetProcAddress(module, $name.as_ptr()) };
            if address.is_null() {
                return None;
            }
            // SAFETY: the field types match the documented libpcap signatures.
            unsafe { std::mem::transmute(address) }
        }};
    }
    Some(Api {
        find_all: symbol!(c"pcap_findalldevs"),
        free_all: symbol!(c"pcap_freealldevs"),
        create: symbol!(c"pcap_create"),
        set_snaplen: symbol!(c"pcap_set_snaplen"),
        set_promisc: symbol!(c"pcap_set_promisc"),
        set_timeout: symbol!(c"pcap_set_timeout"),
        set_immediate_mode: symbol!(c"pcap_set_immediate_mode"),
        set_buffer_size: symbol!(c"pcap_set_buffer_size"),
        activate: symbol!(c"pcap_activate"),
        datalink: symbol!(c"pcap_datalink"),
        next_ex: symbol!(c"pcap_next_ex"),
        close: symbol!(c"pcap_close"),
    })
}

/// Whether Npcap is installed and usable.
pub fn is_available() -> bool {
    api().is_some()
}

/// A network interface that can be captured.
#[derive(Debug, Clone)]
pub struct Device {
    pub name: String,
    pub description: String,
    pub addresses: Vec<IpAddr>,
    pub loopback: bool,
    pub up: bool,
}

/// All interfaces, or `None` if the list cannot be read.
pub fn devices() -> Option<Vec<Device>> {
    let api = api()?;
    let mut first = ptr::null_mut();
    let mut error = [0 as c_char; ERRBUF_SIZE];
    // SAFETY: both pointers are valid; the error buffer has the required size.
    if unsafe { (api.find_all)(&mut first, error.as_mut_ptr()) } != 0 {
        return None;
    }
    let mut devices = Vec::new();
    let mut next = first;
    // SAFETY: the list is valid until `free_all`, and is only read before it.
    while let Some(device) = unsafe { next.as_ref() } {
        let mut addresses = Vec::new();
        let mut address = device.addresses;
        while let Some(entry) = unsafe { address.as_ref() } {
            addresses.extend(unsafe { read_address(entry.address) });
            address = entry.next;
        }
        devices.push(Device {
            name: unsafe { read_text(device.name) },
            description: unsafe { read_text(device.description) },
            addresses,
            loopback: device.flags & 1 != 0,
            up: device.flags & 2 != 0,
        });
        next = device.next;
    }
    unsafe { (api.free_all)(first) };
    Some(devices)
}

/// SAFETY: `text` is null or a NUL-terminated string.
unsafe fn read_text(text: *const c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// SAFETY: `address` is null or a `sockaddr` of the size its family implies.
unsafe fn read_address(address: *const u8) -> Option<IpAddr> {
    if address.is_null() {
        return None;
    }
    match unsafe { address.cast::<u16>().read_unaligned() } {
        AF_INET => {
            let octets: [u8; 4] = unsafe { address.add(4).cast::<[u8; 4]>().read_unaligned() };
            Some(Ipv4Addr::from(octets).into())
        }
        AF_INET6 => {
            let octets: [u8; 16] = unsafe { address.add(8).cast::<[u8; 16]>().read_unaligned() };
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

/// An open capture.
pub struct Capture {
    api: &'static Api,
    handle: *mut Pcap,
}

// SAFETY: a handle may be used from any thread, one at a time.
unsafe impl Send for Capture {}

impl Capture {
    pub fn open(name: &str, snaplen: u32, promiscuous: bool, timeout_ms: i32) -> Option<Self> {
        let api = api()?;
        let name = CString::new(name).ok()?;
        let mut error = [0 as c_char; ERRBUF_SIZE];
        // SAFETY: the name is NUL-terminated and the buffer has the required size.
        let handle = unsafe { (api.create)(name.as_ptr(), error.as_mut_ptr()) };
        if handle.is_null() {
            return None;
        }
        let capture = Self { api, handle };
        let snaplen = c_int::try_from(snaplen).unwrap_or(c_int::MAX);
        // SAFETY: the handle is valid and not yet activated.
        let status = unsafe {
            (api.set_snaplen)(handle, snaplen);
            (api.set_promisc)(handle, c_int::from(promiscuous));
            (api.set_timeout)(handle, timeout_ms);
            // Without this, packets arrive in batches, too late to find the
            // owner of a short-lived socket.
            (api.set_immediate_mode)(handle, 1);
            (api.set_buffer_size)(handle, KERNEL_BUFFER);
            (api.activate)(handle)
        };
        // Positive values are warnings.
        (status >= 0).then_some(capture)
    }

    pub fn datalink(&self) -> i32 {
        // SAFETY: the handle is activated.
        unsafe { (self.api.datalink)(self.handle) }
    }

    /// Waits for a packet and passes on its data, time and length on the wire.
    /// Returns false once the capture has failed.
    pub fn next(&mut self, receive: impl FnOnce(&[u8], DateTime<Utc>, u32)) -> bool {
        let mut header = ptr::null();
        let mut data = ptr::null();
        // SAFETY: the handle is activated and both out-pointers are valid.
        match unsafe { (self.api.next_ex)(self.handle, &mut header, &mut data) } {
            0 => true,
            1 => {
                // SAFETY: on success both point to the packet until the next call.
                let (header, data) = unsafe {
                    let header = &*header;
                    let data = std::slice::from_raw_parts(data, header.captured as usize);
                    (header, data)
                };
                let nanos = u32::try_from(header.microseconds).unwrap_or(0) * 1_000;
                let ts = DateTime::from_timestamp(i64::from(header.seconds), nanos);
                receive(data, ts.unwrap_or_else(Utc::now), header.length);
                true
            }
            _ => false,
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: the handle is valid and not used afterwards.
        unsafe { (self.api.close)(self.handle) };
    }
}
