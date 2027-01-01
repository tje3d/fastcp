// Windows backend: embedded WinDivert 2.2.2 (WFP driver + DLL).
//
// `WinDivert.dll` and `WinDivert64.sys` are compiled into the executable with
// include_bytes! and extracted to %LOCALAPPDATA%\fastcp\windivert-2.2.2 on first
// use. WinDivertOpen() auto-installs/loads the signed driver on demand (needs
// Administrator). No Npcap, SDK, import library or separate installer is needed.
//
// RX: a background thread blocks in WinDivertRecvEx() (batched up to 64 packets)
// and feeds a queue drained by recv_packets(); each push also signals an event
// waited on (together with per-UDP-socket WSA events) by wait_io() via
// WaitForMultipleObjects, so inbound tunnel packets wake the main loop
// immediately. Captured inbound packets are dropped by WinDivert, so the Windows
// TCP stack never sees them and never sends RSTs (no iptables rule required).
// TX: WinDivertSendEx() batches outbound injections (up to 255 packets per call)
// with WINDIVERT_ADDRESS.Outbound = 1. The RX handle filter is inbound-only, so
// injected outbound packets are never captured by our own RX handle.
use super::*;
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_int, c_void, CString};
use std::net::UdpSocket;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Bool = i32;
type Uint = u32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> Bool;
    fn GetLastError() -> u32;
    fn CreateEventW(attrs: *mut c_void, manual_reset: Bool, initial_state: Bool, name: *const u16) -> Handle;
    fn SetEvent(event: Handle) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn WaitForMultipleObjects(n_count: u32, handles: *const Handle, wait_all: Bool, ms: u32) -> u32;
    fn Sleep(ms: u32);
}

#[repr(C)]
struct WsaPollFd {
    fd: usize,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct WsaNetworkEvents {
    network_events: i32,
    error_code: [i32; 10],
}

const FD_READ: c_int = 0x01;
const FD_CLOSE: c_int = 0x20;
const WAIT_TIMEOUT: u32 = 0x102;
const WAIT_FAILED: u32 = u32::MAX;

#[link(name = "ws2_32")]
extern "system" {
    fn WSAPoll(fds: *mut WsaPollFd, nfds: u32, timeout: c_int) -> c_int;
    fn setsockopt(s: usize, level: c_int, optname: c_int, optval: *const c_char, optlen: c_int) -> c_int;
    fn WSACreateEvent() -> Handle;
    fn WSACloseEvent(h: Handle) -> Bool;
    fn WSAEventSelect(s: usize, h: Handle, network_events: c_int) -> c_int;
    fn WSAEnumNetworkEvents(s: usize, h: Handle, events: *mut WsaNetworkEvents) -> c_int;
}

/// Best-effort SO_RCVBUF/SO_SNDBUF tuning for local UDP sockets (Windows defaults are small).
pub fn set_udp_buffers(udp: &UdpSocket, size: i32) {
    const SOL_SOCKET: c_int = 0xffff;
    const SO_SNDBUF: c_int = 0x1001;
    const SO_RCVBUF: c_int = 0x1002;
    let fd = udp.as_raw_socket() as usize;
    unsafe {
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size as *const i32 as *const c_char, 4);
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size as *const i32 as *const c_char, 4);
    }
}

// ---------------------------------------------------------------------------
// Embedded WinDivert binaries (third_party/windivert/)
// ---------------------------------------------------------------------------

const WD_DLL_BYTES: &[u8] = include_bytes!("../third_party/windivert/WinDivert.dll");
const WD_SYS_BYTES: &[u8] = include_bytes!("../third_party/windivert/WinDivert64.sys");
const WD_LICENSE_BYTES: &[u8] = include_bytes!("../third_party/windivert/LICENSE");
const WD_VERSION_DIR: &str = "windivert-2.2.2";

fn write_embedded(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() == bytes.len() as u64 {
            if let Ok(existing) = std::fs::read(path) {
                if existing == bytes {
                    return Ok(());
                }
            }
        }
    }
    std::fs::write(path, bytes)
}

fn windivert_dir() -> io::Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("fastcp").join(WD_VERSION_DIR);
    std::fs::create_dir_all(&dir).map_err(|e| {
        io::Error::new(e.kind(), format!("cannot create WinDivert directory {}: {}", dir.display(), e))
    })?;
    write_embedded(&dir.join("WinDivert.dll"), WD_DLL_BYTES)?;
    write_embedded(&dir.join("WinDivert64.sys"), WD_SYS_BYTES)?;
    // LGPL notice accompanies the extracted binaries.
    let _ = write_embedded(&dir.join("LICENSE-WinDivert.txt"), WD_LICENSE_BYTES);
    Ok(dir)
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

// WinDivert API types (WinDivert 2.2.2, include/windivert.h).
const WD_LAYER_NETWORK: c_int = 0;
const WD_FLAG_SEND_ONLY: u64 = 0x0008;
const WD_PARAM_QUEUE_LENGTH: c_int = 0;
const WD_PARAM_QUEUE_TIME: c_int = 1;
const WD_PARAM_QUEUE_SIZE: c_int = 2;
const WD_SHUTDOWN_RECV: c_int = 1;

// Bit layout of WINDIVERT_ADDRESS.bits: Layer:8, Event:8, Sniffed:1, Outbound:1, ...
const WD_OUTBOUND_BIT: u32 = 1 << 17;
const WD_ADDR_SIZE: usize = 80;
const WD_BATCH_MAX: usize = 255;

/// Matches `WINDIVERT_ADDRESS` (sizeof = 80 on x86_64):
/// INT64 Timestamp; UINT32 Layer:8, Event:8, bits...; UINT32 Reserved2;
/// union { struct { UINT32 IfIdx; UINT32 SubIfIdx; }; UINT8 Reserved3[64]; }.
#[repr(C)]
#[derive(Clone, Copy)]
struct WdAddress {
    timestamp: i64,
    bits: u32,
    reserved2: u32,
    if_idx: u32,
    sub_if_idx: u32,
    reserved3: [u8; 56],
}

impl Default for WdAddress {
    fn default() -> Self {
        // All-zero is a valid inbound NETWORK-layer address with no checksum flags.
        unsafe { std::mem::zeroed() }
    }
}

impl WdAddress {
    #[inline]
    fn outbound() -> Self {
        let mut a = Self::default();
        a.bits = WD_OUTBOUND_BIT;
        a
    }
}

const _: () = {
    assert!(std::mem::size_of::<WdAddress>() == WD_ADDR_SIZE);
    assert!(std::mem::offset_of!(WdAddress, if_idx) == 16);
};

type WdOpenFn = unsafe extern "system" fn(*const c_char, c_int, i16, u64) -> Handle;
type WdRecvFn = unsafe extern "system" fn(Handle, *mut c_void, Uint, *mut Uint, *mut WdAddress) -> Bool;
type WdRecvExFn = unsafe extern "system" fn(
    Handle,
    *mut c_void,
    Uint,
    *mut Uint,
    u64,
    *mut WdAddress,
    *mut Uint,
    *mut c_void,
) -> Bool;
type WdSendExFn = unsafe extern "system" fn(
    Handle,
    *const c_void,
    Uint,
    *mut Uint,
    u64,
    *const WdAddress,
    Uint,
    *mut c_void,
) -> Bool;
type WdSetParamFn = unsafe extern "system" fn(Handle, c_int, u64) -> Bool;
type WdShutdownFn = unsafe extern "system" fn(Handle, c_int) -> Bool;
type WdCloseFn = unsafe extern "system" fn(Handle) -> Bool;

struct WdApi {
    lib: Handle,
    open: WdOpenFn,
    recv: WdRecvFn,
    recv_ex: WdRecvExFn,
    send_ex: WdSendExFn,
    set_param: WdSetParamFn,
    shutdown: WdShutdownFn,
    close: WdCloseFn,
}

impl Drop for WdApi {
    fn drop(&mut self) {
        if !self.lib.is_null() {
            unsafe {
                FreeLibrary(self.lib);
            }
            self.lib = ptr::null_mut();
        }
    }
}

unsafe fn sym<T: Copy>(lib: Handle, dll: &str, name: &[u8]) -> io::Result<T> {
    let p = GetProcAddress(lib, name.as_ptr() as *const c_char);
    if p.is_null() {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{}: missing export {}", dll, String::from_utf8_lossy(&name[..name.len() - 1])),
        ))
    } else {
        Ok(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn load_windivert() -> io::Result<(WdApi, PathBuf)> {
    let dir = windivert_dir()?;
    let dll_path = dir.join("WinDivert.dll");
    let w = wide(dll_path.as_os_str());
    let lib = unsafe { LoadLibraryW(w.as_ptr()) };
    if lib.is_null() {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("cannot load embedded WinDivert.dll from {}: {}", dll_path.display(), e),
        ));
    }
    let api = unsafe {
        let r = (|| -> io::Result<WdApi> {
            Ok(WdApi {
                lib,
                open: sym(lib, "WinDivert.dll", b"WinDivertOpen\0")?,
                recv: sym(lib, "WinDivert.dll", b"WinDivertRecv\0")?,
                recv_ex: sym(lib, "WinDivert.dll", b"WinDivertRecvEx\0")?,
                send_ex: sym(lib, "WinDivert.dll", b"WinDivertSendEx\0")?,
                set_param: sym(lib, "WinDivert.dll", b"WinDivertSetParam\0")?,
                shutdown: sym(lib, "WinDivert.dll", b"WinDivertShutdown\0")?,
                close: sym(lib, "WinDivert.dll", b"WinDivertClose\0")?,
            })
        })();
        match r {
            Ok(a) => a,
            Err(e) => {
                FreeLibrary(lib);
                return Err(e);
            }
        }
    };
    Ok((api, dir))
}

fn wd_err(op: &str, code: u32) -> io::Error {
    let msg = match code {
        2 => "driver file WinDivert64.sys was not found next to WinDivert.dll".to_string(),
        5 => "Administrator privileges required - run fastcp from an Administrator terminal".to_string(),
        87 => "invalid WinDivert filter/layer/flags".to_string(),
        577 => "WinDivert driver has an invalid digital signature (ERROR_INVALID_IMAGE_HASH)".to_string(),
        654 => "an incompatible WinDivert driver is already loaded (reboot required)".to_string(),
        1275 => "WinDivert driver is blocked by security software or unsupported in this VM (ERROR_DRIVER_BLOCKED)".to_string(),
        1753 => "Base Filtering Engine (BFE) service is disabled; enable it and retry".to_string(),
        _ => format!("Win32 error {}", code),
    };
    io::Error::new(io::ErrorKind::Other, format!("{}: {} (error {})", op, msg, code))
}

fn open_handle(api: &WdApi, filter: &str, flags: u64) -> io::Result<Handle> {
    let cf = CString::new(filter).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filter contains NUL"))?;
    let h = unsafe { (api.open)(cf.as_ptr(), WD_LAYER_NETWORK, 0, flags) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        return Err(wd_err(&format!("WinDivertOpen(\"{}\")", filter), code));
    }
    Ok(h)
}

fn tune_handle(api: &WdApi, h: Handle) {
    unsafe {
        // Keep queues large enough to absorb bursts but bounded so a slow
        // reader cannot build hundreds of milliseconds of latency (1 MiB is
        // ~70 ms at 110 Mbps). Failures here are harmless.
        (api.set_param)(h, WD_PARAM_QUEUE_LENGTH, 1024);
        (api.set_param)(h, WD_PARAM_QUEUE_SIZE, SOCKET_BUFFER_BYTES as u64);
        (api.set_param)(h, WD_PARAM_QUEUE_TIME, 500);
    }
}

// ---------------------------------------------------------------------------
// Local IPv4 resolution (iphlpapi!GetAdaptersInfo)
// ---------------------------------------------------------------------------

type GetAdaptersInfoFn = unsafe extern "system" fn(*mut IpAdapterInfo, *mut u32) -> u32;

struct IpApi {
    lib: Handle,
    get_adapters_info: GetAdaptersInfoFn,
}

impl Drop for IpApi {
    fn drop(&mut self) {
        if !self.lib.is_null() {
            unsafe {
                FreeLibrary(self.lib);
            }
            self.lib = ptr::null_mut();
        }
    }
}

fn load_iphlp() -> io::Result<IpApi> {
    let name: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
    let lib = unsafe { LoadLibraryW(name.as_ptr()) };
    if lib.is_null() {
        return Err(io::Error::last_os_error());
    }
    let get_adapters_info = unsafe { sym(lib, "iphlpapi.dll", b"GetAdaptersInfo\0") };
    match get_adapters_info {
        Ok(f) => Ok(IpApi { lib, get_adapters_info: f }),
        Err(e) => {
            unsafe { FreeLibrary(lib) };
            Err(e)
        }
    }
}

// Layout verified against mingw-w64 <iptypes.h> for x86_64 (sizeof = 704).
const MAX_ADAPTER_NAME_LENGTH: usize = 256;
const MAX_ADAPTER_DESCRIPTION_LENGTH: usize = 128;
const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;

#[repr(C)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: [c_char; 16],
    ip_mask: [c_char; 16],
    context: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IpAdapterInfo {
    next: *mut IpAdapterInfo,
    combo_index: u32,
    adapter_name: [c_char; MAX_ADAPTER_NAME_LENGTH + 4],
    description: [c_char; MAX_ADAPTER_DESCRIPTION_LENGTH + 4],
    address_length: u32,
    address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
    index: u32,
    type_: u32,
    dhcp_enabled: u32,
    current_ip_address: *mut IpAddrString,
    ip_address_list: IpAddrString,
    gateway_list: IpAddrString,
    dhcp_server: IpAddrString,
    have_wins: i32,
    primary_wins_server: IpAddrString,
    secondary_wins_server: IpAddrString,
    lease_obtained: i64,
    lease_expires: i64,
}

const _: () = {
    assert!(std::mem::size_of::<IpAdapterInfo>() == 704);
    assert!(std::mem::size_of::<IpAddrString>() == 48);
    assert!(std::mem::offset_of!(IpAdapterInfo, adapter_name) == 12);
    assert!(std::mem::offset_of!(IpAdapterInfo, description) == 272);
    assert!(std::mem::offset_of!(IpAdapterInfo, address_length) == 404);
    assert!(std::mem::offset_of!(IpAdapterInfo, address) == 408);
    assert!(std::mem::offset_of!(IpAdapterInfo, ip_address_list) == 440);
    assert!(std::mem::offset_of!(IpAdapterInfo, gateway_list) == 488);
};

fn c_arr_string(arr: &[c_char]) -> String {
    let bytes: Vec<u8> = arr.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).chars().take_while(|&c| c != '\0').collect()
}

#[inline]
fn lc(s: &str) -> String {
    s.to_ascii_lowercase()
}

#[derive(Clone)]
struct OwnedAdapter {
    adapter_name: String,
    description: String,
    local_ip: Ipv4Addr,
    gateway: Option<Ipv4Addr>,
}

fn get_adapters(api: &IpApi) -> io::Result<Vec<OwnedAdapter>> {
    let mut size: u32 = 0;
    let r = unsafe { (api.get_adapters_info)(ptr::null_mut(), &mut size) };
    if size == 0 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("GetAdaptersInfo size query failed: {}", r)));
    }
    let mut buf: Vec<u64> = vec![0u64; ((size as usize + 7) / 8).max(1)];
    let r = unsafe { (api.get_adapters_info)(buf.as_mut_ptr() as *mut IpAdapterInfo, &mut size) };
    if r != 0 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("GetAdaptersInfo failed: error {}", r)));
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IpAdapterInfo;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let adapter_name = c_arr_string(&a.adapter_name);
        let description = c_arr_string(&a.description);
        let ip_s = c_arr_string(&a.ip_address_list.ip_address);
        if let Ok(local_ip) = ip_s.parse::<Ipv4Addr>() {
            if !local_ip.is_unspecified() && !local_ip.is_loopback() {
                let gw_s = c_arr_string(&a.gateway_list.ip_address);
                let gateway = gw_s.parse::<Ipv4Addr>().ok().filter(|g| !g.is_unspecified());
                out.push(OwnedAdapter { adapter_name, description, local_ip, gateway });
            }
        }
        cur = a.next;
    }
    Ok(out)
}

pub fn local_ipv4(iface: &str) -> io::Result<Ipv4Addr> {
    let want = iface.trim();
    // WinDivert works at the IP layer, so an explicit local IPv4 address is enough.
    if let Ok(ip) = want.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let api = load_iphlp()?;
    let adapters = get_adapters(&api)?;
    if adapters.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no non-loopback IPv4 adapter found"));
    }
    if want.is_empty() || want.eq_ignore_ascii_case("auto") {
        if let Some(a) = adapters.iter().find(|a| a.gateway.is_some()) {
            return Ok(a.local_ip);
        }
        return Ok(adapters[0].local_ip);
    }
    let want_l = lc(want);
    let cands: Vec<&OwnedAdapter> = adapters
        .iter()
        .filter(|a| lc(&a.description).contains(&want_l) || lc(&a.adapter_name).contains(&want_l) || a.local_ip.to_string() == want)
        .collect();
    match cands.len() {
        1 => Ok(cands[0].local_ip),
        0 => {
            let list = adapters
                .iter()
                .map(|a| format!("  {}  [{}]  {}", a.description, a.local_ip, a.adapter_name))
                .collect::<Vec<_>>()
                .join("\n");
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no IPv4 adapter matches '{}'. Use dev = auto, an adapter substring, or a local IPv4 address. Adapters:\n{}", want, list),
            ))
        }
        _ => {
            let list = cands
                .iter()
                .map(|a| format!("  {}  [{}]  {}", a.description, a.local_ip, a.adapter_name))
                .collect::<Vec<_>>()
                .join("\n");
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("adapter/device '{}' is ambiguous; matches:\n{}", want, list),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// WinDivert raw socket
// ---------------------------------------------------------------------------

const RX_BATCH: usize = 64;
const RX_SLOT: usize = 2048;
const RX_QUEUE_MAX: usize = 1024;
const RX_DRAIN_MAX: usize = 512;
const RX_FREE_MAX: usize = 1024;
// WaitForMultipleObjects accepts at most 64 handles; one is the WinDivert RX event.
const MAX_UDP_WAIT: usize = 63;

/// Incoming packet queue plus a pool of reusable packet buffers.
/// The RX thread copies into pooled `Vec`s (no heap allocation per packet after
/// warm-up) and `recv_packets` returns the buffers to the free list after use.
struct RxState {
    ready: VecDeque<Vec<u8>>,
    free: Vec<Vec<u8>>,
}

impl RxState {
    fn take_buf(&mut self) -> Vec<u8> {
        self.free.pop().unwrap_or_default()
    }

    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.free.len() < RX_FREE_MAX {
            buf.clear();
            self.free.push(buf);
        }
    }

    fn push_slice(&mut self, data: &[u8]) {
        if self.ready.len() >= RX_QUEUE_MAX {
            if let Some(old) = self.ready.pop_front() {
                self.recycle(old);
            }
        }
        let mut buf = self.take_buf();
        buf.extend_from_slice(data);
        self.ready.push_back(buf);
    }
}

pub struct RawSocket {
    api: Arc<WdApi>,
    rx: usize,
    tx: usize,
    queue: Arc<Mutex<RxState>>,
    rx_scratch: Vec<Vec<u8>>,
    event: usize,
    udp_events: HashMap<usize, Handle>,
    rx_thread: Option<JoinHandle<()>>,
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        unsafe {
            (self.api.shutdown)(self.rx as Handle, WD_SHUTDOWN_RECV);
        }
        if let Some(t) = self.rx_thread.take() {
            let _ = t.join();
        }
        for (fd, ev) in self.udp_events.drain() {
            unsafe {
                WSAEventSelect(fd, ptr::null_mut(), 0);
                WSACloseEvent(ev);
            }
        }
        unsafe {
            (self.api.close)(self.rx as Handle);
            (self.api.close)(self.tx as Handle);
            if self.event != 0 {
                CloseHandle(self.event as Handle);
            }
        }
    }
}

fn filters_for(filter: RxFilter) -> (String, String) {
    let mut rx: Vec<String> = Vec::with_capacity(2);
    let mut tx: Vec<String> = Vec::with_capacity(2);
    if let Some(tcp) = filter.tcp {
        match tcp {
            // Client: RX = inbound server->client packets; TX = our outbound injected packets.
            TcpFilter::Client { sport, dport } => {
                rx.push(format!("(tcp.SrcPort == {} and tcp.DstPort == {})", sport, dport));
                tx.push(format!("(tcp.SrcPort == {} and tcp.DstPort == {})", dport, sport));
            }
            // Server: RX = inbound client->server packets; TX = our outbound injected replies.
            TcpFilter::Server { dport } => {
                rx.push(format!("(tcp.DstPort == {})", dport));
                tx.push(format!("(tcp.SrcPort == {})", dport));
            }
        }
    }
    if let Some(icmp) = filter.icmp {
        match icmp {
            IcmpFilter::Server => {
                rx.push("(icmp.Type == 8)".to_string());
                tx.push("(icmp.Type == 0)".to_string());
            }
            IcmpFilter::Client { body } => {
                rx.push(format!("(icmp.Type == 0 and icmp.Body == {})", body));
                tx.push(format!("(icmp.Type == 8 and icmp.Body == {})", body));
            }
        }
    }
    let join = |mut parts: Vec<String>| -> String {
        if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            format!("({})", parts.join(" or "))
        }
    };
    (
        format!("inbound and ip and {}", join(rx)),
        format!("outbound and ip and {}", join(tx)),
    )
}

fn rx_loop(
    rx: Handle,
    event: Handle,
    recv_ex: WdRecvExFn,
    recv: WdRecvFn,
    queue: Arc<Mutex<RxState>>,
) {
    let debug = debug_enabled();
    let mut buf = vec![0u8; RX_BATCH * RX_SLOT];
    let mut addrs = [WdAddress::default(); RX_BATCH];
    let mut big = vec![0u8; 65535];
    let mut ranges = [(0usize, 0usize); RX_BATCH];
    loop {
        let mut addr_len: Uint = (RX_BATCH * WD_ADDR_SIZE) as Uint;
        let mut recv_len: Uint = 0;
        let ok = unsafe {
            recv_ex(
                rx,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as Uint,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if matches!(code, 995 | 6) {
                // ERROR_OPERATION_ABORTED / ERROR_INVALID_HANDLE: handle shut down.
                break;
            }
            if code == 122 {
                // ERROR_INSUFFICIENT_BUFFER: rare oversized packet; read one packet with a 64 KiB buffer.
                let mut n: Uint = 0;
                let mut a = WdAddress::default();
                let r = unsafe { recv(rx, big.as_mut_ptr() as *mut c_void, big.len() as Uint, &mut n, &mut a) };
                if r != 0 {
                    if n as usize >= 20 {
                        let n = n as usize;
                        queue.lock().unwrap().push_slice(&big[..n]);
                        unsafe { SetEvent(event) };
                    }
                } else {
                    let c2 = unsafe { GetLastError() };
                    if matches!(c2, 995 | 6) {
                        break;
                    }
                    unsafe { Sleep(1) };
                }
                continue;
            }
            if debug {
                eprintln!("[raw win] WinDivertRecvEx failed: error {}", code);
            }
            unsafe { Sleep(1) };
            continue;
        }
        let total = (recv_len as usize).min(buf.len());
        let npkts = (addr_len as usize) / WD_ADDR_SIZE;
        let mut off = 0usize;
        let mut nr = 0usize;
        for _ in 0..npkts {
            if off + 20 > total {
                break;
            }
            let ihl = ((buf[off] & 0x0f) as usize) * 4;
            let tot = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            if ihl < 20 || tot < ihl || off + tot > total {
                if debug {
                    eprintln!("[raw win] malformed batched packet at off {} (ihl {}, tot {}, total {})", off, ihl, tot, total);
                }
                break;
            }
            ranges[nr] = (off, tot);
            nr += 1;
            off += tot;
        }
        if nr > 0 {
            // One mutex acquisition per WinDivert batch instead of per packet.
            {
                let mut q = queue.lock().unwrap();
                for &(off, tot) in &ranges[..nr] {
                    q.push_slice(&buf[off..off + tot]);
                }
            }
            unsafe {
                SetEvent(event);
            }
        } else if debug {
            eprintln!("[raw win] WinDivertRecvEx: {} bytes, {} addrs, no parsable IPv4 packet", total, npkts);
        }
    }
}

impl RawSocket {
    pub fn open(_iface: &str, filter: RxFilter) -> io::Result<Self> {
        let (api, dir) = load_windivert()?;
        let api = Arc::new(api);
        let debug = debug_enabled();
        let (rx_filter, tx_filter) = filters_for(filter);
        if debug {
            eprintln!("[raw win] WinDivert 2.2.2 files: {}", dir.display());
            eprintln!("[raw win] rx filter: {}", rx_filter);
            eprintln!("[raw win] tx filter: {}", tx_filter);
        }
        let rx = open_handle(&api, &rx_filter, 0)?;
        let tx = match open_handle(&api, &tx_filter, WD_FLAG_SEND_ONLY) {
            Ok(h) => h,
            Err(e) => {
                unsafe {
                    (api.close)(rx);
                }
                return Err(e);
            }
        };
        tune_handle(&api, rx);
        tune_handle(&api, tx);
        let event = unsafe { CreateEventW(ptr::null_mut(), 0, 0, ptr::null()) };
        if event.is_null() {
            let e = io::Error::last_os_error();
            unsafe {
                (api.close)(rx);
                (api.close)(tx);
            }
            return Err(e);
        }
        let queue: Arc<Mutex<RxState>> = Arc::new(Mutex::new(RxState {
            ready: VecDeque::with_capacity(64),
            free: Vec::with_capacity(64),
        }));
        let q2 = Arc::clone(&queue);
        let recv_ex = api.recv_ex;
        let recv = api.recv;
        let rx_u = rx as usize;
        let ev_u = event as usize;
        let spawned = thread::Builder::new()
            .name("fastcp-windivert-rx".to_string())
            .spawn(move || rx_loop(rx_u as Handle, ev_u as Handle, recv_ex, recv, q2));
        let rx_thread = match spawned {
            Ok(h) => h,
            Err(e) => {
                unsafe {
                    (api.close)(rx);
                    (api.close)(tx);
                    CloseHandle(event);
                }
                return Err(e);
            }
        };
        Ok(RawSocket {
            api,
            rx: rx as usize,
            tx: tx as usize,
            queue,
            rx_scratch: Vec::with_capacity(64),
            event: event as usize,
            udp_events: HashMap::new(),
            rx_thread: Some(rx_thread),
        })
    }

    #[inline]
    fn queue_nonempty(&self) -> bool {
        !self.queue.lock().unwrap().ready.is_empty()
    }

    /// Keep a WSA event (FD_READ | FD_CLOSE) associated with each currently polled UDP
    /// socket; unregister/close events for sockets that disappeared (expired sessions).
    fn sync_udp_events(&mut self, udps: &[&UdpSocket]) -> io::Result<()> {
        if !self.udp_events.is_empty() {
            let stale: Vec<usize> = self
                .udp_events
                .keys()
                .copied()
                .filter(|fd| !udps.iter().any(|u| u.as_raw_socket() as usize == *fd))
                .collect();
            for fd in stale {
                if let Some(ev) = self.udp_events.remove(&fd) {
                    unsafe {
                        WSAEventSelect(fd, ptr::null_mut(), 0);
                        WSACloseEvent(ev);
                    }
                }
            }
        }
        for u in udps {
            let fd = u.as_raw_socket() as usize;
            if self.udp_events.contains_key(&fd) {
                continue;
            }
            let ev = unsafe { WSACreateEvent() };
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            if unsafe { WSAEventSelect(fd, ev, FD_READ | FD_CLOSE) } != 0 {
                let e = io::Error::last_os_error();
                unsafe {
                    WSACloseEvent(ev);
                }
                return Err(e);
            }
            self.udp_events.insert(fd, ev);
        }
        Ok(())
    }

    pub fn recv_packets<F: FnMut(&mut [u8])>(&mut self, mut f: F) -> io::Result<usize> {
        let mut items = std::mem::take(&mut self.rx_scratch);
        items.clear();
        {
            let mut q = self.queue.lock().unwrap();
            let n = q.ready.len().min(RX_DRAIN_MAX);
            for _ in 0..n {
                if let Some(p) = q.ready.pop_front() {
                    items.push(p);
                }
            }
        }
        let count = items.len();
        for p in &mut items {
            f(p.as_mut_slice());
        }
        {
            let mut q = self.queue.lock().unwrap();
            for p in items.drain(..) {
                q.recycle(p);
            }
        }
        self.rx_scratch = items;
        Ok(count)
    }

    pub fn send_packets(&mut self, batch: &TxBatch) -> io::Result<usize> {
        let n = batch.meta.len();
        if n == 0 {
            return Ok(0);
        }
        let mut sent = 0usize;
        let mut start = 0usize;
        let mut stalls = 0u32;
        let mut addrs = [WdAddress::default(); WD_BATCH_MAX];
        for a in addrs.iter_mut() {
            *a = WdAddress::outbound();
        }
        while start < n {
            let chunk = (n - start).min(WD_BATCH_MAX);
            let off = batch.meta[start].off as usize;
            let last = &batch.meta[start + chunk - 1];
            let end = last.off as usize + last.len as usize;
            if off >= end || end > batch.data.len() {
                break;
            }
            let bytes = &batch.data[off..end];
            let mut send_len: Uint = 0;
            let ok = unsafe {
                (self.api.send_ex)(
                    self.tx as Handle,
                    bytes.as_ptr() as *const c_void,
                    bytes.len() as Uint,
                    &mut send_len,
                    0,
                    addrs.as_ptr(),
                    (chunk * WD_ADDR_SIZE) as Uint,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                // Queue full / transient resource errors: retry briefly before giving up.
                if matches!(code, 8 | 105 | 121 | 122 | 232 | 258) {
                    stalls += 1;
                    if stalls > 1000 {
                        return Err(wd_err("WinDivertSendEx", code));
                    }
                    unsafe { Sleep(1) };
                    continue;
                }
                return Err(wd_err("WinDivertSendEx", code));
            }
            stalls = 0;
            let total_bytes = bytes.len();
            let got = (send_len as usize).min(total_bytes);
            let mut k = 0usize;
            if got == 0 || got >= total_bytes {
                k = chunk;
            } else {
                let mut acc = 0usize;
                while k < chunk && acc < got {
                    acc += batch.meta[start + k].len as usize;
                    k += 1;
                }
                if k == 0 {
                    k = 1;
                }
            }
            sent += k;
            start += k;
        }
        Ok(sent)
    }

    /// Wait until RX packets are queued or any UDP socket is readable (or timeout).
    ///
    /// Event-driven: the WinDivert RX thread signals `self.event` on every queued packet,
    /// and each local UDP socket has a WSA event (FD_READ) waited on together with it via
    /// WaitForMultipleObjects. This wakes immediately on either source. The previous
    /// implementation polled only the UDP sockets with a 2 ms WSAPoll timeout while
    /// re-checking the RX queue between iterations; Windows quantises that timeout to the
    /// default ~15.6 ms timer tick, adding ~8-10 ms average latency to inbound tunnel packets.
    pub fn wait_io(&mut self, udps: &[&UdpSocket], timeout_ms: i32) -> io::Result<(bool, Vec<bool>)> {
        self.sync_udp_events(udps)?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        let mut handles: Vec<Handle> = Vec::with_capacity(udps.len().min(MAX_UDP_WAIT) + 1);
        loop {
            let rx_ready = self.queue_nonempty();
            let mut pfds: Vec<WsaPollFd> = udps
                .iter()
                .map(|u| WsaPollFd { fd: u.as_raw_socket() as usize, events: 0x0100, revents: 0 })
                .collect();
            let pr = if pfds.is_empty() {
                0
            } else {
                unsafe {
                    let r = WSAPoll(pfds.as_mut_ptr(), pfds.len() as u32, 0);
                    if r < 0 {
                        // Transient WSA error (e.g. WSAEINTR); treat as "no socket ready" and retry.
                        0
                    } else {
                        r
                    }
                }
            };
            let mut ready = vec![false; pfds.len()];
            if pr > 0 {
                for (i, p) in pfds.iter().enumerate() {
                    ready[i] = p.revents & (0x0100 | 0x0200 | 0x0001 | 0x0002) != 0;
                }
            }
            let udp_any = ready.iter().any(|x| *x);
            if rx_ready || udp_any {
                return Ok((rx_ready, ready));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok((false, ready));
            }
            let rem = (deadline.duration_since(now).as_millis() as u32).max(1);
            if pfds.is_empty() {
                // No UDP sockets yet (e.g. server waiting for first SYN): sleep on the RX event.
                unsafe {
                    WaitForSingleObject(self.event as Handle, rem.min(20));
                }
            } else if udps.len() <= MAX_UDP_WAIT {
                handles.clear();
                handles.push(self.event as Handle);
                for u in udps {
                    let fd = u.as_raw_socket() as usize;
                    let ev = match self.udp_events.get(&fd) {
                        Some(&ev) => ev,
                        None => {
                            return Err(io::Error::new(io::ErrorKind::Other, "UDP wait event not registered"))
                        }
                    };
                    handles.push(ev);
                }
                let r = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, rem) };
                if r == WAIT_TIMEOUT {
                    continue;
                }
                if r == WAIT_FAILED {
                    return Err(io::Error::last_os_error());
                }
                // Index 0 is the auto-reset RX event (already consumed by the wait).
                // For a UDP event (index >= 1), enumerate/reset it so it does not stay
                // signaled; the next loop iteration confirms readiness with WSAPoll(0).
                let idx = r as usize;
                if idx >= 1 && idx < handles.len() {
                    let fd = udps[idx - 1].as_raw_socket() as usize;
                    if let Some(&ev) = self.udp_events.get(&fd) {
                        let mut ne = WsaNetworkEvents { network_events: 0, error_code: [0; 10] };
                        unsafe {
                            WSAEnumNetworkEvents(fd, ev, &mut ne);
                        }
                    }
                }
            } else {
                // More than 63 UDP sessions: WaitForMultipleObjects cannot cover them all.
                // Fall back to short polling for all sockets; socket events stay registered
                // and are reset on demand if the count later drops back to <= 63.
                unsafe {
                    WSAPoll(pfds.as_mut_ptr(), pfds.len() as u32, rem.min(2) as c_int);
                }
            }
        }
    }
}
