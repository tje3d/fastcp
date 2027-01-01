// Windows backend: Npcap/WinPcap (wpcap.dll) for RX/TX + GetAdaptersInfo/SendARP for
// local IPv4/MAC and next-hop MAC resolution. All Win32 APIs are loaded dynamically so
// the binary has no extra import-library dependency besides Npcap at runtime.
use super::*;
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::net::UdpSocket;
use std::os::raw::{c_int, c_void};
use std::os::windows::io::AsRawSocket;
use std::ptr;
use std::time::{Duration, Instant};

type Handle = *mut c_void;
type Dword = u32;
type Int = i32;
type PcapT = c_void;

extern "system" {
    fn LoadLibraryA(name: *const c_char) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn WaitForSingleObject(handle: Handle, ms: Dword) -> Dword;
    fn Sleep(ms: Dword);
}

#[repr(C)]
struct WsaPollFd {
    fd: usize,
    events: i16,
    revents: i16,
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSAPoll(fds: *mut WsaPollFd, nfds: u32, timeout: Int) -> Int;
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct Timeval {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
struct PcapPkthdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *mut c_void,
}

type PcapFindAllDevsFn = unsafe extern "system" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type PcapFreeAllDevsFn = unsafe extern "system" fn(*mut PcapIf);
type PcapOpenLiveFn = unsafe extern "system" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type PcapCompileFn = unsafe extern "system" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type PcapFreeCodeFn = unsafe extern "system" fn(*mut BpfProgram);
type PcapSetFilterFn = unsafe extern "system" fn(*mut PcapT, *mut BpfProgram) -> c_int;
type PcapSetNonBlockFn = unsafe extern "system" fn(*mut PcapT, c_int, *mut c_char) -> c_int;
type PcapGetEventFn = unsafe extern "system" fn(*mut PcapT) -> Handle;
type PcapNextExFn = unsafe extern "system" fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
type PcapSendPacketFn = unsafe extern "system" fn(*mut PcapT, *const u8, c_int) -> c_int;
type PcapCloseFn = unsafe extern "system" fn(*mut PcapT);
type PcapGetErrFn = unsafe extern "system" fn(*mut PcapT) -> *const c_char;
type PcapDatalinkFn = unsafe extern "system" fn(*mut PcapT) -> c_int;
type PcapSetBuffFn = unsafe extern "system" fn(*mut PcapT, c_int) -> c_int;
type GetAdaptersInfoFn = unsafe extern "system" fn(*mut IpAdapterInfo, *mut u32) -> u32;
type SendArpFn = unsafe extern "system" fn(u32, u32, *mut u8, *mut u32) -> u32;
type GetBestRouteFn = unsafe extern "system" fn(u32, u32, *mut MibIpforwardRow) -> u32;

struct Api {
    _wpcap: *mut c_void,
    _iphlp: *mut c_void,
    pcap_findalldevs: PcapFindAllDevsFn,
    pcap_freealldevs: PcapFreeAllDevsFn,
    pcap_open_live: PcapOpenLiveFn,
    pcap_compile: PcapCompileFn,
    pcap_freecode: PcapFreeCodeFn,
    pcap_setfilter: PcapSetFilterFn,
    pcap_setnonblock: PcapSetNonBlockFn,
    pcap_getevent: PcapGetEventFn,
    pcap_next_ex: PcapNextExFn,
    pcap_sendpacket: PcapSendPacketFn,
    pcap_close: PcapCloseFn,
    pcap_geterr: PcapGetErrFn,
    pcap_datalink: PcapDatalinkFn,
    pcap_setbuff: Option<PcapSetBuffFn>,
    get_adapters_info: GetAdaptersInfoFn,
    send_arp: SendArpFn,
    get_best_route: GetBestRouteFn,
}

fn load_lib(name: &[u8]) -> io::Result<*mut c_void> {
    let h = unsafe { LoadLibraryA(name.as_ptr() as *const c_char) };
    if h.is_null() {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("cannot load {}", String::from_utf8_lossy(&name[..name.len() - 1]))))
    } else {
        Ok(h)
    }
}

unsafe fn sym<T: Copy>(lib: *mut c_void, dll: &str, name: &[u8]) -> io::Result<T> {
    let p = GetProcAddress(lib, name.as_ptr() as *const c_char);
    if p.is_null() {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("{}: missing export {}", dll, String::from_utf8_lossy(&name[..name.len() - 1]))))
    } else {
        Ok(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

unsafe fn opt_sym<T: Copy>(lib: *mut c_void, name: &[u8]) -> Option<T> {
    let p = GetProcAddress(lib, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn load_api() -> io::Result<Api> {
    unsafe {
        let wpcap = load_lib(b"wpcap.dll\0").map_err(|e| {
            io::Error::new(e.kind(), "wpcap.dll not found - install Npcap (https://npcap.com) or WinPcap first")
        })?;
        let iphlp = load_lib(b"iphlpapi.dll\0")?;
        Ok(Api {
            _wpcap: wpcap,
            _iphlp: iphlp,
            pcap_findalldevs: sym(wpcap, "wpcap.dll", b"pcap_findalldevs\0")?,
            pcap_freealldevs: sym(wpcap, "wpcap.dll", b"pcap_freealldevs\0")?,
            pcap_open_live: sym(wpcap, "wpcap.dll", b"pcap_open_live\0")?,
            pcap_compile: sym(wpcap, "wpcap.dll", b"pcap_compile\0")?,
            pcap_freecode: sym(wpcap, "wpcap.dll", b"pcap_freecode\0")?,
            pcap_setfilter: sym(wpcap, "wpcap.dll", b"pcap_setfilter\0")?,
            pcap_setnonblock: sym(wpcap, "wpcap.dll", b"pcap_setnonblock\0")?,
            pcap_getevent: sym(wpcap, "wpcap.dll", b"pcap_getevent\0")?,
            pcap_next_ex: sym(wpcap, "wpcap.dll", b"pcap_next_ex\0")?,
            pcap_sendpacket: sym(wpcap, "wpcap.dll", b"pcap_sendpacket\0")?,
            pcap_close: sym(wpcap, "wpcap.dll", b"pcap_close\0")?,
            pcap_geterr: sym(wpcap, "wpcap.dll", b"pcap_geterr\0")?,
            pcap_datalink: sym(wpcap, "wpcap.dll", b"pcap_datalink\0")?,
            pcap_setbuff: opt_sym(wpcap, b"pcap_setbuff\0"),
            get_adapters_info: sym(iphlp, "iphlpapi.dll", b"GetAdaptersInfo\0")?,
            send_arp: sym(iphlp, "iphlpapi.dll", b"SendARP\0")?,
            get_best_route: sym(iphlp, "iphlpapi.dll", b"GetBestRoute\0")?,
        })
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

#[repr(C)]
struct MibIpforwardRow {
    data: [u32; 32],
}

// Compile-time layout checks (C layout verified against mingw-w64 headers for x86_64).
const _: () = {
    assert!(std::mem::size_of::<IpAdapterInfo>() == 704);
    assert!(std::mem::size_of::<IpAddrString>() == 48);
    assert!(std::mem::offset_of!(IpAdapterInfo, adapter_name) == 12);
    assert!(std::mem::offset_of!(IpAdapterInfo, description) == 272);
    assert!(std::mem::offset_of!(IpAdapterInfo, address_length) == 404);
    assert!(std::mem::offset_of!(IpAdapterInfo, address) == 408);
    assert!(std::mem::offset_of!(IpAdapterInfo, ip_address_list) == 440);
    assert!(std::mem::offset_of!(IpAdapterInfo, gateway_list) == 488);
    assert!(std::mem::size_of::<PcapPkthdr>() == 16);
    assert!(std::mem::size_of::<BpfProgram>() == 16);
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
    mask: Ipv4Addr,
    mac: [u8; 6],
    gateway: Option<Ipv4Addr>,
}

fn get_adapters(api: &Api) -> io::Result<Vec<OwnedAdapter>> {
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
        let mask_s = c_arr_string(&a.ip_address_list.ip_mask);
        if let (Ok(local_ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>()) {
            if !local_ip.is_unspecified() && !local_ip.is_loopback() && a.address_length as usize <= MAX_ADAPTER_ADDRESS_LENGTH {
                let alen = a.address_length as usize;
                let mut mac = [0u8; 6];
                if alen >= 6 {
                    mac.copy_from_slice(&a.address[..6]);
                }
                let gw_s = c_arr_string(&a.gateway_list.ip_address);
                let gateway = gw_s.parse::<Ipv4Addr>().ok().filter(|g| !g.is_unspecified());
                out.push(OwnedAdapter { adapter_name, description, local_ip, mask, mac, gateway });
            }
        }
        cur = a.next;
    }
    Ok(out)
}

struct PcapDev {
    name: String,
    desc: String,
}

fn list_pcap_devs(api: &Api) -> io::Result<Vec<PcapDev>> {
    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0 as c_char; 256];
    let r = unsafe { (api.pcap_findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) };
    if r != 0 {
        let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().into_owned();
        return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_findalldevs: {}", msg)));
    }
    let mut out = Vec::new();
    let mut cur = alldevs;
    while !cur.is_null() {
        let d = unsafe { &*cur };
        let name = unsafe { if d.name.is_null() { String::new() } else { CStr::from_ptr(d.name).to_string_lossy().into_owned() } };
        let desc = unsafe { if d.description.is_null() { String::new() } else { CStr::from_ptr(d.description).to_string_lossy().into_owned() } };
        if !name.is_empty() {
            out.push(PcapDev { name, desc });
        }
        cur = d.next;
    }
    unsafe { (api.pcap_freealldevs)(alldevs) };
    Ok(out)
}

struct Resolved {
    pcap_name: String,
    local_ip: Ipv4Addr,
    mac: [u8; 6],
    gateway: Option<Ipv4Addr>,
    mask: Ipv4Addr,
}

fn resolve_dev(api: &Api, iface: &str) -> io::Result<Resolved> {
    let want = iface.trim();
    if want.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "--dev/device name is empty"));
    }
    let want_l = lc(want);
    let devs = list_pcap_devs(api)?;
    if devs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Npcap reported no devices (is Npcap installed with driver?)"));
    }
    let adapters = get_adapters(api).unwrap_or_default();

    let mut dev_idx: Option<usize> = None;
    let mut ad_idx: Option<usize> = None;

    // 1) exact pcap device name
    for (i, d) in devs.iter().enumerate() {
        if d.name.eq_ignore_ascii_case(want) || d.name.trim_matches('"').eq_ignore_ascii_case(want) {
            dev_idx = Some(i);
            break;
        }
    }
    // 2) substring of pcap name/description
    if dev_idx.is_none() {
        let cands: Vec<usize> = devs
            .iter()
            .enumerate()
            .filter(|(_, d)| lc(&d.name).contains(&want_l) || lc(&d.desc).contains(&want_l))
            .map(|(i, _)| i)
            .collect();
        if cands.len() == 1 {
            dev_idx = Some(cands[0]);
        } else if cands.len() > 1 {
            let list = cands.iter().map(|&i| format!("  {}  [{}]", devs[i].name, devs[i].desc)).collect::<Vec<_>>().join("\n");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("device '{}' is ambiguous; matches:\n{}", want, list)));
        }
    }
    // 3) substring of adapter description / GUID
    if dev_idx.is_none() {
        let acands: Vec<usize> = adapters
            .iter()
            .enumerate()
            .filter(|(_, a)| lc(&a.description).contains(&want_l) || lc(&a.adapter_name).contains(&want_l))
            .map(|(i, _)| i)
            .collect();
        if acands.len() == 1 {
            let ai = acands[0];
            let guid_l = lc(&adapters[ai].adapter_name);
            let desc_l = lc(&adapters[ai].description);
            let dcands: Vec<usize> = devs
                .iter()
                .enumerate()
                .filter(|(_, d)| lc(&d.name).contains(&guid_l) || lc(&d.desc) == desc_l)
                .map(|(i, _)| i)
                .collect();
            if dcands.len() == 1 {
                ad_idx = Some(ai);
                dev_idx = Some(dcands[0]);
            } else if dcands.len() > 1 {
                let list = dcands.iter().map(|&i| format!("  {}  [{}]", devs[i].name, devs[i].desc)).collect::<Vec<_>>().join("\n");
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("adapter '{}' maps to multiple Npcap devices:\n{}", want, list)));
            }
        } else if acands.len() > 1 {
            let list = acands.iter().map(|&i| format!("  {}  [{}]", adapters[i].description, adapters[i].adapter_name)).collect::<Vec<_>>().join("\n");
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("adapter '{}' is ambiguous; matches:\n{}", want, list)));
        }
    }
    let di = match dev_idx {
        Some(i) => i,
        None => {
            let list = devs.iter().map(|d| format!("  {}  [{}]", d.name, d.desc)).collect::<Vec<_>>().join("\n");
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no Npcap device matches '{}'. Use --dev with one of:\n{}", want, list),
            ));
        }
    };
    let dev = &devs[di];
    let dev_name_l = lc(&dev.name);
    let dev_desc_l = lc(&dev.desc);

    let ai = match ad_idx {
        Some(i) => Some(i),
        None => adapters
            .iter()
            .position(|a| !a.adapter_name.is_empty() && dev_name_l.contains(&lc(&a.adapter_name)))
            .or_else(|| adapters.iter().position(|a| !a.description.is_empty() && lc(&a.description) == dev_desc_l)),
    };
    let ai = match ai {
        Some(i) => i,
        None => {
            let list = adapters.iter().map(|a| format!("  {}  [{}]  {}", a.description, a.local_ip, a.adapter_name)).collect::<Vec<_>>().join("\n");
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("cannot match Npcap device '{}' to a Windows IPv4 adapter. Adapters:\n{}", dev.name, list),
            ));
        }
    };
    let a = &adapters[ai];
    Ok(Resolved {
        pcap_name: dev.name.clone(),
        local_ip: a.local_ip,
        mac: a.mac,
        gateway: a.gateway,
        mask: a.mask,
    })
}

pub fn local_ipv4(iface: &str) -> io::Result<Ipv4Addr> {
    let api = load_api()?;
    Ok(resolve_dev(&api, iface)?.local_ip)
}

pub struct RawSocket {
    api: Api,
    handle: *mut PcapT,
    event: Handle,
    local_ip: Ipv4Addr,
    mac: [u8; 6],
    gateway: Option<Ipv4Addr>,
    mask: Ipv4Addr,
    dst_macs: HashMap<Ipv4Addr, [u8; 6]>,
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { (self.api.pcap_close)(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl RawSocket {
    pub fn open(iface: &str, filter: RxFilter) -> io::Result<Self> {
        let api = load_api()?;
        let res = resolve_dev(&api, iface)?;
        let c_name = CString::new(res.pcap_name.clone()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad device name"))?;
        let mut errbuf = [0 as c_char; 256];
        let handle = unsafe { (api.pcap_open_live)(c_name.as_ptr(), 65535, 1, 1, errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().into_owned();
            return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_open_live({}): {}", res.pcap_name, msg)));
        }
        // optional buffer tuning: pcap_setbuff(handle, 8MB)
        if let Some(setbuff) = api.pcap_setbuff {
            unsafe { setbuff(handle, 8 * 1024 * 1024) };
        }
        let dlt = unsafe { (api.pcap_datalink)(handle) };
        if dlt != 1 {
            unsafe { (api.pcap_close)(handle) };
            return Err(io::Error::new(io::ErrorKind::Other, format!("unsupported pcap linktype {} on {} (need Ethernet=1)", dlt, res.pcap_name)));
        }
        let filter_str = match filter {
            RxFilter::Server { dport } => format!("ip and tcp and dst port {}", dport),
            RxFilter::Client { sport, dport } => format!("ip and tcp and src port {} and dst port {}", sport, dport),
        };
        let c_filter = CString::new(filter_str.clone()).unwrap();
        let mut prog = BpfProgram { bf_len: 0, bf_insns: ptr::null_mut() };
        if unsafe { (api.pcap_compile)(handle, &mut prog, c_filter.as_ptr(), 1, 0xffff_ffff) } != 0 {
            let msg = unsafe { CStr::from_ptr((api.pcap_geterr)(handle)).to_string_lossy().into_owned() };
            unsafe { (api.pcap_close)(handle) };
            return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_compile('{}'): {}", filter_str, msg)));
        }
        let sf = unsafe { (api.pcap_setfilter)(handle, &mut prog) };
        unsafe { (api.pcap_freecode)(&mut prog) };
        if sf != 0 {
            let msg = unsafe { CStr::from_ptr((api.pcap_geterr)(handle)).to_string_lossy().into_owned() };
            unsafe { (api.pcap_close)(handle) };
            return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_setfilter: {}", msg)));
        }
        if unsafe { (api.pcap_setnonblock)(handle, 1, errbuf.as_mut_ptr()) } != 0 {
            let msg = unsafe { CStr::from_ptr(errbuf.as_ptr()) }.to_string_lossy().into_owned();
            unsafe { (api.pcap_close)(handle) };
            return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_setnonblock: {}", msg)));
        }
        let event = unsafe { (api.pcap_getevent)(handle) };
        if event.is_null() {
            unsafe { (api.pcap_close)(handle) };
            return Err(io::Error::new(io::ErrorKind::Other, "pcap_getevent returned NULL (Npcap 0.9984+/WinPcap 4.1.1+ required)"));
        }
        Ok(RawSocket {
            api,
            handle,
            event,
            local_ip: res.local_ip,
            mac: res.mac,
            gateway: res.gateway,
            mask: res.mask,
            dst_macs: HashMap::new(),
        })
    }

    fn pcap_err(&self) -> String {
        unsafe { CStr::from_ptr((self.api.pcap_geterr)(self.handle)).to_string_lossy().into_owned() }
    }

    pub fn recv_packets<F: FnMut(&[u8])>(&mut self, mut f: F) -> io::Result<usize> {
        let mut count = 0usize;
        for _ in 0..512 {
            let mut hdr: *mut PcapPkthdr = ptr::null_mut();
            let mut data: *const u8 = ptr::null();
            let r = unsafe { (self.api.pcap_next_ex)(self.handle, &mut hdr, &mut data) };
            if r == 1 {
                if !hdr.is_null() && !data.is_null() {
                    let caplen = unsafe { (*hdr).caplen } as usize;
                    if caplen >= 34 {
                        let frame = unsafe { std::slice::from_raw_parts(data, caplen) };
                        if let Some(ip) = strip_ethernet(frame) {
                            f(ip);
                            count += 1;
                        }
                    }
                }
            } else if r == 0 || r == -2 {
                break;
            } else {
                let msg = self.pcap_err();
                return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_next_ex: {}", msg)));
            }
        }
        Ok(count)
    }

    fn next_hop(&self, dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
        let d = u32::from(dst);
        let l = u32::from(self.local_ip);
        let m = u32::from(self.mask);
        if (d & m) == (l & m) {
            return Ok(dst);
        }
        if let Some(g) = self.gateway {
            if !g.is_unspecified() {
                return Ok(g);
            }
        }
        let mut row = MibIpforwardRow { data: [0u32; 32] };
        let r = unsafe {
            (self.api.get_best_route)(
                u32::from_ne_bytes(dst.octets()),
                u32::from_ne_bytes(self.local_ip.octets()),
                &mut row,
            )
        };
        if r != 0 {
            return Err(io::Error::new(io::ErrorKind::Other, format!("GetBestRoute({}) failed: {}", dst, r)));
        }
        Ok(Ipv4Addr::from(row.data[3].to_ne_bytes()))
    }

    fn dst_mac(&mut self, dst: Ipv4Addr) -> io::Result<[u8; 6]> {
        if let Some(m) = self.dst_macs.get(&dst) {
            return Ok(*m);
        }
        let hop = self.next_hop(dst)?;
        let mut mac = [0u8; 6];
        let mut len: u32 = 6;
        let r = unsafe {
            (self.api.send_arp)(
                u32::from_ne_bytes(hop.octets()),
                u32::from_ne_bytes(self.local_ip.octets()),
                mac.as_mut_ptr(),
                &mut len,
            )
        };
        if r != 0 || (len as usize) < 6 {
            return Err(io::Error::new(io::ErrorKind::Other, format!("SendARP({}) failed: error {}", hop, r)));
        }
        self.dst_macs.insert(dst, mac);
        Ok(mac)
    }

    pub fn send_packets(&mut self, batch: &TxBatch) -> io::Result<usize> {
        let mut sent = 0usize;
        let mut frame = [0u8; 14 + 1500];
        for m in &batch.meta {
            let off = m.off as usize;
            let len = m.len as usize;
            if len < 20 || len > 1500 || off + len > batch.data.len() {
                continue;
            }
            let dst_mac = self.dst_mac(m.dst)?;
            frame[0..6].copy_from_slice(&dst_mac);
            frame[6..12].copy_from_slice(&self.mac);
            frame[12] = 0x08;
            frame[13] = 0x00;
            frame[14..14 + len].copy_from_slice(&batch.data[off..off + len]);
            let total = 14 + len;
            let mut stalls = 0u32;
            loop {
                let r = unsafe { (self.api.pcap_sendpacket)(self.handle, frame.as_ptr(), total as c_int) };
                if r == 0 {
                    sent += 1;
                    break;
                }
                stalls += 1;
                if stalls > 50 {
                    let msg = self.pcap_err();
                    return Err(io::Error::new(io::ErrorKind::Other, format!("pcap_sendpacket: {}", msg)));
                }
                unsafe { Sleep(1) };
            }
        }
        Ok(sent)
    }

    /// Wait until pcap has packets or any of the UDP sockets is readable (or timeout).
    pub fn wait_io(&self, udps: &[&UdpSocket], timeout_ms: i32) -> io::Result<(bool, Vec<bool>)> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        loop {
            let raw_ready = unsafe { WaitForSingleObject(self.event, 0) == 0 };
            let mut pfds: Vec<WsaPollFd> = udps
                .iter()
                .map(|u| WsaPollFd { fd: u.as_raw_socket() as usize, events: 0x0100, revents: 0 })
                .collect();
            let pr = if pfds.is_empty() {
                0
            } else {
                unsafe { WSAPoll(pfds.as_mut_ptr(), pfds.len() as u32, 0) }
            };
            if pr < 0 {
                return Err(io::Error::new(io::ErrorKind::Other, "WSAPoll failed"));
            }
            let mut ready = vec![false; pfds.len()];
            if pr > 0 {
                for (i, p) in pfds.iter().enumerate() {
                    ready[i] = p.revents & (0x0100 | 0x0200 | 0x0001 | 0x0002) != 0;
                }
            }
            if raw_ready || ready.iter().any(|x| *x) {
                return Ok((raw_ready, ready));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok((false, ready));
            }
            let rem = deadline.duration_since(now).as_millis().max(1);
            if pfds.is_empty() {
                let ms = rem.min(20) as u32;
                unsafe { WaitForSingleObject(self.event, ms) };
            } else {
                // Wait up to 1 ms for UDP input, then re-check the pcap event.
                unsafe { WSAPoll(pfds.as_mut_ptr(), pfds.len() as u32, 1) };
            }
        }
    }
}
