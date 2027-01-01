// Raw IPv4/TCP I/O: AF_PACKET RX + raw-IP TX on Linux, BPF RX + raw-IP TX on macOS,
// embedded WinDivert 2.2.2 (WFP driver + DLL extracted from the binary) on Windows.
#[cfg(not(windows))]
use std::ffi::CString;
use std::io;
#[cfg(not(windows))]
use std::mem;
use std::net::Ipv4Addr;
#[cfg(not(windows))]
use std::os::raw::{c_int, c_void};

/// Cached debug-flag lookup: `std::env::var_os` was being called in the hot
/// receive loop on macOS and per iteration on the client.
pub fn debug_enabled() -> bool {
    static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DEBUG.get_or_init(|| std::env::var_os("FASTCP_DEBUG").is_some())
}

/// Target kernel buffer size for raw/UDP sockets. Kept at 1 MiB (instead of the
/// earlier 4–8 MiB) to limit worst-case queueing latency under load: at
/// 110 Mbps, 1 MiB is roughly 70 ms of buffered data, while still absorbing
/// several batches of 64 × 1500 B packets. Per-session server UDP sockets also
/// multiply by session count, so smaller buffers save kernel memory as well.
pub const SOCKET_BUFFER_BYTES: i32 = 1024 * 1024;

#[derive(Clone, Copy)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum RxFilter {
    Server { dport: u16 },
    Client { sport: u16, dport: u16 },
}

struct TxMeta {
    off: u32,
    len: u32,
    dst: Ipv4Addr,
}

pub struct TxBatch {
    data: Vec<u8>,
    used: usize,
    meta: Vec<TxMeta>,
}

impl TxBatch {
    pub fn new() -> Self {
        TxBatch {
            data: vec![0u8; 64 * 1500],
            used: 0,
            meta: Vec::with_capacity(64),
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.used = 0;
        self.meta.clear();
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.meta.is_empty()
    }

    /// Reserve `cap` bytes and let `build` write the packet; it returns the used length.
    /// The backing buffer is initialized once and reused, so this does not zero-fill
    /// (`Vec::resize`/`truncate` in the previous implementation did) for every packet.
    #[inline]
    pub fn push<F: FnOnce(&mut [u8]) -> usize>(&mut self, dst: Ipv4Addr, cap: usize, build: F) {
        let off = self.used;
        if off + cap > self.data.len() {
            let new_len = (off + cap).next_power_of_two().max(64 * 1500);
            self.data.resize(new_len, 0);
        }
        let len = build(&mut self.data[off..off + cap]);
        debug_assert!(len <= cap && len > 0);
        self.used = off + len;
        self.meta.push(TxMeta { off: off as u32, len: len as u32, dst });
    }
}

#[cfg(target_os = "macos")]
#[inline]
fn ipv4_offset(frame: &[u8]) -> Option<usize> {
    if frame.len() < 34 {
        return None;
    }
    let mut et = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14usize;
    if et == 0x8100 {
        if frame.len() < 38 {
            return None;
        }
        et = u16::from_be_bytes([frame[16], frame[17]]);
        off = 18;
    }
    if et != 0x0800 {
        return None;
    }
    if frame.len() < off + 20 || (frame[off] >> 4) != 4 {
        return None;
    }
    Some(off)
}

#[cfg(not(windows))]
pub fn local_ipv4(iface: &str) -> io::Result<Ipv4Addr> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                if name == iface {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    found = Some(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no IPv4 address on {}", iface)))
    }
}

#[cfg(windows)]
pub fn local_ipv4(iface: &str) -> io::Result<Ipv4Addr> {
    imp::local_ipv4(iface)
}

/// Resolve the interface selector for Linux/macOS.
///
/// Accepts an explicit interface name (returned unchanged), a local IPv4
/// address (mapped to its interface), or empty/`auto`. For `auto` the client
/// asks the kernel which local address would be used to reach `remote` and
/// maps that address to its interface; the server (no remote) uses the default
/// route interface. Tunnels/loopback are skipped for auto-detection because the
/// raw backends expect Ethernet-framed traffic on a physical interface.
#[cfg(not(windows))]
pub fn resolve_device(dev: &str, remote: Option<Ipv4Addr>) -> io::Result<String> {
    let want = dev.trim();
    if !want.is_empty() && !want.eq_ignore_ascii_case("auto") {
        if let Ok(ip) = want.parse::<Ipv4Addr>() {
            let addrs = getifaddrs_ipv4()?;
            return addrs
                .into_iter()
                .find(|(_, a, _)| *a == ip)
                .map(|(name, _, _)| name)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("no network interface has local IPv4 {}", ip),
                    )
                });
        }
        return Ok(want.to_string());
    }

    let addrs = getifaddrs_ipv4()?;
    if let Some(remote_ip) = remote {
        if let Ok(local_ip) = local_ip_for_route(remote_ip) {
            if let Some((name, _, flags)) = addrs.iter().find(|(_, a, _)| *a == local_ip) {
                if is_physical_iface(*flags) {
                    return Ok(name.clone());
                }
            }
        }
    }
    if let Some(name) = default_route_iface() {
        match addrs.iter().find(|(n, _, _)| *n == name) {
            Some((_, _, flags)) if is_physical_iface(*flags) => return Ok(name),
            None => return Ok(name),
            _ => {}
        }
    }
    if let Some((name, _, _)) = addrs
        .iter()
        .find(|(_, ip, flags)| is_physical_iface(*flags) && !ip.is_loopback() && !ip.is_unspecified())
    {
        return Ok(name.clone());
    }
    let candidates = addrs
        .iter()
        .map(|(n, ip, _)| format!("{} ({})", n, ip))
        .collect::<Vec<_>>()
        .join(", ");
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "could not auto-detect an IPv4 network interface (candidates: {}); pass --dev <iface>",
            candidates
        ),
    ))
}

#[cfg(windows)]
pub fn resolve_device(dev: &str, _remote: Option<Ipv4Addr>) -> io::Result<String> {
    Ok(dev.to_string())
}

#[cfg(not(windows))]
fn local_ip_for_route(remote: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // UDP connect sends nothing; it only makes the kernel pick the route/local IP.
    sock.connect((remote, 9))?;
    match sock.local_addr()? {
        std::net::SocketAddr::V4(a) if !a.ip().is_unspecified() => Ok(*a.ip()),
        _ => Err(io::Error::new(io::ErrorKind::NotFound, "no route to remote")),
    }
}

#[cfg(not(windows))]
fn getifaddrs_ipv4() -> io::Result<Vec<(String, Ipv4Addr, u32)>> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                out.push((name, ip, ifa.ifa_flags as u32));
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        Ok(out)
    }
}

#[cfg(not(windows))]
fn is_physical_iface(flags: u32) -> bool {
    let need = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let exclude = (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32;
    (flags & need) == need && (flags & exclude) == 0
}

#[cfg(all(not(windows), target_os = "linux"))]
fn default_route_iface() -> Option<String> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[1] != "00000000" || cols[7] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        if flags & 0x1 == 0 {
            continue; // RTF_UP
        }
        let metric = cols[6].parse::<u32>().unwrap_or(0);
        if best.as_ref().map_or(true, |(m, _)| metric < *m) {
            best = Some((metric, cols[0].to_string()));
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(all(not(windows), target_os = "macos"))]
fn default_route_iface() -> Option<String> {
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim() == "interface" && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[cfg(all(not(windows), not(any(target_os = "linux", target_os = "macos"))))]
fn default_route_iface() -> Option<String> {
    None
}


/// Increase kernel send/receive buffers on a UDP socket (Windows backend).
#[cfg(windows)]
pub fn tune_udp(udp: &std::net::UdpSocket, size: i32) {
    imp::set_udp_buffers(udp, size);
}

#[cfg(not(windows))]
fn set_socket_buffer(fd: c_int, opt: c_int, size: i32) {
    unsafe {
        // Linux clamps SO_RCVBUF/SO_SNDBUF to net.core.rmem_max/wmem_max (often only
        // ~212 KB), which drops bursts before the userspace loop can drain them. Try the
        // *FORCE variants first (requires CAP_NET_ADMIN; fastcp runs as root) so the
        // requested multi-megabyte buffers actually take effect, then fall back.
        #[cfg(target_os = "linux")]
        {
            let force_opt = if opt == libc::SO_RCVBUF {
                libc::SO_RCVBUFFORCE
            } else {
                libc::SO_SNDBUFFORCE
            };
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                force_opt,
                &size as *const _ as *const c_void,
                4,
            ) == 0
            {
                return;
            }
        }
        libc::setsockopt(fd, libc::SOL_SOCKET, opt, &size as *const _ as *const c_void, 4);
    }
}

/// Increase kernel send/receive buffers on a UDP socket (Linux/macOS backend).
#[cfg(not(windows))]
pub fn tune_udp(udp: &std::net::UdpSocket, size: i32) {
    use std::os::fd::AsRawFd;
    let fd = udp.as_raw_fd();
    set_socket_buffer(fd, libc::SO_RCVBUF, size);
    set_socket_buffer(fd, libc::SO_SNDBUF, size);
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::os::fd::RawFd;

    const RX_BATCH: usize = 64;
    const TX_CHUNK: usize = 128;
    const RX_BUF_SIZE: usize = 2048;

    pub struct RawSocket {
        rx_fd: RawFd,
        tx_fd: RawFd,
        rx_bufs: Box<[[u8; RX_BUF_SIZE]; RX_BATCH]>,
        rx_msgs: Box<[libc::mmsghdr; RX_BATCH]>,
        rx_iovs: Box<[libc::iovec; RX_BATCH]>,
        tx_iovs: Vec<libc::iovec>,
        tx_msgs: Vec<libc::mmsghdr>,
        tx_addrs: Vec<libc::sockaddr_in>,
    }

    impl RawSocket {
        pub fn open(iface: &str, _filter: RxFilter) -> io::Result<Self> {
            unsafe {
                let c_iface = CString::new(iface).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad iface"))?;
                let ifindex = libc::if_nametoindex(c_iface.as_ptr());
                if ifindex == 0 {
                    return Err(io::Error::last_os_error());
                }
                let proto = (0x0800u16).to_be() as c_int; // ETH_P_IP
                let rx_fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto);
                if rx_fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut sll: libc::sockaddr_ll = mem::zeroed();
                sll.sll_family = libc::AF_PACKET as u16;
                sll.sll_protocol = proto as u16;
                sll.sll_ifindex = ifindex as i32;
                if libc::bind(
                    rx_fd,
                    &sll as *const _ as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                ) < 0
                {
                    let e = io::Error::last_os_error();
                    libc::close(rx_fd);
                    return Err(e);
                }
                super::set_socket_buffer(rx_fd, libc::SO_RCVBUF, SOCKET_BUFFER_BYTES);

                let tx_fd = libc::socket(libc::AF_INET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::IPPROTO_RAW);
                if tx_fd < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(rx_fd);
                    return Err(e);
                }
                let one: c_int = 1;
                if libc::setsockopt(tx_fd, libc::IPPROTO_IP, libc::IP_HDRINCL, &one as *const _ as *const c_void, 4) < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(rx_fd);
                    libc::close(tx_fd);
                    return Err(e);
                }
                super::set_socket_buffer(tx_fd, libc::SO_SNDBUF, SOCKET_BUFFER_BYTES);

                let mut rx_bufs = Box::new([[0u8; RX_BUF_SIZE]; RX_BATCH]);
                let mut rx_iovs: Box<[libc::iovec; RX_BATCH]> = Box::new([libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; RX_BATCH]);
                for i in 0..RX_BATCH {
                    rx_iovs[i].iov_base = rx_bufs[i].as_mut_ptr() as *mut c_void;
                    rx_iovs[i].iov_len = RX_BUF_SIZE;
                }
                let mut rx_msgs: Box<[libc::mmsghdr; RX_BATCH]> = Box::new([mem::zeroed(); RX_BATCH]);
                for i in 0..RX_BATCH {
                    rx_msgs[i].msg_hdr.msg_iov = &mut rx_iovs[i] as *mut libc::iovec;
                    rx_msgs[i].msg_hdr.msg_iovlen = 1;
                }
                let mut tx_iovs = Vec::with_capacity(TX_CHUNK);
                tx_iovs.resize(TX_CHUNK, libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 });
                let mut tx_msgs: Vec<libc::mmsghdr> = Vec::with_capacity(TX_CHUNK);
                tx_msgs.resize(TX_CHUNK, mem::zeroed());
                let mut tx_addrs: Vec<libc::sockaddr_in> = Vec::with_capacity(TX_CHUNK);
                tx_addrs.resize(TX_CHUNK, mem::zeroed());

                Ok(RawSocket { rx_fd, tx_fd, rx_bufs, rx_msgs, rx_iovs, tx_iovs, tx_msgs, tx_addrs })
            }
        }

        #[inline]
        pub fn rx_fd(&self) -> c_int {
            self.rx_fd
        }

        pub fn recv_packets<F: FnMut(&mut [u8])>(&mut self, mut f: F) -> io::Result<usize> {
            let n = unsafe {
                libc::recvmmsg(
                    self.rx_fd,
                    self.rx_msgs.as_mut_ptr(),
                    RX_BATCH as u32,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EAGAIN) {
                    return Ok(0);
                }
                return Err(e);
            }
            let mut count = 0usize;
            let _ = &self.rx_iovs;
            let total = n as usize;
            for i in 0..total {
                let len = self.rx_msgs[i].msg_len as usize;
                if len > 0 {
                    let len = len.min(RX_BUF_SIZE);
                    f(&mut self.rx_bufs[i][..len]);
                    count += 1;
                }
            }
            Ok(count)
        }

        pub fn send_packets(&mut self, batch: &TxBatch) -> io::Result<usize> {
            let n = batch.meta.len();
            if n == 0 {
                return Ok(0);
            }
            let mut sent_total = 0usize;
            let mut start = 0usize;
            let mut stalls = 0u32;
            while start < n {
                let chunk = (n - start).min(TX_CHUNK);
                for j in 0..chunk {
                    let m = &batch.meta[start + j];
                    let s = m.off as usize;
                    let l = m.len as usize;
                    self.tx_iovs[j] = libc::iovec {
                        iov_base: batch.data[s..].as_ptr() as *mut c_void,
                        iov_len: l,
                    };
                    let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
                    sin.sin_family = libc::AF_INET as libc::sa_family_t;
                    sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(m.dst.octets()) };
                    self.tx_addrs[j] = sin;
                    let mh = &mut self.tx_msgs[j];
                    mh.msg_hdr.msg_name = &mut self.tx_addrs[j] as *mut _ as *mut c_void;
                    mh.msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    mh.msg_hdr.msg_iov = &mut self.tx_iovs[j] as *mut libc::iovec;
                    mh.msg_hdr.msg_iovlen = 1;
                    mh.msg_hdr.msg_control = std::ptr::null_mut();
                    mh.msg_hdr.msg_controllen = 0;
                    mh.msg_hdr.msg_flags = 0;
                }
                let r = unsafe { libc::sendmmsg(self.tx_fd, self.tx_msgs.as_mut_ptr(), chunk as u32, 0) };
                if r < 0 {
                    let e = io::Error::last_os_error();
                    if matches!(e.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::EAGAIN)) {
                        stalls += 1;
                        if stalls > 1000 {
                            break;
                        }
                        unsafe {
                            let ts = libc::timespec { tv_sec: 0, tv_nsec: 200_000 };
                            libc::nanosleep(&ts, std::ptr::null_mut());
                        }
                        continue;
                    }
                    return Err(e);
                }
                if r == 0 {
                    stalls += 1;
                    if stalls > 1000 {
                        break;
                    }
                    continue;
                }
                sent_total += r as usize;
                start += r as usize;
                stalls = 0;
            }
            Ok(sent_total)
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::os::fd::RawFd;

    // BPF ioctls from <net/bpf.h> (macOS).
    const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
    const BIOCSBLEN: libc::c_ulong = 0xc004_4266;
    const BIOCSETF: libc::c_ulong = 0x8010_4267;
    const BIOCSETIF: libc::c_ulong = 0x8020_426c;
    const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
    const BIOCSHDRCMPLT: libc::c_ulong = 0x8004_4275;
    const BIOCSSEESENT: libc::c_ulong = 0x8004_4277;

    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockProg {
        len: u32,
        filter: *const SockFilter,
    }

    pub struct RawSocket {
        rx_fd: RawFd,
        tx_fd: RawFd,
        bpf_buf: Vec<u8>,
    }

    fn build_filter(f: RxFilter) -> Vec<SockFilter> {
        // LD H ABS=0x28, LD B ABS=0x30, JEQ K=0x15, RET K=0x06
        let ldh = |k: u32| SockFilter { code: 0x28, jt: 0, jf: 0, k };
        let ldb = |k: u32| SockFilter { code: 0x30, jt: 0, jf: 0, k };
        let jeq = |k: u32, jt: u8, jf: u8| SockFilter { code: 0x15, jt, jf, k };
        let ret = |k: u32| SockFilter { code: 0x06, jt: 0, jf: 0, k };
        match f {
            RxFilter::Server { dport } => vec![
                ldh(12),
                jeq(0x0800, 0, 4), // -> reject at 6
                ldb(23),
                jeq(6, 0, 2), // -> reject at 6
                ldh(36),      // dst port
                jeq(dport as u32, 1, 0), // true -> accept at 7, false -> reject 6
                ret(0),
                ret(0x40000),
            ],
            RxFilter::Client { sport, dport } => vec![
                ldh(12),
                jeq(0x0800, 0, 6), // -> reject at 8
                ldb(23),
                jeq(6, 0, 4), // -> reject at 8
                ldh(36),      // dst port
                jeq(dport as u32, 0, 2), // false -> reject 8, true -> src check
                ldh(34),                 // src port
                jeq(sport as u32, 1, 0), // true -> accept 9, false -> reject 8
                ret(0),
                ret(0x40000),
            ],
        }
    }

    impl RawSocket {
        pub fn open(iface: &str, filter: RxFilter) -> io::Result<Self> {
            unsafe {
                let mut fd: RawFd = -1;
                let mut last_err = io::Error::new(io::ErrorKind::Other, "no /dev/bpf device");
                for i in 0..256 {
                    let path = CString::new(format!("/dev/bpf{}", i)).unwrap();
                    let f = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                    if f >= 0 {
                        fd = f;
                        break;
                    }
                    last_err = io::Error::last_os_error();
                    if last_err.raw_os_error() != Some(libc::EBUSY) {
                        // keep trying in case of transient errors, but normally permission denied is fatal
                        if last_err.raw_os_error() == Some(libc::EACCES) || last_err.raw_os_error() == Some(libc::EPERM) {
                            break;
                        }
                    }
                }
                if fd < 0 {
                    return Err(last_err);
                }

                // Buffer length must be set before BIOCSETIF. 512 KiB bounds BPF
                // queueing latency (~25 ms at 110 Mbps) while still holding a burst.
                let mut buf_len: u32 = 1 << 19;
                if libc::ioctl(fd, BIOCSBLEN, &mut buf_len) < 0 {
                    buf_len = 1 << 18;
                    if libc::ioctl(fd, BIOCSBLEN, &mut buf_len) < 0 {
                        buf_len = 1 << 16;
                        if libc::ioctl(fd, BIOCSBLEN, &mut buf_len) < 0 {
                            let e = io::Error::last_os_error();
                            libc::close(fd);
                            return Err(io::Error::new(e.kind(), format!("BIOCSBLEN: {}", e)));
                        }
                    }
                }

                let mut ifr: libc::ifreq = mem::zeroed();
                let name = iface.as_bytes();
                if name.len() >= ifr.ifr_name.len() {
                    libc::close(fd);
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "iface name too long"));
                }
                for (i, &b) in name.iter().enumerate() {
                    ifr.ifr_name[i] = b as libc::c_char;
                }
                if libc::ioctl(fd, BIOCSETIF, &ifr) < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(io::Error::new(e.kind(), format!("BIOCSETIF: {}", e)));
                }
                let one: u32 = 1;
                let zero: u32 = 0;
                libc::ioctl(fd, BIOCIMMEDIATE, &one);
                libc::ioctl(fd, BIOCSHDRCMPLT, &one);
                libc::ioctl(fd, BIOCSSEESENT, &zero);

                let prog_vec = build_filter(filter);
                let prog = SockProg { len: prog_vec.len() as u32, filter: prog_vec.as_ptr() };
                if libc::ioctl(fd, BIOCSETF, &prog) < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(io::Error::new(e.kind(), format!("BIOCSETF ({} insns): {}", prog_vec.len(), e)));
                }
                let mut actual_blen: u32 = 0;
                if libc::ioctl(fd, BIOCGBLEN, &mut actual_blen) < 0 || actual_blen == 0 {
                    actual_blen = buf_len;
                }
                // Make non-blocking.
                let flags = libc::fcntl(fd, libc::F_GETFL, 0);
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);

                // macOS overwrites the IP protocol field with the socket protocol (IPPROTO_RAW => 255),
                // so use IPPROTO_TCP for the raw-IP TX socket.
                let tx_fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP);
                if tx_fd < 0 {
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(io::Error::new(e.kind(), format!("tx raw socket: {}", e)));
                }
                // On macOS, raw IP sockets take the IP header by default; setting IP_HDRINCL
                // makes sendto() fail with EINVAL, so leave it unset.
                let snd_sz: c_int = SOCKET_BUFFER_BYTES;
                libc::setsockopt(tx_fd, libc::SOL_SOCKET, libc::SO_SNDBUF, &snd_sz as *const _ as *const c_void, 4);

                let bpf_buf = vec![0u8; (actual_blen as usize).max(1 << 16)];
                Ok(RawSocket { rx_fd: fd, tx_fd, bpf_buf })
            }
        }

        #[inline]
        pub fn rx_fd(&self) -> c_int {
            self.rx_fd
        }

        pub fn recv_packets<F: FnMut(&mut [u8])>(&mut self, mut f: F) -> io::Result<usize> {
            let mut count = 0usize;
            let buflen = self.bpf_buf.len();
            let debug = debug_enabled();
            for _ in 0..16 {
                let n = unsafe {
                    libc::read(
                        self.rx_fd,
                        self.bpf_buf.as_mut_ptr() as *mut c_void,
                        buflen,
                    )
                };
                if debug {
                    eprintln!("[raw mac rx] read={} err={:?}", n, if n < 0 { io::Error::last_os_error().raw_os_error() } else { None });
                }
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::EAGAIN) {
                        break;
                    }
                    if e.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(e);
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;
                let buf = &mut self.bpf_buf;
                let mut off = 0usize;
                while off + 20 <= n {
                    let caplen = u32::from_ne_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]) as usize;
                    let hdrlen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                    if hdrlen < 18 || off + hdrlen + caplen > n {
                        break;
                    }
                    let frame_start = off + hdrlen;
                    let frame_end = frame_start + caplen;
                    if let Some(ip_off) = ipv4_offset(&buf[frame_start..frame_end]) {
                        let ip = &mut buf[frame_start + ip_off..frame_end];
                        f(ip);
                        count += 1;
                    }
                    let adv = (hdrlen + caplen + 3) & !3;
                    if adv == 0 {
                        break;
                    }
                    off += adv;
                }
                if n < buflen {
                    // Immediate mode returns after available packets; try again until EAGAIN.
                    continue;
                }
            }
            Ok(count)
        }

        pub fn send_packets(&mut self, batch: &TxBatch) -> io::Result<usize> {
            let mut sent = 0usize;
            let mut stalls = 0u32;
            for m in &batch.meta {
                let s = m.off as usize + 20; // skip IPv4 header: macOS prepends its own for IPPROTO_TCP raw sockets
                let l = m.len as usize - 20;
                let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
                sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
                sin.sin_family = libc::AF_INET as u8;
                sin.sin_port = 0;
                sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(m.dst.octets()) };
                loop {
                    let r = unsafe {
                        libc::sendto(
                            self.tx_fd,
                            batch.data[s..].as_ptr() as *const c_void,
                            l,
                            0,
                            &sin as *const _ as *const libc::sockaddr,
                            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    };
                    if r >= 0 {
                        sent += 1;
                        stalls = 0;
                        break;
                    }
                    let e = io::Error::last_os_error();
                    if matches!(e.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::EAGAIN)) {
                        stalls += 1;
                        if stalls > 1000 {
                            return Ok(sent);
                        }
                        unsafe {
                            let ts = libc::timespec { tv_sec: 0, tv_nsec: 200_000 };
                            libc::nanosleep(&ts, std::ptr::null_mut());
                        }
                        continue;
                    }
                    return Err(e);
                }
            }
            Ok(sent)
        }
    }

}

#[cfg(windows)]
#[path = "raw_win.rs"]
mod imp;

pub use imp::RawSocket;
