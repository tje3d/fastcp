use crate::proto::*;
use crate::raw::{local_ipv4, IcmpFilter, RawSocket, RxFilter, TcpFilter, TxBatch};
use aes_gcm::Aes256Gcm;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    Tcp,
    Icmp,
    Both,
}

impl ServerMode {
    #[inline]
    pub fn tcp_enabled(self) -> bool {
        matches!(self, ServerMode::Tcp | ServerMode::Both)
    }
    #[inline]
    pub fn icmp_enabled(self) -> bool {
        matches!(self, ServerMode::Icmp | ServerMode::Both)
    }
}

pub struct ServerCfg {
    pub mode: ServerMode,
    pub port: u16,
    pub target: SocketAddrV4,
    pub key: String,
    pub dev: String,
    pub stats: bool,
}

const SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);

struct Session {
    c2s: Aes256Gcm,
    s2c: Aes256Gcm,
    tx_seq: u32,
    rx_seq: u32,
    tx_ctr: u64,
    replay: ReplayWindow,
    tsval_base: u32,
    t0: Instant,
    peer_tsval: u32,
    // ICMP transport fields (zero for TCP sessions).
    icmp_session_id: u64,
    icmp_id: u16,
    icmp_seq: u16,
    last_activity: Instant,
    last_tx: Instant,
    udp: UdpSocket,
}

impl Session {
    #[inline]
    fn tsval(&self, now: Instant) -> u32 {
        self.tsval_base
            .wrapping_add(now.duration_since(self.t0).as_millis() as u32)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpKey {
    ip: u32,
    session_id: u64,
}

impl IcmpKey {
    #[inline]
    fn client_ip(self) -> Ipv4Addr {
        Ipv4Addr::from(self.ip)
    }
}

#[derive(Clone, Copy)]
enum PollKey {
    Tcp(u64),
    Icmp(IcmpKey),
}

#[inline]
fn session_key(ip: Ipv4Addr, port: u16) -> u64 {
    ((u32::from(ip) as u64) << 16) | port as u64
}

#[allow(clippy::too_many_arguments)]
fn queue_synack(
    client_ip: Ipv4Addr,
    client_port: u16,
    client_seq: u32,
    client_tsval: Option<u32>,
    isn_s: u32,
    tsval_s: u32,
    local_ip: Ipv4Addr,
    port: u16,
    batch: &mut TxBatch,
) {
    let spec = PacketSpec {
        src: local_ip,
        dst: client_ip,
        sport: port,
        dport: client_port,
        seq: isn_s,
        ack: client_seq.wrapping_add(1),
        flags: FLAG_SYN | FLAG_ACK,
        tsval: tsval_s,
        tsecr: client_tsval.unwrap_or(0),
    };
    batch.push(client_ip, 64, |buf| build_packet(buf, &spec, &[]));
}

#[allow(clippy::too_many_arguments)]
fn queue_data_tcp(
    s: &mut Session,
    client_ip: Ipv4Addr,
    client_port: u16,
    local_ip: Ipv4Addr,
    port: u16,
    payload: &[u8],
    now: Instant,
    batch: &mut TxBatch,
) -> bool {
    if payload.len() > MAX_UDP_PAYLOAD {
        return false;
    }
    let ctr = s.tx_ctr;
    let wire_total = 8 + payload.len() + 16;
    let spec = PacketSpec {
        src: local_ip,
        dst: client_ip,
        sport: port,
        dport: client_port,
        seq: s.tx_seq,
        ack: s.rx_seq,
        flags: FLAG_ACK,
        tsval: s.tsval(now),
        tsecr: s.peer_tsval,
    };
    let total = 20 + 32 + wire_total;
    batch.push(client_ip, total, |buf| {
        build_data_packet(buf, &spec, &s.s2c, ctr, payload)
    });
    s.tx_seq = s.tx_seq.wrapping_add(wire_total as u32);
    s.tx_ctr = s.tx_ctr.wrapping_add(1);
    s.last_tx = now;
    s.last_activity = now;
    true
}

fn queue_data_icmp(
    s: &mut Session,
    client_ip: Ipv4Addr,
    local_ip: Ipv4Addr,
    payload: &[u8],
    now: Instant,
    batch: &mut TxBatch,
) -> bool {
    if payload.len() > MAX_UDP_PAYLOAD {
        return false;
    }
    let ctr = s.tx_ctr;
    let total = 40 + 8 + payload.len() + 16;
    let spec = IcmpSpec {
        src: local_ip,
        dst: client_ip,
        icmp_type: ICMP_TYPE_ECHO_REPLY,
        icmp_id: s.icmp_id,
        icmp_seq: s.icmp_seq,
        session_id: s.icmp_session_id,
        flags: FLAG_ACK,
    };
    batch.push(client_ip, total, |buf| {
        build_icmp_data_packet(buf, &spec, &s.s2c, ctr, payload)
    });
    s.tx_ctr = s.tx_ctr.wrapping_add(1);
    s.last_tx = now;
    s.last_activity = now;
    true
}

pub fn run(cfg: ServerCfg) -> io::Result<()> {
    let psk = derive_psk_key(&cfg.key);
    let dev = crate::raw::resolve_device(&cfg.dev, None)?;
    let local_ip = local_ipv4(&dev)?;
    let mode = cfg.mode;
    let port = cfg.port;
    let filter = RxFilter {
        tcp: if mode.tcp_enabled() {
            Some(TcpFilter::Server { dport: cfg.port })
        } else {
            None
        },
        icmp: if mode.icmp_enabled() {
            Some(IcmpFilter::Server)
        } else {
            None
        },
    };
    let mut raw = RawSocket::open(&dev, filter)?;
    let mut batch = TxBatch::new();
    let mut tcp_sessions: HashMap<u64, Session> = HashMap::new();
    let mut icmp_sessions: HashMap<IcmpKey, Session> = HashMap::new();
    #[cfg(not(windows))]
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(64);
    #[cfg(not(windows))]
    let mut pollkeys: Vec<PollKey> = Vec::with_capacity(64);
    let mut ready_keys: Vec<PollKey> = Vec::with_capacity(64);

    match mode {
        ServerMode::Tcp => println!(
            "[fastcp server] {} (dev {}) fake-tcp port {} -> target {}",
            local_ip, dev, cfg.port, cfg.target
        ),
        ServerMode::Icmp => println!(
            "[fastcp server] {} (dev {}) icmp mode -> target {}",
            local_ip, dev, cfg.target
        ),
        ServerMode::Both => println!(
            "[fastcp server] {} (dev {}) fake-tcp port {} + icmp -> target {}",
            local_ip, dev, cfg.port, cfg.target
        ),
    }
    #[cfg(not(windows))]
    if mode.tcp_enabled() {
        println!("[fastcp server] NOTE: block kernel TCP RSTs for this port, e.g. iptables -I INPUT -p tcp --dport {} -j DROP", cfg.port);
    }
    #[cfg(not(windows))]
    if mode.icmp_enabled() {
        println!("[fastcp server] NOTE: block kernel ICMP echo replies, e.g. iptables -I INPUT -p icmp --icmp-type echo-request -j DROP");
    }

    let mut rx_bytes = 0u64; // client -> server uplink payload bytes
    let mut rx_pkts = 0u64;
    let mut tx_bytes = 0u64; // target -> client downlink payload bytes
    let mut tx_pkts = 0u64;
    let mut stat_rx_b = 0u64;
    let mut stat_tx_b = 0u64;
    let mut stat_rx_p = 0u64;
    let mut stat_tx_p = 0u64;
    let mut stat_t0 = Instant::now();
    let mut last_print = Instant::now();

    loop {
        ready_keys.clear();
        #[cfg(not(windows))]
        {
            pollfds.clear();
            pollkeys.clear();
            pollfds.push(libc::pollfd { fd: raw.rx_fd(), events: libc::POLLIN, revents: 0 });
            for (k, s) in tcp_sessions.iter() {
                pollfds.push(libc::pollfd { fd: s.udp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                pollkeys.push(PollKey::Tcp(*k));
            }
            for (k, s) in icmp_sessions.iter() {
                pollfds.push(libc::pollfd { fd: s.udp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                pollkeys.push(PollKey::Icmp(*k));
            }
        }
        #[cfg(not(windows))]
        let raw_ready = {
            let pr = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 20) };
            if pr < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            for (i, pf) in pollfds.iter().enumerate().skip(1) {
                if pf.revents & (libc::POLLIN | libc::POLLERR) != 0 {
                    ready_keys.push(pollkeys[i - 1]);
                }
            }
            pollfds[0].revents & libc::POLLIN != 0
        };
        #[cfg(windows)]
        let raw_ready = {
            let mut pairs: Vec<(PollKey, &UdpSocket)> = Vec::with_capacity(tcp_sessions.len() + icmp_sessions.len());
            for (k, s) in tcp_sessions.iter() {
                pairs.push((PollKey::Tcp(*k), &s.udp));
            }
            for (k, s) in icmp_sessions.iter() {
                pairs.push((PollKey::Icmp(*k), &s.udp));
            }
            let socks: Vec<&UdpSocket> = pairs.iter().map(|(_, u)| *u).collect();
            let (rr, flags) = raw.wait_io(&socks, 20)?;
            for (i, (k, _)) in pairs.iter().enumerate() {
                if flags.get(i).copied().unwrap_or(false) {
                    ready_keys.push(*k);
                }
            }
            rr
        };
        let now = Instant::now();

        if raw_ready {
            let psk_ref = &psk;
            let target = cfg.target;
            let port = cfg.port;
            raw.recv_packets(|pkt| {
                if pkt.len() < 20 {
                    return;
                }
                match pkt[9] {
                    6 => {
                        if !mode.tcp_enabled() {
                            return;
                        }
                        handle_tcp_packet(
                            pkt,
                            psk_ref,
                            target,
                            local_ip,
                            port,
                            now,
                            &mut tcp_sessions,
                            &mut batch,
                            &mut rx_bytes,
                            &mut rx_pkts,
                            &mut stat_rx_b,
                            &mut stat_rx_p,
                        );
                    }
                    1 => {
                        if !mode.icmp_enabled() {
                            return;
                        }
                        handle_icmp_packet(
                            pkt,
                            psk_ref,
                            target,
                            local_ip,
                            now,
                            &mut icmp_sessions,
                            &mut batch,
                            &mut rx_bytes,
                            &mut rx_pkts,
                            &mut stat_rx_b,
                            &mut stat_rx_p,
                        );
                    }
                    _ => {}
                }
            })?;
            if !batch.is_empty() {
                raw.send_packets(&batch)?;
                batch.clear();
            }
        }

        // Read replies from targets for readable sessions.
        for key in ready_keys.iter().copied() {
            match key {
                PollKey::Tcp(k) => {
                    let sess = match tcp_sessions.get_mut(&k) {
                        Some(s) => s,
                        None => continue,
                    };
                    let client_ip = Ipv4Addr::from((k >> 16) as u32);
                    let client_port = (k & 0xffff) as u16;
                    for _ in 0..256 {
                        let mut buf = [0u8; MAX_UDP_PAYLOAD + 1];
                        match sess.udp.recv(&mut buf) {
                            Ok(n) => {
                                if n > 0 && n <= MAX_UDP_PAYLOAD {
                                    if queue_data_tcp(
                                        sess,
                                        client_ip,
                                        client_port,
                                        local_ip,
                                        port,
                                        &buf[..n],
                                        now,
                                        &mut batch,
                                    ) {
                                        tx_pkts += 1;
                                        tx_bytes += n as u64;
                                        stat_tx_p += 1;
                                        stat_tx_b += n as u64;
                                    }
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
                PollKey::Icmp(k) => {
                    let sess = match icmp_sessions.get_mut(&k) {
                        Some(s) => s,
                        None => continue,
                    };
                    let client_ip = k.client_ip();
                    for _ in 0..256 {
                        let mut buf = [0u8; MAX_UDP_PAYLOAD + 1];
                        match sess.udp.recv(&mut buf) {
                            Ok(n) => {
                                if n > 0 && n <= MAX_UDP_PAYLOAD {
                                    if queue_data_icmp(sess, client_ip, local_ip, &buf[..n], now, &mut batch) {
                                        tx_pkts += 1;
                                        tx_bytes += n as u64;
                                        stat_tx_p += 1;
                                        stat_tx_b += n as u64;
                                    }
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
        }

        // Expire idle sessions and send keepalives on quiet ones.
        let mut expired = 0usize;
        tcp_sessions.retain(|_, s| {
            if now.duration_since(s.last_activity) > SESSION_TIMEOUT {
                expired += 1;
                false
            } else {
                true
            }
        });
        icmp_sessions.retain(|_, s| {
            if now.duration_since(s.last_activity) > SESSION_TIMEOUT {
                expired += 1;
                false
            } else {
                true
            }
        });
        for (key, sess) in tcp_sessions.iter_mut() {
            if now.duration_since(sess.last_tx) >= KEEPALIVE_INTERVAL {
                // Keepalive as an encrypted zero-length data packet (76 B) instead of
                // a bare ACK-only packet (52 B); bare ACKs are what Windows paths
                // appear to drop after handshake (client saw "no inbound traffic for 45s").
                // Do not let outbound keepalives refresh last_activity, otherwise dead
                // sessions would never hit SESSION_TIMEOUT.
                let last_activity = sess.last_activity;
                let _ = queue_data_tcp(
                    sess,
                    Ipv4Addr::from((*key >> 16) as u32),
                    (*key & 0xffff) as u16,
                    local_ip,
                    port,
                    &[],
                    now,
                    &mut batch,
                );
                sess.last_activity = last_activity;
            }
        }
        for (key, sess) in icmp_sessions.iter_mut() {
            if now.duration_since(sess.last_tx) >= KEEPALIVE_INTERVAL {
                let last_activity = sess.last_activity;
                let _ = queue_data_icmp(sess, key.client_ip(), local_ip, &[], now, &mut batch);
                sess.last_activity = last_activity;
            }
        }
        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }
        if expired > 0 {
            println!(
                "[fastcp server] expired {} idle session(s), {} active",
                expired,
                tcp_sessions.len() + icmp_sessions.len()
            );
        }

        if cfg.stats && last_print.elapsed() >= Duration::from_secs(2) {
            let dt = stat_t0.elapsed().as_secs_f64().max(0.001);
            let up = stat_rx_b as f64 * 8.0 / dt / 1e6;
            let down = stat_tx_b as f64 * 8.0 / dt / 1e6;
            eprintln!(
                "[fastcp server] sessions {} (tcp {} icmp {}) | client->target {} pkts {:.1} Mbps | target->client {} pkts {:.1} Mbps | total in {} B out {} B ({} / {} pkts)",
                tcp_sessions.len() + icmp_sessions.len(),
                tcp_sessions.len(),
                icmp_sessions.len(),
                stat_rx_p,
                up,
                stat_tx_p,
                down,
                rx_bytes,
                tx_bytes,
                rx_pkts,
                tx_pkts
            );
            stat_t0 = Instant::now();
            stat_rx_b = 0;
            stat_tx_b = 0;
            stat_rx_p = 0;
            stat_tx_p = 0;
            last_print = Instant::now();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_tcp_packet(
    pkt: &mut [u8],
    psk: &[u8; 32],
    target: SocketAddrV4,
    local_ip: Ipv4Addr,
    port: u16,
    now: Instant,
    sessions: &mut HashMap<u64, Session>,
    batch: &mut TxBatch,
    rx_bytes: &mut u64,
    rx_pkts: &mut u64,
    stat_rx_b: &mut u64,
    stat_rx_p: &mut u64,
) {
    let (src, dst, sport, dport, seq, flags, tsval, payload_off, payload_len) = {
        let p = match parse_packet(pkt) {
            Some(p) => p,
            None => return,
        };
        (
            p.src,
            p.dst,
            p.sport,
            p.dport,
            p.seq,
            p.flags,
            p.tsval,
            p.payload_off,
            p.payload.len(),
        )
    };
    if dst != local_ip || dport != port {
        return;
    }
    if flags & (FLAG_RST | FLAG_FIN) != 0 {
        return;
    }
    if flags & FLAG_SYN != 0 && flags & FLAG_ACK == 0 {
        // New tunnel handshake.
        let tsval_c = match tsval {
            Some(v) => v,
            None => return,
        };
        let legacy = if seq == client_isn_v2(psk, tsval_c) {
            false
        } else if seq == client_isn(psk, tsval_c, sport, port) {
            true
        } else {
            return;
        };
        let tsval_s = random_u32();
        let (isn_s, km) = if legacy {
            (
                server_isn(psk, tsval_c, tsval_s, sport, port),
                derive_key_material(psk, tsval_c, tsval_s, sport, port),
            )
        } else {
            (
                server_isn_v2(psk, tsval_c, tsval_s),
                derive_key_material_v2(psk, tsval_c, tsval_s),
            )
        };
        let udp = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(u) => u,
            Err(_) => return,
        };
        if udp.connect(target).is_err() || udp.set_nonblocking(true).is_err() {
            return;
        }
        crate::raw::tune_udp(&udp, crate::raw::SOCKET_BUFFER_BYTES);
        queue_synack(src, sport, seq, tsval, isn_s, tsval_s, local_ip, port, batch);
        let key = session_key(src, sport);
        let sess = Session {
            c2s: make_cipher(&km.c2s),
            s2c: make_cipher(&km.s2c),
            tx_seq: isn_s.wrapping_add(1),
            rx_seq: seq.wrapping_add(1),
            tx_ctr: 0,
            replay: ReplayWindow::new(),
            tsval_base: tsval_s,
            t0: now,
            peer_tsval: tsval_c,
            icmp_session_id: 0,
            icmp_id: 0,
            icmp_seq: 0,
            last_activity: now,
            last_tx: now,
            udp,
        };
        if sessions.insert(key, sess).is_some() {
            println!("[fastcp server] session {}:{} replaced by new handshake", src, sport);
        }
        return;
    }
    let key = session_key(src, sport);
    let sess = match sessions.get_mut(&key) {
        Some(s) => s,
        None => return,
    };
    if flags & FLAG_SYN != 0 {
        return;
    }
    if let Some(t) = tsval {
        sess.peer_tsval = t;
    }
    if payload_len == 0 {
        // Keepalive / ACK-only
        sess.last_activity = now;
        return;
    }
    if payload_len < DATA_OVERHEAD {
        return;
    }
    let ctr = u64::from_be_bytes([
        pkt[payload_off], pkt[payload_off + 1], pkt[payload_off + 2], pkt[payload_off + 3],
        pkt[payload_off + 4], pkt[payload_off + 5], pkt[payload_off + 6], pkt[payload_off + 7],
    ]);
    let ct_off = payload_off + 8;
    let ct_len = payload_len - 8;
    if ct_len > MAX_UDP_PAYLOAD + 16 {
        return;
    }
    // Decrypt in place inside the receive buffer (no temporary copy).
    if let Some(plain_len) = open_in_place(&sess.c2s, ctr, &mut pkt[ct_off..ct_off + ct_len]) {
        if sess.replay.accept(ctr) {
            sess.rx_seq = seq.wrapping_add(payload_len as u32);
            sess.last_activity = now;
            if plain_len == 0 {
                // Encrypted keepalive from the client: refresh activity, do not forward.
                return;
            }
            *rx_pkts += 1;
            *rx_bytes += plain_len as u64;
            *stat_rx_p += 1;
            *stat_rx_b += plain_len as u64;
            let _ = sess.udp.send(&pkt[ct_off..ct_off + plain_len]);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_icmp_packet(
    pkt: &mut [u8],
    psk: &[u8; 32],
    target: SocketAddrV4,
    local_ip: Ipv4Addr,
    now: Instant,
    sessions: &mut HashMap<IcmpKey, Session>,
    batch: &mut TxBatch,
    rx_bytes: &mut u64,
    rx_pkts: &mut u64,
    stat_rx_b: &mut u64,
    stat_rx_p: &mut u64,
) {
    let (src, dst, icmp_type, icmp_id, icmp_seq, session_id, flags, payload_off, payload_len) = {
        let p = match parse_icmp(pkt) {
            Some(p) => p,
            None => return,
        };
        (
            p.src,
            p.dst,
            p.icmp_type,
            p.icmp_id,
            p.icmp_seq,
            p.session_id,
            p.flags,
            p.payload_off,
            p.payload.len(),
        )
    };
    if dst != local_ip || icmp_type != ICMP_TYPE_ECHO_REQUEST {
        return;
    }
    if flags & FLAG_SYN != 0 {
        if flags & FLAG_ACK != 0 || payload_len != ICMP_HANDSHAKE_LEN {
            return;
        }
        let tsval_c = u32::from_be_bytes([
            pkt[payload_off],
            pkt[payload_off + 1],
            pkt[payload_off + 2],
            pkt[payload_off + 3],
        ]);
        let token = u32::from_be_bytes([
            pkt[payload_off + 8],
            pkt[payload_off + 9],
            pkt[payload_off + 10],
            pkt[payload_off + 11],
        ]);
        if token != icmp_client_token(psk, tsval_c, session_id) {
            return;
        }
        let tsval_s = random_u32();
        let token_s = icmp_server_token(psk, tsval_c, tsval_s, session_id);
        let km = derive_key_material_icmp(psk, tsval_c, tsval_s, session_id);
        let udp = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(u) => u,
            Err(_) => return,
        };
        if udp.connect(target).is_err() || udp.set_nonblocking(true).is_err() {
            return;
        }
        crate::raw::tune_udp(&udp, crate::raw::SOCKET_BUFFER_BYTES);
        let spec = IcmpSpec {
            src: local_ip,
            dst: src,
            icmp_type: ICMP_TYPE_ECHO_REPLY,
            icmp_id,
            icmp_seq,
            session_id,
            flags: FLAG_SYN | FLAG_ACK,
        };
        batch.push(src, 52, |buf| {
            build_icmp_handshake(buf, &spec, tsval_c, tsval_s, token_s)
        });
        let key = IcmpKey { ip: u32::from(src), session_id };
        let sess = Session {
            c2s: make_cipher(&km.c2s),
            s2c: make_cipher(&km.s2c),
            tx_seq: 0,
            rx_seq: 0,
            tx_ctr: 0,
            replay: ReplayWindow::new(),
            tsval_base: tsval_s,
            t0: now,
            peer_tsval: tsval_c,
            icmp_session_id: session_id,
            icmp_id,
            icmp_seq,
            last_activity: now,
            last_tx: now,
            udp,
        };
        if sessions.insert(key, sess).is_some() {
            println!(
                "[fastcp server] icmp session {}:{} replaced by new handshake",
                src, session_id
            );
        }
        return;
    }
    if flags & FLAG_ACK == 0 {
        return;
    }
    let key = IcmpKey { ip: u32::from(src), session_id };
    let sess = match sessions.get_mut(&key) {
        Some(s) => s,
        None => return,
    };
    if payload_len < DATA_OVERHEAD {
        return;
    }
    let ctr = u64::from_be_bytes([
        pkt[payload_off], pkt[payload_off + 1], pkt[payload_off + 2], pkt[payload_off + 3],
        pkt[payload_off + 4], pkt[payload_off + 5], pkt[payload_off + 6], pkt[payload_off + 7],
    ]);
    let ct_off = payload_off + 8;
    let ct_len = payload_len - 8;
    if ct_len > MAX_UDP_PAYLOAD + 16 {
        return;
    }
    if let Some(plain_len) = open_in_place(&sess.c2s, ctr, &mut pkt[ct_off..ct_off + ct_len]) {
        if sess.replay.accept(ctr) {
            // Remember the latest NAT-rewritten ICMP id/seq so replies map back.
            sess.icmp_id = icmp_id;
            sess.icmp_seq = icmp_seq;
            sess.last_activity = now;
            if plain_len == 0 {
                return;
            }
            *rx_pkts += 1;
            *rx_bytes += plain_len as u64;
            *stat_rx_p += 1;
            *stat_rx_b += plain_len as u64;
            let _ = sess.udp.send(&pkt[ct_off..ct_off + plain_len]);
        }
    }
}
