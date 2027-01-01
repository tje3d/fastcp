use crate::proto::*;
use crate::raw::{local_ipv4, IcmpFilter, RawSocket, RxFilter, TcpFilter, TxBatch};
use aes_gcm::Aes256Gcm;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

/// Local UDP socket towards the tunnelled application.
///
/// Once the peer is known, the socket is `connect()`ed so reply datagrams use
/// `send` (no per-packet destination lookup) and receive filtering is cheaper.
/// To preserve the old behaviour where a restarted local application comes from
/// a new ephemeral port, a connected socket is rebound after 2 s without local
/// receive traffic; the next packet then discovers the new peer again.
struct LocalUdp {
    sock: UdpSocket,
    local: SocketAddrV4,
    peer: Option<SocketAddrV4>,
    connected: bool,
    last_rx: Instant,
}

impl LocalUdp {
    fn bind(local: SocketAddrV4) -> io::Result<Self> {
        let sock = UdpSocket::bind(local)?;
        sock.set_nonblocking(true)?;
        crate::raw::tune_udp(&sock, crate::raw::SOCKET_BUFFER_BYTES);
        Ok(LocalUdp { sock, local, peer: None, connected: false, last_rx: Instant::now() })
    }

    fn note_peer(&mut self, peer: SocketAddrV4, now: Instant) {
        self.last_rx = now;
        if !self.connected || self.peer != Some(peer) {
            self.peer = Some(peer);
            self.connected = self.sock.connect(peer).is_ok();
        }
    }

    fn maybe_reset_idle(&mut self, now: Instant) {
        if self.connected && now.duration_since(self.last_rx) >= Duration::from_secs(2) {
            // Rebind unconnected so a local app restart with a new source port is
            // accepted again (AF_UNSPEC disconnect is not portable, e.g. macOS).
            // Keep the last peer so downstream-only traffic can still be delivered
            // via send_to until the local app sends a packet and is re-connected.
            if let Ok(mut s) = Self::bind(self.local) {
                s.peer = self.peer;
                s.last_rx = now;
                *self = s;
            }
        }
    }

    fn send(&self, data: &[u8]) -> io::Result<usize> {
        if self.connected {
            self.sock.send(data)
        } else if let Some(p) = self.peer {
            self.sock.send_to(data, p)
        } else {
            Ok(0)
        }
    }

    /// Returns (bytes, peer). For a connected socket the kernel already filters
    /// to the peer, so `recv` is used and the stored peer is returned.
    fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddrV4>)> {
        if self.connected {
            self.sock.recv(buf).map(|n| (n, self.peer))
        } else {
            match self.sock.recv_from(buf) {
                Ok((n, SocketAddr::V4(a))) => Ok((n, Some(a))),
                Ok((n, _)) => Ok((n, None)),
                Err(e) => Err(e),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientMode {
    Tcp,
    Icmp,
}

pub struct ClientCfg {
    pub mode: ClientMode,
    pub remote: SocketAddrV4,
    pub local: SocketAddrV4,
    pub key: String,
    pub dev: String,
    pub sport: Option<u16>,
    pub stats: bool,
}

struct Conn {
    sport: u16,
    tsval_base: u32,
    t0: Instant,
    isn_c: u32,
    peer_tsval: u32,
    tx_seq: u32,
    rx_seq: u32,
    tx_ctr: u64,
    replay: ReplayWindow,
    c2s: Option<Aes256Gcm>,
    s2c: Option<Aes256Gcm>,
    established: bool,
    last_syn: Instant,
    syn_attempts: u32,
    last_tx: Instant,
    last_rx: Instant,
}

impl Conn {
    fn new(sport: u16, psk: &[u8; 32], _local_ip: Ipv4Addr, _remote: SocketAddrV4, now: Instant) -> Self {
        let tsval_base = random_u32();
        let isn_c = client_isn_v2(psk, tsval_base);
        Conn {
            sport,
            tsval_base,
            t0: now,
            isn_c,
            peer_tsval: 0,
            tx_seq: isn_c.wrapping_add(1),
            rx_seq: 0,
            tx_ctr: 0,
            replay: ReplayWindow::new(),
            c2s: None,
            s2c: None,
            established: false,
            last_syn: now,
            syn_attempts: 1,
            last_tx: now,
            last_rx: now,
        }
    }

    #[inline]
    fn tsval(&self, now: Instant) -> u32 {
        self.tsval_base
            .wrapping_add(now.duration_since(self.t0).as_millis() as u32)
    }
}

fn queue_syn(c: &Conn, local_ip: Ipv4Addr, remote: SocketAddrV4, batch: &mut TxBatch) {
    let spec = PacketSpec {
        src: local_ip,
        dst: *remote.ip(),
        sport: c.sport,
        dport: remote.port(),
        seq: c.isn_c,
        ack: 0,
        flags: FLAG_SYN,
        tsval: c.tsval_base,
        tsecr: 0,
    };
    batch.push(*remote.ip(), 64, |buf| build_packet(buf, &spec, &[]));
}

fn queue_ack(c: &mut Conn, local_ip: Ipv4Addr, remote: SocketAddrV4, now: Instant, batch: &mut TxBatch) {
    let spec = PacketSpec {
        src: local_ip,
        dst: *remote.ip(),
        sport: c.sport,
        dport: remote.port(),
        seq: c.tx_seq,
        ack: c.rx_seq,
        flags: FLAG_ACK,
        tsval: c.tsval(now),
        tsecr: c.peer_tsval,
    };
    batch.push(*remote.ip(), 52, |buf| build_packet(buf, &spec, &[]));
    c.last_tx = now;
}

fn queue_data(
    c: &mut Conn,
    payload: &[u8],
    local_ip: Ipv4Addr,
    remote: SocketAddrV4,
    now: Instant,
    batch: &mut TxBatch,
) -> bool {
    let cipher = match c.c2s.as_ref() {
        Some(x) if c.established => x,
        _ => return false,
    };
    if payload.len() > MAX_UDP_PAYLOAD {
        return false;
    }
    let ctr = c.tx_ctr;
    let wire_total = 8 + payload.len() + 16;
    let spec = PacketSpec {
        src: local_ip,
        dst: *remote.ip(),
        sport: c.sport,
        dport: remote.port(),
        seq: c.tx_seq,
        ack: c.rx_seq,
        flags: FLAG_ACK,
        tsval: c.tsval(now),
        tsecr: c.peer_tsval,
    };
    let total = 20 + 32 + wire_total;
    batch.push(*remote.ip(), total, |buf| {
        build_data_packet(buf, &spec, cipher, ctr, payload)
    });
    c.tx_seq = c.tx_seq.wrapping_add(wire_total as u32);
    c.tx_ctr = c.tx_ctr.wrapping_add(1);
    c.last_tx = now;
    true
}

pub fn run(cfg: ClientCfg) -> io::Result<()> {
    match cfg.mode {
        ClientMode::Tcp => run_tcp(cfg),
        ClientMode::Icmp => run_icmp(cfg),
    }
}

fn run_tcp(cfg: ClientCfg) -> io::Result<()> {
    let psk = derive_psk_key(&cfg.key);
    let remote = cfg.remote;
    let remote_ip = *remote.ip();
    let dev = crate::raw::resolve_device(&cfg.dev, Some(remote_ip))?;
    let local_ip = local_ipv4(&dev)?;
    let sport = cfg
        .sport
        .unwrap_or_else(|| 20000 + (random_u32() % 40000) as u16);
    let mut raw = RawSocket::open(
        &dev,
        RxFilter {
            tcp: Some(TcpFilter::Client { sport: remote.port(), dport: sport }),
            icmp: None,
        },
    )?;
    let mut udp = LocalUdp::bind(cfg.local)?;
    let dbg = crate::raw::debug_enabled();
    println!(
        "[fastcp client] local ip {} dev {} fake-tcp sport {} -> {} ; local udp {}",
        local_ip, dev, sport, remote, cfg.local
    );

    let now = Instant::now();
    let mut conn = Conn::new(sport, &psk, local_ip, remote, now);
    let mut batch = TxBatch::new();
    queue_syn(&conn, local_ip, remote, &mut batch);
    raw.send_packets(&batch)?;
    batch.clear();

    let mut tx_bytes = 0u64;
    let mut tx_pkts = 0u64;
    let mut rx_bytes = 0u64;
    let mut rx_pkts = 0u64;
    let mut stat_t0 = Instant::now();
    let mut stat_tx_b = 0u64;
    let mut stat_rx_b = 0u64;
    let mut stat_tx_p = 0u64;
    let mut stat_rx_p = 0u64;
    let mut last_print = Instant::now();

    loop {
        let now = Instant::now();
        udp.maybe_reset_idle(now);
        // Handshake retransmit / keepalive / dead-link detection.
        if !conn.established {
            if now.duration_since(conn.last_syn) >= Duration::from_millis(300) {
                if conn.syn_attempts < 20 {
                    queue_syn(&conn, local_ip, remote, &mut batch);
                    conn.last_syn = now;
                    conn.syn_attempts += 1;
                } else if now.duration_since(conn.last_syn) > Duration::from_millis(1000) {
                    // Re-roll the handshake after a long failure.
                    conn = Conn::new(sport, &psk, local_ip, remote, now);
                    queue_syn(&conn, local_ip, remote, &mut batch);
                    conn.last_syn = now;
                }
            }
        } else {
            if now.duration_since(conn.last_tx) >= Duration::from_secs(2) {
                // Encrypted zero-length data packet instead of a bare ACK-only keepalive:
                // some Windows firewalls/WFP paths drop payload-less TCP ACKs, which
                // caused idle Windows clients to hit the 45 s "no inbound traffic" timer.
                // Peers silently ignore the empty plaintext (backward compatible: old
                // peers decrypt it, skip the zero-byte UDP send, and refresh last_rx).
                queue_data(&mut conn, &[], local_ip, remote, now, &mut batch);
            }
            if now.duration_since(conn.last_rx) > Duration::from_secs(45) {
                println!("[fastcp client] no inbound traffic for 45s, re-handshaking");
                conn = Conn::new(sport, &psk, local_ip, remote, now);
                queue_syn(&conn, local_ip, remote, &mut batch);
                conn.last_syn = now;
            }
        }
        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }

        #[cfg(not(windows))]
        let (raw_ready, udp_ready) = {
            let mut fds = [
                libc::pollfd { fd: raw.rx_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: udp.sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let pr = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
            if pr < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if dbg && (fds[0].revents != 0 || fds[1].revents != 0) {
                eprintln!("[debug] poll revents raw={:#x} udp={:#x}", fds[0].revents, fds[1].revents);
            }
            (fds[0].revents & libc::POLLIN != 0, fds[1].revents & libc::POLLIN != 0)
        };
        #[cfg(windows)]
        let (raw_ready, udp_ready) = {
            let (r, u) = raw.wait_io(&[&udp.sock], 50)?;
            (r, u.first().copied().unwrap_or(false))
        };
        let now = Instant::now();

        if raw_ready {
            let mut got_data = false;
            let got = raw.recv_packets(|pkt| {
                let (src, dst, sport, dport, seq, ack, flags, tsval, tsecr, payload_off, payload_len) = {
                    let p = match parse_packet(pkt) {
                        Some(p) => p,
                        None => {
                            if dbg { eprintln!("[debug] raw packet parse failed len={}", pkt.len()); }
                            return;
                        }
                    };
                    (p.src, p.dst, p.sport, p.dport, p.seq, p.ack, p.flags, p.tsval, p.tsecr, p.payload_off, p.payload.len())
                };
                if src != remote_ip || dst != local_ip || sport != remote.port() || dport != conn.sport {
                    if dbg { eprintln!("[debug] tuple mismatch {}:{} -> {}:{}", src, sport, dst, dport); }
                    return;
                }
                if flags & (FLAG_RST | FLAG_FIN) != 0 {
                    return;
                }
                if !conn.established {
                    if dbg { eprintln!("[debug] pre-est flags={:#x} seq={} ack={} tsval={:?} tsecr={:?}", flags, seq, ack, tsval, tsecr); }
                    if flags & FLAG_SYN != 0 && flags & FLAG_ACK != 0 {
                        if ack != conn.isn_c.wrapping_add(1) {
                            if dbg { eprintln!("[debug] ack mismatch got {} want {}", ack, conn.isn_c.wrapping_add(1)); }
                            return;
                        }
                        let tsval_s = match tsval {
                            Some(v) => v,
                            None => return,
                        };
                        if tsecr != Some(conn.tsval_base) {
                            if dbg { eprintln!("[debug] tsecr mismatch got {:?} want {:?}", tsecr, Some(conn.tsval_base)); }
                            return;
                        }
                        let expect = server_isn_v2(&psk, conn.tsval_base, tsval_s);
                        if seq != expect {
                            if dbg { eprintln!("[debug] server_isn mismatch got {} want {}", seq, expect); }
                            return;
                        }
                        let km = derive_key_material_v2(&psk, conn.tsval_base, tsval_s);
                        conn.c2s = Some(make_cipher(&km.c2s));
                        conn.s2c = Some(make_cipher(&km.s2c));
                        conn.tx_seq = conn.isn_c.wrapping_add(1);
                        conn.rx_seq = seq.wrapping_add(1);
                        conn.tx_ctr = 0;
                        conn.replay = ReplayWindow::new();
                        conn.peer_tsval = tsval_s;
                        conn.established = true;
                        conn.last_rx = now;
                        queue_ack(&mut conn, local_ip, remote, now, &mut batch);
                        println!(
                            "[fastcp client] tunnel established (sport={}, server tsval={:#x})",
                            conn.sport, tsval_s
                        );
                    }
                    return;
                }
                if flags & FLAG_SYN != 0 {
                    return;
                }
                if let Some(t) = tsval {
                    conn.peer_tsval = t;
                }
                if payload_len == 0 {
                    conn.last_rx = now;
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
                let cipher = match conn.s2c.as_ref() {
                    Some(c) => c,
                    None => return,
                };
                // Decrypt in place inside the receive buffer (no temporary copy).
                if let Some(plain_len) = open_in_place(cipher, ctr, &mut pkt[ct_off..ct_off + ct_len]) {
                    if conn.replay.accept(ctr) {
                        conn.rx_seq = seq.wrapping_add(payload_len as u32);
                        conn.last_rx = now;
                        if plain_len == 0 {
                            // Encrypted keepalive from the server: refresh last_rx only.
                            return;
                        }
                        got_data = true;
                        rx_pkts += 1;
                        rx_bytes += plain_len as u64;
                        stat_rx_p += 1;
                        stat_rx_b += plain_len as u64;
                        let _ = udp.send(&pkt[ct_off..ct_off + plain_len]);
                    }
                }
            })?;
            if dbg && got > 0 { eprintln!("[debug] raw rx {} packets", got); }
            // Cumulative ACK for received data (real TCP behaviour, keeps DPI/stateful
            // middleboxes happy; without it downlink stalls after ~106 packets).
            if got_data && conn.established {
                queue_ack(&mut conn, local_ip, remote, now, &mut batch);
            }
        }

        if udp_ready {
            for _ in 0..256 {
                let mut buf = [0u8; MAX_UDP_PAYLOAD + 1];
                match udp.recv(&mut buf) {
                    Ok((n, Some(src))) => {
                        udp.note_peer(src, now);
                        if n <= MAX_UDP_PAYLOAD {
                            if queue_data(&mut conn, &buf[..n], local_ip, remote, now, &mut batch) {
                                tx_pkts += 1;
                                tx_bytes += n as u64;
                                stat_tx_p += 1;
                                stat_tx_b += n as u64;
                            }
                        }
                    }
                    Ok((_, None)) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }

        if cfg.stats && last_print.elapsed() >= Duration::from_secs(2) {
            let dt = stat_t0.elapsed().as_secs_f64().max(0.001);
            let up = stat_tx_b as f64 * 8.0 / dt / 1e6;
            let down = stat_rx_b as f64 * 8.0 / dt / 1e6;
            eprintln!(
                "[fastcp client] tx {} pkts {:.1} Mbps | rx {} pkts {:.1} Mbps | total tx {} B rx {} B ({} / {} pkts)",
                stat_tx_p, up, stat_rx_p, down, tx_bytes, rx_bytes, tx_pkts, rx_pkts
            );
            stat_t0 = Instant::now();
            stat_tx_b = 0;
            stat_rx_b = 0;
            stat_tx_p = 0;
            stat_rx_p = 0;
            last_print = Instant::now();
        }
    }
}

struct IcmpConn {
    icmp_id: u16,
    icmp_seq: u16,
    session_id: u64,
    tsval_base: u32,
    tx_ctr: u64,
    replay: ReplayWindow,
    c2s: Option<Aes256Gcm>,
    s2c: Option<Aes256Gcm>,
    established: bool,
    last_syn: Instant,
    syn_attempts: u32,
    last_tx: Instant,
    last_rx: Instant,
}

impl IcmpConn {
    fn new(icmp_id: u16, icmp_seq: u16, now: Instant) -> Self {
        IcmpConn {
            icmp_id,
            icmp_seq,
            session_id: random_u64(),
            tsval_base: random_u32(),
            tx_ctr: 0,
            replay: ReplayWindow::new(),
            c2s: None,
            s2c: None,
            established: false,
            last_syn: now,
            syn_attempts: 1,
            last_tx: now,
            last_rx: now,
        }
    }
}

fn queue_icmp_syn(
    c: &IcmpConn,
    psk: &[u8; 32],
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    batch: &mut TxBatch,
) {
    let token = icmp_client_token(psk, c.tsval_base, c.session_id);
    let spec = IcmpSpec {
        src: local_ip,
        dst: remote_ip,
        icmp_type: ICMP_TYPE_ECHO_REQUEST,
        icmp_id: c.icmp_id,
        icmp_seq: c.icmp_seq,
        session_id: c.session_id,
        flags: FLAG_SYN,
    };
    batch.push(remote_ip, 52, |buf| {
        build_icmp_handshake(buf, &spec, c.tsval_base, 0, token)
    });
}

fn queue_icmp_data(
    c: &mut IcmpConn,
    payload: &[u8],
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    now: Instant,
    batch: &mut TxBatch,
) -> bool {
    let cipher = match c.c2s.as_ref() {
        Some(x) if c.established => x,
        _ => return false,
    };
    if payload.len() > MAX_UDP_PAYLOAD {
        return false;
    }
    let ctr = c.tx_ctr;
    let total = 40 + 8 + payload.len() + 16;
    let spec = IcmpSpec {
        src: local_ip,
        dst: remote_ip,
        icmp_type: ICMP_TYPE_ECHO_REQUEST,
        icmp_id: c.icmp_id,
        icmp_seq: c.icmp_seq,
        session_id: c.session_id,
        flags: FLAG_ACK,
    };
    batch.push(remote_ip, total, |buf| {
        build_icmp_data_packet(buf, &spec, cipher, ctr, payload)
    });
    c.tx_ctr = c.tx_ctr.wrapping_add(1);
    c.last_tx = now;
    true
}

fn run_icmp(cfg: ClientCfg) -> io::Result<()> {
    let psk = derive_psk_key(&cfg.key);
    let remote_ip = *cfg.remote.ip();
    let dev = crate::raw::resolve_device(&cfg.dev, Some(remote_ip))?;
    let local_ip = local_ipv4(&dev)?;
    // Fixed echo id/seq for the lifetime of this process: keeps the Windows/macOS
    // kernel filter selective (`icmp.Body == id<<16 | seq`) without needing to
    // reinstall filters, and the server always echoes the latest id/seq it saw.
    let icmp_id = (random_u32() & 0xffff) as u16;
    let icmp_id = if icmp_id == 0 { 0x4242 } else { icmp_id };
    let icmp_seq = (random_u32() & 0xffff) as u16;
    let body = ((icmp_id as u32) << 16) | icmp_seq as u32;
    let mut raw = RawSocket::open(
        &dev,
        RxFilter {
            tcp: None,
            icmp: Some(IcmpFilter::Client { body }),
        },
    )?;
    let mut udp = LocalUdp::bind(cfg.local)?;
    let dbg = crate::raw::debug_enabled();
    println!(
        "[fastcp client] local ip {} dev {} icmp id {:#06x} seq {:#06x} -> {} ; local udp {}",
        local_ip, dev, icmp_id, icmp_seq, remote_ip, cfg.local
    );

    let now = Instant::now();
    let mut conn = IcmpConn::new(icmp_id, icmp_seq, now);
    let mut batch = TxBatch::new();
    queue_icmp_syn(&conn, &psk, local_ip, remote_ip, &mut batch);
    raw.send_packets(&batch)?;
    batch.clear();

    let mut tx_bytes = 0u64;
    let mut tx_pkts = 0u64;
    let mut rx_bytes = 0u64;
    let mut rx_pkts = 0u64;
    let mut stat_t0 = Instant::now();
    let mut stat_tx_b = 0u64;
    let mut stat_rx_b = 0u64;
    let mut stat_tx_p = 0u64;
    let mut stat_rx_p = 0u64;
    let mut last_print = Instant::now();

    loop {
        let now = Instant::now();
        udp.maybe_reset_idle(now);
        // Handshake retransmit / keepalive / dead-link detection.
        if !conn.established {
            if now.duration_since(conn.last_syn) >= Duration::from_millis(300) {
                if conn.syn_attempts < 20 {
                    queue_icmp_syn(&conn, &psk, local_ip, remote_ip, &mut batch);
                    conn.last_syn = now;
                    conn.syn_attempts += 1;
                } else if now.duration_since(conn.last_syn) > Duration::from_millis(1000) {
                    conn = IcmpConn::new(icmp_id, icmp_seq, now);
                    queue_icmp_syn(&conn, &psk, local_ip, remote_ip, &mut batch);
                    conn.last_syn = now;
                }
            }
        } else {
            if now.duration_since(conn.last_tx) >= Duration::from_secs(2) {
                queue_icmp_data(&mut conn, &[], local_ip, remote_ip, now, &mut batch);
            }
            if now.duration_since(conn.last_rx) > Duration::from_secs(45) {
                println!("[fastcp client] no inbound traffic for 45s, re-handshaking");
                conn = IcmpConn::new(icmp_id, icmp_seq, now);
                queue_icmp_syn(&conn, &psk, local_ip, remote_ip, &mut batch);
                conn.last_syn = now;
            }
        }
        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }

        #[cfg(not(windows))]
        let (raw_ready, udp_ready) = {
            let mut fds = [
                libc::pollfd { fd: raw.rx_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: udp.sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let pr = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
            if pr < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if dbg && (fds[0].revents != 0 || fds[1].revents != 0) {
                eprintln!("[debug] poll revents raw={:#x} udp={:#x}", fds[0].revents, fds[1].revents);
            }
            (fds[0].revents & libc::POLLIN != 0, fds[1].revents & libc::POLLIN != 0)
        };
        #[cfg(windows)]
        let (raw_ready, udp_ready) = {
            let (r, u) = raw.wait_io(&[&udp.sock], 50)?;
            (r, u.first().copied().unwrap_or(false))
        };
        let now = Instant::now();

        if raw_ready {
            let got = raw.recv_packets(|pkt| {
                if pkt.len() < 20 || pkt[9] != 1 {
                    if dbg { eprintln!("[debug] non-icmp packet len={}", pkt.len()); }
                    return;
                }
                let (src, dst, icmp_type, icmp_id, session_id, flags, payload_off, payload_len) = {
                    let p = match parse_icmp(pkt) {
                        Some(p) => p,
                        None => {
                            if dbg { eprintln!("[debug] icmp parse failed len={}", pkt.len()); }
                            return;
                        }
                    };
                    (
                        p.src,
                        p.dst,
                        p.icmp_type,
                        p.icmp_id,
                        p.session_id,
                        p.flags,
                        p.payload_off,
                        p.payload.len(),
                    )
                };
                if src != remote_ip || dst != local_ip || icmp_type != ICMP_TYPE_ECHO_REPLY || icmp_id != conn.icmp_id {
                    return;
                }
                if !conn.established {
                    if flags & FLAG_SYN != 0 && flags & FLAG_ACK != 0 {
                        if session_id != conn.session_id || payload_len != ICMP_HANDSHAKE_LEN {
                            return;
                        }
                        let ts_c_reply = u32::from_be_bytes([
                            pkt[payload_off],
                            pkt[payload_off + 1],
                            pkt[payload_off + 2],
                            pkt[payload_off + 3],
                        ]);
                        let tsval_s = u32::from_be_bytes([
                            pkt[payload_off + 4],
                            pkt[payload_off + 5],
                            pkt[payload_off + 6],
                            pkt[payload_off + 7],
                        ]);
                        let token_s = u32::from_be_bytes([
                            pkt[payload_off + 8],
                            pkt[payload_off + 9],
                            pkt[payload_off + 10],
                            pkt[payload_off + 11],
                        ]);
                        if ts_c_reply != conn.tsval_base {
                            if dbg { eprintln!("[debug] icmp ts_c mismatch got {:#x} want {:#x}", ts_c_reply, conn.tsval_base); }
                            return;
                        }
                        if token_s != icmp_server_token(&psk, conn.tsval_base, tsval_s, conn.session_id) {
                            if dbg { eprintln!("[debug] icmp server token mismatch"); }
                            return;
                        }
                        let km = derive_key_material_icmp(&psk, conn.tsval_base, tsval_s, conn.session_id);
                        conn.c2s = Some(make_cipher(&km.c2s));
                        conn.s2c = Some(make_cipher(&km.s2c));
                        conn.tx_ctr = 0;
                        conn.replay = ReplayWindow::new();
                        conn.established = true;
                        conn.last_rx = now;
                        println!(
                            "[fastcp client] ICMP tunnel established (id={:#06x}, server tsval={:#x})",
                            conn.icmp_id, tsval_s
                        );
                    }
                    return;
                }
                if flags & FLAG_SYN != 0 || flags & FLAG_ACK == 0 || session_id != conn.session_id {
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
                let cipher = match conn.s2c.as_ref() {
                    Some(c) => c,
                    None => return,
                };
                if let Some(plain_len) = open_in_place(cipher, ctr, &mut pkt[ct_off..ct_off + ct_len]) {
                    if conn.replay.accept(ctr) {
                        conn.last_rx = now;
                        if plain_len == 0 {
                            // Encrypted keepalive from the server: refresh last_rx only.
                            return;
                        }
                        rx_pkts += 1;
                        rx_bytes += plain_len as u64;
                        stat_rx_p += 1;
                        stat_rx_b += plain_len as u64;
                        let _ = udp.send(&pkt[ct_off..ct_off + plain_len]);
                    }
                }
            })?;
            if dbg && got > 0 { eprintln!("[debug] raw rx {} packets", got); }
        }

        if udp_ready {
            for _ in 0..256 {
                let mut buf = [0u8; MAX_UDP_PAYLOAD + 1];
                match udp.recv(&mut buf) {
                    Ok((n, Some(src))) => {
                        udp.note_peer(src, now);
                        if n <= MAX_UDP_PAYLOAD {
                            if queue_icmp_data(&mut conn, &buf[..n], local_ip, remote_ip, now, &mut batch) {
                                tx_pkts += 1;
                                tx_bytes += n as u64;
                                stat_tx_p += 1;
                                stat_tx_b += n as u64;
                            }
                        }
                    }
                    Ok((_, None)) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }

        if cfg.stats && last_print.elapsed() >= Duration::from_secs(2) {
            let dt = stat_t0.elapsed().as_secs_f64().max(0.001);
            let up = stat_tx_b as f64 * 8.0 / dt / 1e6;
            let down = stat_rx_b as f64 * 8.0 / dt / 1e6;
            eprintln!(
                "[fastcp client] icmp tx {} pkts {:.1} Mbps | rx {} pkts {:.1} Mbps | total tx {} B rx {} B ({} / {} pkts)",
                stat_tx_p, up, stat_rx_p, down, tx_bytes, rx_bytes, tx_pkts, rx_pkts
            );
            stat_t0 = Instant::now();
            stat_tx_b = 0;
            stat_rx_b = 0;
            stat_tx_p = 0;
            stat_rx_p = 0;
            last_print = Instant::now();
        }
    }
}
