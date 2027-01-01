use crate::proto::*;
use crate::raw::{local_ipv4, RawSocket, RxFilter, TxBatch};
use aes_gcm::Aes256Gcm;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub struct ClientCfg {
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
    fn new(sport: u16, psk: &[u8; 32], _local_ip: Ipv4Addr, remote: SocketAddrV4, now: Instant) -> Self {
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
    let mut wire = [0u8; MAX_UDP_PAYLOAD + DATA_OVERHEAD];
    wire[..8].copy_from_slice(&ctr.to_be_bytes());
    wire[8..8 + payload.len()].copy_from_slice(payload);
    let sealed = seal_in_place(cipher, ctr, &mut wire[8..], payload.len());
    let wire_total = 8 + sealed;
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
    batch.push(*remote.ip(), total, |buf| build_packet(buf, &spec, &wire[..wire_total]));
    c.tx_seq = c.tx_seq.wrapping_add(wire_total as u32);
    c.tx_ctr = c.tx_ctr.wrapping_add(1);
    c.last_tx = now;
    true
}

pub fn run(cfg: ClientCfg) -> io::Result<()> {
    let psk = derive_psk_key(&cfg.key);
    let local_ip = local_ipv4(&cfg.dev)?;
    let remote = cfg.remote;
    let remote_ip = *remote.ip();
    let sport = cfg
        .sport
        .unwrap_or_else(|| 20000 + (random_u32() % 40000) as u16);
    let mut raw = RawSocket::open(&cfg.dev, RxFilter::Client { sport: remote.port(), dport: sport })?;
    let udp = UdpSocket::bind(cfg.local)?;
    udp.set_nonblocking(true)?;
    #[cfg(not(windows))]
    unsafe {
        let sz: libc::c_int = 8 * 1024 * 1024;
        libc::setsockopt(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &sz as *const _ as *const libc::c_void, 4);
        libc::setsockopt(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, &sz as *const _ as *const libc::c_void, 4);
    }
    #[cfg(windows)]
    crate::raw::tune_udp(&udp, 8 * 1024 * 1024);
    println!(
        "[fastcp client] local ip {} dev {} fake-tcp sport {} -> {} ; local udp {}",
        local_ip, cfg.dev, sport, remote, cfg.local
    );

    let now = Instant::now();
    let mut conn = Conn::new(sport, &psk, local_ip, remote, now);
    let mut batch = TxBatch::new();
    queue_syn(&conn, local_ip, remote, &mut batch);
    raw.send_packets(&batch)?;
    batch.clear();

    let mut last_peer: Option<SocketAddrV4> = None;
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
                libc::pollfd { fd: udp.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let pr = unsafe { libc::poll(fds.as_mut_ptr(), 2, 50) };
            if pr < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if std::env::var_os("FASTCP_DEBUG").is_some() && (fds[0].revents != 0 || fds[1].revents != 0) {
                eprintln!("[debug] poll revents raw={:#x} udp={:#x}", fds[0].revents, fds[1].revents);
            }
            (fds[0].revents & libc::POLLIN != 0, fds[1].revents & libc::POLLIN != 0)
        };
        #[cfg(windows)]
        let (raw_ready, udp_ready) = {
            let (r, u) = raw.wait_io(&[&udp], 50)?;
            (r, u.first().copied().unwrap_or(false))
        };
        let now = Instant::now();

        if raw_ready {
            let dbg = std::env::var_os("FASTCP_DEBUG").is_some();
            let mut got_data = false;
            let got = raw.recv_packets(|pkt| {
                let p = match parse_packet(pkt) {
                    Some(p) => p,
                    None => {
                        if dbg { eprintln!("[debug] raw packet parse failed len={}", pkt.len()); }
                        return;
                    }
                };
                if p.src != remote_ip || p.dst != local_ip || p.sport != remote.port() || p.dport != conn.sport {
                    if dbg { eprintln!("[debug] tuple mismatch {}:{} -> {}:{}", p.src, p.sport, p.dst, p.dport); }
                    return;
                }
                if p.flags & (FLAG_RST | FLAG_FIN) != 0 {
                    return;
                }
                if !conn.established {
                    if dbg { eprintln!("[debug] pre-est flags={:#x} seq={} ack={} tsval={:?} tsecr={:?}", p.flags, p.seq, p.ack, p.tsval, p.tsecr); }
                    if p.flags & FLAG_SYN != 0 && p.flags & FLAG_ACK != 0 {
                        if p.ack != conn.isn_c.wrapping_add(1) {
                            if dbg { eprintln!("[debug] ack mismatch got {} want {}", p.ack, conn.isn_c.wrapping_add(1)); }
                            return;
                        }
                        let tsval_s = match p.tsval {
                            Some(v) => v,
                            None => return,
                        };
                        if p.tsecr != Some(conn.tsval_base) {
                            if dbg { eprintln!("[debug] tsecr mismatch got {:?} want {:?}", p.tsecr, Some(conn.tsval_base)); }
                            return;
                        }
                        let expect = server_isn_v2(&psk, conn.tsval_base, tsval_s);
                        if p.seq != expect {
                            if dbg { eprintln!("[debug] server_isn mismatch got {} want {}", p.seq, expect); }
                            return;
                        }
                        let km = derive_key_material_v2(&psk, conn.tsval_base, tsval_s);
                        conn.c2s = Some(make_cipher(&km.c2s));
                        conn.s2c = Some(make_cipher(&km.s2c));
                        conn.tx_seq = conn.isn_c.wrapping_add(1);
                        conn.rx_seq = p.seq.wrapping_add(1);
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
                if p.flags & FLAG_SYN != 0 {
                    return;
                }
                if let Some(t) = p.tsval {
                    conn.peer_tsval = t;
                }
                if p.payload.is_empty() {
                    conn.last_rx = now;
                    return;
                }
                if p.payload.len() < DATA_OVERHEAD {
                    return;
                }
                let ctr = u64::from_be_bytes([
                    p.payload[0], p.payload[1], p.payload[2], p.payload[3],
                    p.payload[4], p.payload[5], p.payload[6], p.payload[7],
                ]);
                let ct_len = p.payload.len() - 8;
                if ct_len > MAX_UDP_PAYLOAD + 16 {
                    return;
                }
                let mut tmp = [0u8; MAX_UDP_PAYLOAD + 16];
                tmp[..ct_len].copy_from_slice(&p.payload[8..]);
                let cipher = match conn.s2c.as_ref() {
                    Some(c) => c,
                    None => return,
                };
                if let Some(plain_len) = open_in_place(cipher, ctr, &mut tmp[..ct_len]) {
                    if conn.replay.accept(ctr) {
                        conn.rx_seq = p.seq.wrapping_add(p.payload.len() as u32);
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
                        if let Some(peer) = last_peer {
                            let _ = udp.send_to(&tmp[..plain_len], peer);
                        }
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
                match udp.recv_from(&mut buf) {
                    Ok((n, SocketAddr::V4(src))) => {
                        last_peer = Some(src);
                        if n <= MAX_UDP_PAYLOAD {
                            if queue_data(&mut conn, &buf[..n], local_ip, remote, now, &mut batch) {
                                tx_pkts += 1;
                                tx_bytes += n as u64;
                                stat_tx_p += 1;
                                stat_tx_b += n as u64;
                            }
                        }
                    }
                    Ok((_, SocketAddr::V6(_))) => {}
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
