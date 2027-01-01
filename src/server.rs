use crate::proto::*;
use crate::raw::{local_ipv4, RawSocket, RxFilter, TxBatch};
use aes_gcm::Aes256Gcm;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub struct ServerCfg {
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
fn queue_data(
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

pub fn run(cfg: ServerCfg) -> io::Result<()> {
    let psk = derive_psk_key(&cfg.key);
    let dev = crate::raw::resolve_device(&cfg.dev, None)?;
    let local_ip = local_ipv4(&dev)?;
    let mut raw = RawSocket::open(&dev, RxFilter::Server { dport: cfg.port })?;
    let mut batch = TxBatch::new();
    let mut sessions: HashMap<u64, Session> = HashMap::new();
    #[cfg(not(windows))]
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(64);
    #[cfg(not(windows))]
    let mut pollkeys: Vec<u64> = Vec::with_capacity(64);
    let mut ready_keys: Vec<u64> = Vec::with_capacity(64);
    println!(
        "[fastcp server] {} (dev {}) fake-tcp port {} -> target {}",
        local_ip, dev, cfg.port, cfg.target
    );
    #[cfg(not(windows))]
    println!("[fastcp server] NOTE: block kernel TCP RSTs for this port, e.g. iptables -I INPUT -p tcp --dport {} -j DROP", cfg.port);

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
            for (k, s) in sessions.iter() {
                pollfds.push(libc::pollfd { fd: s.udp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                pollkeys.push(*k);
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
            let pairs: Vec<(u64, &UdpSocket)> = sessions.iter().map(|(k, s)| (*k, &s.udp)).collect();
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
                let (src, dst, sport, dport, seq, flags, tsval, payload_off, payload_len) = {
                    let p = match parse_packet(pkt) {
                        Some(p) => p,
                        None => return,
                    };
                    (p.src, p.dst, p.sport, p.dport, p.seq, p.flags, p.tsval, p.payload_off, p.payload.len())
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
                    let legacy = if seq == client_isn_v2(psk_ref, tsval_c) {
                        false
                    } else if seq == client_isn(psk_ref, tsval_c, sport, port) {
                        true
                    } else {
                        return;
                    };
                    let tsval_s = random_u32();
                    let (isn_s, km) = if legacy {
                        (
                            server_isn(psk_ref, tsval_c, tsval_s, sport, port),
                            derive_key_material(psk_ref, tsval_c, tsval_s, sport, port),
                        )
                    } else {
                        (
                            server_isn_v2(psk_ref, tsval_c, tsval_s),
                            derive_key_material_v2(psk_ref, tsval_c, tsval_s),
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
                    queue_synack(src, sport, seq, tsval, isn_s, tsval_s, local_ip, port, &mut batch);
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
                            // Encrypted keepalive from the client (or an old peer's empty
                            // zero-length datagram): refresh activity, do not forward a
                            // zero-byte UDP datagram to the target or count it as payload.
                            return;
                        }
                        rx_pkts += 1;
                        rx_bytes += plain_len as u64;
                        stat_rx_p += 1;
                        stat_rx_b += plain_len as u64;
                        let _ = sess.udp.send(&pkt[ct_off..ct_off + plain_len]);
                    }
                }
            })?;
            if !batch.is_empty() {
                raw.send_packets(&batch)?;
                batch.clear();
            }
        }

        // Read replies from targets for readable sessions.
        for key in ready_keys.iter().copied() {
            let sess = match sessions.get_mut(&key) {
                Some(s) => s,
                None => continue,
            };
            for _ in 0..256 {
                let mut buf = [0u8; MAX_UDP_PAYLOAD + 1];
                match sess.udp.recv(&mut buf) {
                    Ok(n) => {
                        if n > 0 && n <= MAX_UDP_PAYLOAD {
                            if queue_data(sess, Ipv4Addr::from((key >> 16) as u32), (key & 0xffff) as u16, local_ip, cfg.port, &buf[..n], now, &mut batch) {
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

        // Expire idle sessions and send keepalives on quiet ones.
        let mut expired = 0usize;
        sessions.retain(|_, s| {
            if now.duration_since(s.last_activity) > SESSION_TIMEOUT {
                expired += 1;
                false
            } else {
                true
            }
        });
        for (key, sess) in sessions.iter_mut() {
            if now.duration_since(sess.last_tx) >= KEEPALIVE_INTERVAL {
                // Keepalive as an encrypted zero-length data packet (76 B) instead of
                // a bare ACK-only packet (52 B); bare ACKs are what Windows paths
                // appear to drop after handshake (client saw "no inbound traffic for 45s").
                // Do not let outbound keepalives refresh last_activity, otherwise dead
                // sessions would never hit SESSION_TIMEOUT.
                let last_activity = sess.last_activity;
                let _ = queue_data(
                    sess,
                    Ipv4Addr::from((*key >> 16) as u32),
                    (*key & 0xffff) as u16,
                    local_ip,
                    cfg.port,
                    &[],
                    now,
                    &mut batch,
                );
                sess.last_activity = last_activity;
            }
        }
        if !batch.is_empty() {
            raw.send_packets(&batch)?;
            batch.clear();
        }
        if expired > 0 {
            println!("[fastcp server] expired {} idle session(s), {} active", expired, sessions.len());
        }

        if cfg.stats && last_print.elapsed() >= Duration::from_secs(2) {
            let dt = stat_t0.elapsed().as_secs_f64().max(0.001);
            let up = stat_rx_b as f64 * 8.0 / dt / 1e6;
            let down = stat_tx_b as f64 * 8.0 / dt / 1e6;
            eprintln!(
                "[fastcp server] sessions {} | client->target {} pkts {:.1} Mbps | target->client {} pkts {:.1} Mbps | total in {} B out {} B ({} / {} pkts)",
                sessions.len(), stat_rx_p, up, stat_tx_p, down, rx_bytes, tx_bytes, rx_pkts, tx_pkts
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
