// fastcp wire protocol: UDP datagrams tunnelled inside fake IPv4/TCP packets.
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
#[allow(dead_code)]
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;

// Keep the outer IPv4 packet <= 1476 B (20 IP + 32 TCP + 8 ctr + 1400 payload + 16 tag).
// Many paths (PPPoE, tunnels) have an effective MTU below 1500; lab measurements on the
// target path collapsed from ~113 Mbps at 1408 B payload (1484 B outer) to ~62 Mbps at
// 1416 B (1492 B outer), so 1400 B leaves a safe margin while retaining ~99% efficiency.
pub const MAX_UDP_PAYLOAD: usize = 1400;
pub const DATA_OVERHEAD: usize = 24; // ctr(8) + tag(16)
pub const MAX_PACKET: usize = 1500;

// ICMP transport: IPv4 Echo Request (8) client->server, Echo Reply (0) server->client.
// Payload after the 8-byte ICMP header:
//   fastcp ICMP header (12 B): magic/version(1), flags(1), reserved(2), session_id(8)
//   handshake body (12 B): tsval_c(4), tsval_s(4), auth_token(4)
// or data: counter(8) + ciphertext + tag(16).
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;
pub const ICMP_HEADER_LEN: usize = 8;
pub const ICMP_FCP_HEADER_LEN: usize = 12;
pub const ICMP_FCP_MAGIC: u8 = 0xC3;
pub const ICMP_HANDSHAKE_LEN: usize = 12;
// Largest ICMP outer packet: 20 IP + 8 ICMP + 12 hdr + 8 ctr + 1400 + 16 tag = 1464 B.
pub const MAX_ICMP_PACKET: usize = 20 + ICMP_HEADER_LEN + ICMP_FCP_HEADER_LEN + 8 + MAX_UDP_PAYLOAD + 16;

const AAD: &[u8] = b"fastcp-v1-data";
static IP_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Clone, Copy)]
pub struct PacketSpec {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub tsval: u32,
    pub tsecr: u32,
}

pub struct ParsedTcp<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub tsval: Option<u32>,
    pub tsecr: Option<u32>,
    /// Byte offset of `payload` within the original packet buffer.
    pub payload_off: usize,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct IcmpSpec {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub icmp_type: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub session_id: u64,
    pub flags: u8,
}

pub struct ParsedIcmp<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub icmp_type: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub session_id: u64,
    pub flags: u8,
    /// Byte offset of the fastcp payload (after IP + ICMP + fastcp ICMP header).
    pub payload_off: usize,
    pub payload: &'a [u8],
}

#[inline]
fn csum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    let rem = chunks.remainder();
    if let Some(&b) = rem.first() {
        sum += (b as u32) << 8;
    }
    sum
}

#[inline]
fn csum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    let sum = csum_add(0, &pseudo);
    let sum = csum_add(sum, tcp);
    csum_fold(sum)
}

/// Write IPv4 + TCP headers (including options) into `buf`. The TCP checksum
/// field is left zero; the caller fills it after the payload is in place.
fn write_headers(buf: &mut [u8], spec: &PacketSpec, tcp_hdr_len: usize, total: usize) {
    let is_syn = spec.flags & FLAG_SYN != 0;
    let ip_id = IP_ID.fetch_add(1, Ordering::Relaxed);
    // IPv4 header
    buf[..20].fill(0);
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&ip_id.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    buf[8] = 64;
    buf[9] = 6; // TCP
    buf[12..16].copy_from_slice(&spec.src.octets());
    buf[16..20].copy_from_slice(&spec.dst.octets());
    let ip_csum = csum_fold(csum_add(0, &buf[..20]));
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    // TCP header
    let t = &mut buf[20..20 + tcp_hdr_len];
    t[..tcp_hdr_len].fill(0);
    t[0..2].copy_from_slice(&spec.sport.to_be_bytes());
    t[2..4].copy_from_slice(&spec.dport.to_be_bytes());
    t[4..8].copy_from_slice(&spec.seq.to_be_bytes());
    t[8..12].copy_from_slice(&spec.ack.to_be_bytes());
    t[12] = ((tcp_hdr_len / 4) as u8) << 4;
    t[13] = spec.flags;
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    // t[16..18] checksum, t[18..20] urgent
    if is_syn {
        let o = &mut t[20..44];
        o[0..4].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
        o[4] = 4;
        o[5] = 2; // SACK permitted
        o[6] = 8;
        o[7] = 10; // Timestamps
        o[8..12].copy_from_slice(&spec.tsval.to_be_bytes());
        o[12..16].copy_from_slice(&spec.tsecr.to_be_bytes());
        o[16] = 1;
        o[17] = 1; // NOP NOP
        o[18] = 3;
        o[19] = 3;
        o[20] = 7; // Window scale 7
        // remaining 3 bytes are EOL padding
    } else {
        let o = &mut t[20..32];
        o[0] = 1;
        o[1] = 1;
        o[2] = 8;
        o[3] = 10;
        o[4..8].copy_from_slice(&spec.tsval.to_be_bytes());
        o[8..12].copy_from_slice(&spec.tsecr.to_be_bytes());
    }
}

#[inline]
fn finish_checksum(buf: &mut [u8], spec: &PacketSpec, total: usize) {
    let csum = tcp_checksum(spec.src, spec.dst, &buf[20..total]);
    buf[36..38].copy_from_slice(&csum.to_be_bytes());
}

/// Build one IPv4+TCP packet into `buf`, returning its total length.
pub fn build_packet(buf: &mut [u8], spec: &PacketSpec, payload: &[u8]) -> usize {
    let is_syn = spec.flags & FLAG_SYN != 0;
    let tcp_hdr_len = if is_syn { 44 } else { 32 };
    let total = 20 + tcp_hdr_len + payload.len();
    assert!(total <= buf.len() && total <= MAX_PACKET);
    write_headers(buf, spec, tcp_hdr_len, total);
    buf[20 + tcp_hdr_len..total].copy_from_slice(payload);
    finish_checksum(buf, spec, total);
    total
}

/// Build a complete encrypted data packet (header + counter + ciphertext + tag)
/// directly into `buf`, encrypting in place so no intermediate buffer or copy is
/// needed. Returns the total IPv4 packet length.
pub fn build_data_packet(
    buf: &mut [u8],
    spec: &PacketSpec,
    cipher: &Aes256Gcm,
    ctr: u64,
    payload: &[u8],
) -> usize {
    const TCP_HDR_LEN: usize = 32;
    const WIRE_OFF: usize = 20 + TCP_HDR_LEN;
    let plain_len = payload.len();
    let wire_len = 8 + plain_len + 16;
    let total = WIRE_OFF + wire_len;
    assert!(plain_len <= MAX_UDP_PAYLOAD && total <= buf.len() && total <= MAX_PACKET);
    write_headers(buf, spec, TCP_HDR_LEN, total);
    buf[WIRE_OFF..WIRE_OFF + 8].copy_from_slice(&ctr.to_be_bytes());
    buf[WIRE_OFF + 8..WIRE_OFF + 8 + plain_len].copy_from_slice(payload);
    let sealed = seal_in_place(cipher, ctr, &mut buf[WIRE_OFF + 8..WIRE_OFF + 8 + plain_len + 16], plain_len);
    debug_assert_eq!(sealed, plain_len + 16);
    finish_checksum(buf, spec, total);
    total
}

#[inline]
pub fn parse_packet(pkt: &[u8]) -> Option<ParsedTcp<'_>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
        return None;
    }
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total > pkt.len() || total < ihl + 20 {
        return None;
    }
    // Ignore fragmented IPv4 packets (MF flag or fragment offset).
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None;
    }
    let tcp = &pkt[ihl..total];
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 || doff > tcp.len() {
        return None;
    }
    let mut tsval = None;
    let mut tsecr = None;
    if doff == 32
        && tcp.len() >= 32
        && tcp[20] == 1
        && tcp[21] == 1
        && tcp[22] == 8
        && tcp[23] == 10
    {
        // Fast path: the fixed `NOP,NOP,TS(val,ecr)` data-packet option layout.
        tsval = Some(u32::from_be_bytes([tcp[24], tcp[25], tcp[26], tcp[27]]));
        tsecr = Some(u32::from_be_bytes([tcp[28], tcp[29], tcp[30], tcp[31]]));
    } else if doff > 20 {
        let mut i = 20;
        while i < doff {
            match tcp[i] {
                0 => break,
                1 => i += 1,
                k => {
                    if i + 1 >= doff {
                        break;
                    }
                    let l = tcp[i + 1] as usize;
                    if l < 2 || i + l > doff {
                        break;
                    }
                    if k == 8 && l == 10 {
                        tsval = Some(u32::from_be_bytes([tcp[i + 2], tcp[i + 3], tcp[i + 4], tcp[i + 5]]));
                        tsecr = Some(u32::from_be_bytes([tcp[i + 6], tcp[i + 7], tcp[i + 8], tcp[i + 9]]));
                    }
                    i += l;
                }
            }
        }
    }
    let payload_off = ihl + doff;
    Some(ParsedTcp {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        sport: u16::from_be_bytes([tcp[0], tcp[1]]),
        dport: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        tsval,
        tsecr,
        payload_off,
        payload: &pkt[payload_off..total],
    })
}

/// Write IPv4 + ICMP echo + fastcp ICMP headers into `buf`; returns payload offset (40).
#[inline]
fn write_icmp_headers(buf: &mut [u8], spec: &IcmpSpec, total: usize) -> usize {
    let ip_id = IP_ID.fetch_add(1, Ordering::Relaxed);
    buf[..20].fill(0);
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&ip_id.to_be_bytes());
    buf[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    buf[8] = 64;
    buf[9] = 1; // ICMP
    buf[12..16].copy_from_slice(&spec.src.octets());
    buf[16..20].copy_from_slice(&spec.dst.octets());
    let ip_csum = csum_fold(csum_add(0, &buf[..20]));
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    buf[20] = spec.icmp_type;
    buf[21] = 0; // code
    buf[22..24].fill(0); // checksum, filled after payload
    buf[24..26].copy_from_slice(&spec.icmp_id.to_be_bytes());
    buf[26..28].copy_from_slice(&spec.icmp_seq.to_be_bytes());

    buf[28] = ICMP_FCP_MAGIC;
    buf[29] = spec.flags;
    buf[30] = 0;
    buf[31] = 0;
    buf[32..40].copy_from_slice(&spec.session_id.to_be_bytes());
    40
}

#[inline]
fn finish_icmp_checksum(buf: &mut [u8], total: usize) {
    let csum = csum_fold(csum_add(0, &buf[20..total]));
    buf[22..24].copy_from_slice(&csum.to_be_bytes());
}

/// Build a complete ICMP handshake packet (SYN / SYN-ACK).
/// Payload layout: ts_c(4) + ts_s(4) + auth(4).
pub fn build_icmp_handshake(
    buf: &mut [u8],
    spec: &IcmpSpec,
    tsval_c: u32,
    tsval_s: u32,
    auth: u32,
) -> usize {
    let total = 40 + ICMP_HANDSHAKE_LEN;
    assert!(total <= buf.len() && total <= MAX_PACKET);
    write_icmp_headers(buf, spec, total);
    buf[40..44].copy_from_slice(&tsval_c.to_be_bytes());
    buf[44..48].copy_from_slice(&tsval_s.to_be_bytes());
    buf[48..52].copy_from_slice(&auth.to_be_bytes());
    finish_icmp_checksum(buf, total);
    total
}

/// Build a complete encrypted ICMP data packet (also used for zero-length keepalives),
/// encrypting in place with no intermediate copy.
pub fn build_icmp_data_packet(
    buf: &mut [u8],
    spec: &IcmpSpec,
    cipher: &Aes256Gcm,
    ctr: u64,
    payload: &[u8],
) -> usize {
    const ICMP_WIRE_OFF: usize = 40;
    let plain_len = payload.len();
    let total = ICMP_WIRE_OFF + 8 + plain_len + 16;
    assert!(
        plain_len <= MAX_UDP_PAYLOAD && total <= buf.len() && total <= MAX_PACKET && total <= MAX_ICMP_PACKET
    );
    write_icmp_headers(buf, spec, total);
    buf[ICMP_WIRE_OFF..ICMP_WIRE_OFF + 8].copy_from_slice(&ctr.to_be_bytes());
    buf[ICMP_WIRE_OFF + 8..ICMP_WIRE_OFF + 8 + plain_len].copy_from_slice(payload);
    let sealed = seal_in_place(
        cipher,
        ctr,
        &mut buf[ICMP_WIRE_OFF + 8..ICMP_WIRE_OFF + 8 + plain_len + 16],
        plain_len,
    );
    debug_assert_eq!(sealed, plain_len + 16);
    finish_icmp_checksum(buf, total);
    total
}

#[inline]
pub fn parse_icmp(pkt: &[u8]) -> Option<ParsedIcmp<'_>> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt[9] != 1 || pkt.len() < ihl + ICMP_HEADER_LEN + ICMP_FCP_HEADER_LEN {
        return None;
    }
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let min_total = ihl + ICMP_HEADER_LEN + ICMP_FCP_HEADER_LEN;
    if total > pkt.len() || total < min_total {
        return None;
    }
    // Ignore fragmented IPv4 packets (MF flag or fragment offset).
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None;
    }
    let icmp = &pkt[ihl..total];
    if icmp[1] != 0 {
        return None;
    }
    let fcp = &icmp[ICMP_HEADER_LEN..];
    if fcp[0] != ICMP_FCP_MAGIC {
        return None;
    }
    let payload_off = ihl + ICMP_HEADER_LEN + ICMP_FCP_HEADER_LEN;
    Some(ParsedIcmp {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        icmp_type: icmp[0],
        icmp_id: u16::from_be_bytes([icmp[4], icmp[5]]),
        icmp_seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        session_id: u64::from_be_bytes([
            fcp[4], fcp[5], fcp[6], fcp[7], fcp[8], fcp[9], fcp[10], fcp[11],
        ]),
        flags: fcp[1],
        payload_off,
        payload: &pkt[payload_off..total],
    })
}

pub fn derive_psk_key(psk: &str) -> [u8; 32] {
    *blake3::hash(psk.as_bytes()).as_bytes()
}

fn handshake_material(
    label: &[u8],
    tsval_c: u32,
    tsval_s: u32,
    cport: u16,
    sport: u16,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(b"fastcp-v1\0");
    v.extend_from_slice(label);
    v.push(0);
    v.extend_from_slice(&tsval_c.to_be_bytes());
    v.extend_from_slice(&tsval_s.to_be_bytes());
    v.extend_from_slice(&cport.to_be_bytes());
    v.extend_from_slice(&sport.to_be_bytes());
    v
}

#[inline]
fn nonzero_u32(h: &blake3::Hash) -> u32 {
    let x = u32::from_be_bytes([h.as_bytes()[0], h.as_bytes()[1], h.as_bytes()[2], h.as_bytes()[3]]);
    if x == 0 { 1 } else { x }
}

/// Port-independent handshake material (v2): safe across NAT/CPE source-port
/// rewriting, which would otherwise make the server derive a different ISN/key
/// than the client and silently drop legitimate handshakes.
fn handshake_material_v2(label: &[u8], tsval_c: u32, tsval_s: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(40);
    v.extend_from_slice(b"fastcp-v2\0");
    v.extend_from_slice(label);
    v.push(0);
    v.extend_from_slice(&tsval_c.to_be_bytes());
    v.extend_from_slice(&tsval_s.to_be_bytes());
    v
}

pub fn client_isn_v2(psk: &[u8; 32], tsval_c: u32) -> u32 {
    let m = handshake_material_v2(b"syn", tsval_c, 0);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub fn server_isn_v2(psk: &[u8; 32], tsval_c: u32, tsval_s: u32) -> u32 {
    let m = handshake_material_v2(b"synack", tsval_c, tsval_s);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub fn client_isn(psk: &[u8; 32], tsval_c: u32, cport: u16, sport: u16) -> u32 {
    let m = handshake_material(b"syn", tsval_c, 0, cport, sport);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub fn server_isn(psk: &[u8; 32], tsval_c: u32, tsval_s: u32, cport: u16, sport: u16) -> u32 {
    let m = handshake_material(b"synack", tsval_c, tsval_s, cport, sport);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub struct KeyMaterial {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

pub fn derive_key_material(psk: &[u8; 32], tsval_c: u32, tsval_s: u32, cport: u16, sport: u16) -> KeyMaterial {
    let m = handshake_material(b"keys", tsval_c, tsval_s, cport, sport);
    let mut c2s_in = Vec::with_capacity(m.len() + 3);
    c2s_in.extend_from_slice(b"c2s");
    c2s_in.extend_from_slice(&m);
    let mut s2c_in = Vec::with_capacity(m.len() + 3);
    s2c_in.extend_from_slice(b"s2c");
    s2c_in.extend_from_slice(&m);
    KeyMaterial {
        c2s: *blake3::keyed_hash(psk, &c2s_in).as_bytes(),
        s2c: *blake3::keyed_hash(psk, &s2c_in).as_bytes(),
    }
}

pub fn derive_key_material_v2(psk: &[u8; 32], tsval_c: u32, tsval_s: u32) -> KeyMaterial {
    let m = handshake_material_v2(b"keys", tsval_c, tsval_s);
    let mut c2s_in = Vec::with_capacity(m.len() + 3);
    c2s_in.extend_from_slice(b"c2s");
    c2s_in.extend_from_slice(&m);
    let mut s2c_in = Vec::with_capacity(m.len() + 3);
    s2c_in.extend_from_slice(b"s2c");
    s2c_in.extend_from_slice(&m);
    KeyMaterial {
        c2s: *blake3::keyed_hash(psk, &c2s_in).as_bytes(),
        s2c: *blake3::keyed_hash(psk, &s2c_in).as_bytes(),
    }
}

// ICMP handshake material is domain-separated from TCP (different label and
// session_id binding) even if the same tsval_c/tsval_s pair were ever reused.
fn icmp_handshake_material(label: &[u8], tsval_c: u32, tsval_s: u32, session_id: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(b"fastcp-icmp-v1\0");
    v.extend_from_slice(label);
    v.push(0);
    v.extend_from_slice(&tsval_c.to_be_bytes());
    v.extend_from_slice(&tsval_s.to_be_bytes());
    v.extend_from_slice(&session_id.to_be_bytes());
    v
}

pub fn icmp_client_token(psk: &[u8; 32], tsval_c: u32, session_id: u64) -> u32 {
    let m = icmp_handshake_material(b"syn", tsval_c, 0, session_id);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub fn icmp_server_token(psk: &[u8; 32], tsval_c: u32, tsval_s: u32, session_id: u64) -> u32 {
    let m = icmp_handshake_material(b"synack", tsval_c, tsval_s, session_id);
    nonzero_u32(&blake3::keyed_hash(psk, &m))
}

pub fn derive_key_material_icmp(
    psk: &[u8; 32],
    tsval_c: u32,
    tsval_s: u32,
    session_id: u64,
) -> KeyMaterial {
    let m = icmp_handshake_material(b"keys", tsval_c, tsval_s, session_id);
    let mut c2s_in = Vec::with_capacity(m.len() + 3);
    c2s_in.extend_from_slice(b"c2s");
    c2s_in.extend_from_slice(&m);
    let mut s2c_in = Vec::with_capacity(m.len() + 3);
    s2c_in.extend_from_slice(b"s2c");
    s2c_in.extend_from_slice(&m);
    KeyMaterial {
        c2s: *blake3::keyed_hash(psk, &c2s_in).as_bytes(),
        s2c: *blake3::keyed_hash(psk, &s2c_in).as_bytes(),
    }
}

#[inline]
pub fn make_cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("32-byte key")
}

#[inline]
fn nonce_from_ctr(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&ctr.to_be_bytes());
    n
}

/// Encrypt plaintext in `buf[..plain_len]` in place, appending a 16-byte tag.
/// Returns ciphertext+tag length (plain_len + 16).
#[inline]
pub fn seal_in_place(cipher: &Aes256Gcm, ctr: u64, buf: &mut [u8], plain_len: usize) -> usize {
    let nonce_bytes = nonce_from_ctr(ctr);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(nonce, AAD, &mut buf[..plain_len])
        .expect("in-place encrypt");
    buf[plain_len..plain_len + 16].copy_from_slice(&tag);
    plain_len + 16
}

/// Decrypt ciphertext+tag in `buf` in place. Returns plaintext length.
#[inline]
pub fn open_in_place(cipher: &Aes256Gcm, ctr: u64, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < 16 {
        return None;
    }
    let plain_len = buf.len() - 16;
    let nonce_bytes = nonce_from_ctr(ctr);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let (ct, tag_slice) = buf.split_at_mut(plain_len);
    let tag = *Tag::from_slice(tag_slice);
    cipher.decrypt_in_place_detached(nonce, AAD, ct, &tag).ok()?;
    Some(plain_len)
}

/// Sliding replay window of 1024 packet counters.
///
/// Stored as a ring of 1024 bits: sequence `max - d` lives at bit position
/// `(pos + 1024 - d) & 1023`. Advancing `max` by the common 1-packet step is
/// O(1) (no whole-window shift); larger advances clear only the newly skipped
/// bits.
#[derive(Clone)]
pub struct ReplayWindow {
    init: bool,
    max: u64,
    bits: [u64; 16],
    pos: u16,
}

impl ReplayWindow {
    pub fn new() -> Self {
        ReplayWindow { init: false, max: 0, bits: [0; 16], pos: 0 }
    }

    #[inline]
    fn clear_range(&mut self, start: usize, len: usize) {
        let mut p = start & 1023;
        let mut left = len;
        while left > 0 {
            let word = p >> 6;
            let bit = p & 63;
            let take = left.min(64 - bit);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << bit
            };
            self.bits[word] &= !mask;
            p = (p + take) & 1023;
            left -= take;
        }
    }

    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.init {
            self.init = true;
            self.max = seq;
            self.bits = [0; 16];
            self.pos = 0;
            self.bits[0] = 1;
            return true;
        }
        if seq > self.max {
            let diff = seq - self.max;
            if diff >= 1024 {
                self.bits = [0; 16];
                self.pos = 0;
            } else {
                let diff = diff as usize;
                let old_pos = self.pos as usize;
                if diff > 1 {
                    // The positions for new distances 1..=diff-1 must be empty.
                    self.clear_range(old_pos + 1, diff - 1);
                }
                self.pos = ((old_pos + diff) & 1023) as u16;
            }
            self.max = seq;
            let p = self.pos as usize;
            self.bits[p >> 6] |= 1u64 << (p & 63);
            true
        } else {
            let d = self.max - seq;
            if d >= 1024 {
                return false;
            }
            let p = (self.pos as usize + 1024 - d as usize) & 1023;
            let word = p >> 6;
            let bit = p & 63;
            if (self.bits[word] >> bit) & 1 == 1 {
                return false;
            }
            self.bits[word] |= 1u64 << bit;
            true
        }
    }
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            let v = u64::from_ne_bytes(b);
            if v != 0 {
                return v;
            }
        }
    }
    // Fallback for platforms without /dev/urandom (e.g. Windows): RandomState is
    // seeded from OS entropy; mix in time and pid as well.
    use std::hash::{BuildHasher, Hasher};
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(t);
    h.write_u32(std::process::id());
    let v = h.finish();
    if v == 0 { 0x9e37_79b9_7f4a_7c15 } else { v }
}

pub fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            let v = u32::from_ne_bytes(b);
            if v != 0 {
                return v;
            }
        }
    }
    let v = random_u64() as u32;
    if v == 0 { 1 } else { v }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip() {
        let mut buf = [0u8; 1500];
        let spec = PacketSpec {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            sport: 12345,
            dport: 8080,
            seq: 111,
            ack: 222,
            flags: FLAG_SYN,
            tsval: 0x11223344,
            tsecr: 0,
        };
        let n = build_packet(&mut buf, &spec, &[]);
        assert_eq!(n, 64);
        let p = parse_packet(&buf[..n]).unwrap();
        assert_eq!(p.sport, 12345);
        assert_eq!(p.dport, 8080);
        assert_eq!(p.seq, 111);
        assert_eq!(p.tsval, Some(0x11223344));
        let spec2 = PacketSpec { flags: FLAG_ACK | FLAG_PSH, seq: 500, ack: 600, tsval: 7, tsecr: 9, ..spec.clone() };
        let payload = b"hello world";
        let n = build_packet(&mut buf, &spec2, payload);
        assert_eq!(n, 20 + 32 + payload.len());
        let p = parse_packet(&buf[..n]).unwrap();
        assert_eq!(p.payload, payload);
        assert_eq!(p.tsval, Some(7));
        assert_eq!(p.tsecr, Some(9));
        // checksum verification for IP header
        let sum = csum_add(0, &buf[..20]);
        assert_eq!(csum_fold(sum), 0);
    }

    #[test]
    fn crypto_roundtrip() {
        let psk = derive_psk_key("secret");
        let ts_c = 0xdeadbeef;
        let _cip = Ipv4Addr::new(192, 168, 1, 2);
        let _sip = Ipv4Addr::new(5, 6, 7, 8);
        let ic = client_isn(&psk, ts_c, 40000, 8080);
        let ts_s = 0x12345678;
        let is = server_isn(&psk, ts_c, ts_s, 40000, 8080);
        assert_eq!(ic, client_isn(&psk, ts_c, 40000, 8080));
        assert_eq!(is, server_isn(&psk, ts_c, ts_s, 40000, 8080));
        let km = derive_key_material(&psk, ts_c, ts_s, 40000, 8080);
        let c = make_cipher(&km.c2s);
        let mut buf = [0u8; 1500];
        let msg = b"hello hysteria";
        buf[..msg.len()].copy_from_slice(msg);
        let n = seal_in_place(&c, 5, &mut buf, msg.len());
        assert_eq!(n, msg.len() + 16);
        let p = open_in_place(&c, 5, &mut buf[..n]).unwrap();
        assert_eq!(&buf[..p], msg);
        let mut bad = buf;
        bad[0] ^= 1;
        assert!(open_in_place(&c, 5, &mut bad[..n]).is_none());
        assert!(open_in_place(&c, 6, &mut buf[..n]).is_none());
    }

    #[test]
    fn handshake_v2_port_independent() {
        let psk = derive_psk_key("secret");
        let (ts_c, ts_s) = (0x11223344, 0x55667788);
        let ic = client_isn_v2(&psk, ts_c);
        assert_eq!(ic, client_isn_v2(&psk, ts_c));
        let is = server_isn_v2(&psk, ts_c, ts_s);
        assert_eq!(is, server_isn_v2(&psk, ts_c, ts_s));
        assert_ne!(ic, client_isn(&psk, ts_c, 40000, 8080));
        let km = derive_key_material_v2(&psk, ts_c, ts_s);
        assert_eq!(km.c2s, derive_key_material_v2(&psk, ts_c, ts_s).c2s);
        assert_ne!(km.c2s, derive_key_material(&psk, ts_c, ts_s, 40000, 8080).c2s);
    }

    #[test]
    fn data_packet_roundtrip() {
        let cipher = make_cipher(&[7u8; 32]);
        let spec = PacketSpec {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            sport: 12345,
            dport: 8080,
            seq: 111,
            ack: 222,
            flags: FLAG_ACK,
            tsval: 0x11223344,
            tsecr: 0x55667788,
        };
        let payload = b"in-place encrypted payload";
        let mut buf = [0u8; 1500];
        let n = build_data_packet(&mut buf, &spec, &cipher, 42, payload);
        assert_eq!(n, 20 + 32 + 8 + payload.len() + 16);
        let p = parse_packet(&buf[..n]).unwrap();
        assert_eq!(p.flags, FLAG_ACK);
        assert_eq!(p.tsval, Some(0x11223344));
        assert_eq!(p.tsecr, Some(0x55667788));
        assert_eq!(p.payload_off, 52);
        assert_eq!(p.payload.len(), 8 + payload.len() + 16);
        let ctr = u64::from_be_bytes(p.payload[..8].try_into().unwrap());
        assert_eq!(ctr, 42);
        // Valid TCP checksum means the folding over pseudo-header + segment is 0.
        assert_eq!(tcp_checksum(spec.src, spec.dst, &buf[20..n]), 0);
        let mut wire = p.payload[8..].to_vec();
        let plain_len = open_in_place(&cipher, ctr, &mut wire).unwrap();
        assert_eq!(&wire[..plain_len], payload);
        // Wrong counter fails authentication.
        let mut bad = wire.clone();
        assert!(open_in_place(&cipher, ctr + 1, &mut bad).is_none());
    }

    #[test]
    fn icmp_handshake_and_data_roundtrip() {
        let psk = derive_psk_key("secret");
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let session_id = 0x0123_4567_89ab_cdef;
        let ts_c = 0x11223344;
        let ts_s = 0x55667788;
        let spec = IcmpSpec {
            src,
            dst,
            icmp_type: ICMP_TYPE_ECHO_REQUEST,
            icmp_id: 0x1234,
            icmp_seq: 0xabcd,
            session_id,
            flags: FLAG_SYN,
        };
        let mut buf = [0u8; 1500];
        let token_c = icmp_client_token(&psk, ts_c, session_id);
        let n = build_icmp_handshake(&mut buf, &spec, ts_c, 0, token_c);
        assert_eq!(n, 52);
        let p = parse_icmp(&buf[..n]).unwrap();
        assert_eq!(p.src, src);
        assert_eq!(p.dst, dst);
        assert_eq!(p.icmp_type, ICMP_TYPE_ECHO_REQUEST);
        assert_eq!(p.icmp_id, 0x1234);
        assert_eq!(p.icmp_seq, 0xabcd);
        assert_eq!(p.session_id, session_id);
        assert_eq!(p.flags, FLAG_SYN);
        assert_eq!(p.payload_off, 40);
        assert_eq!(p.payload.len(), 12);
        assert_eq!(u32::from_be_bytes(p.payload[0..4].try_into().unwrap()), ts_c);
        assert_eq!(u32::from_be_bytes(p.payload[8..12].try_into().unwrap()), token_c);
        // Both IP and ICMP checksums verify (one's-complement sum folds to 0).
        assert_eq!(csum_fold(csum_add(0, &buf[..20])), 0);
        assert_eq!(csum_fold(csum_add(0, &buf[20..n])), 0);
        // Wrong session id or token must not validate.
        assert_ne!(token_c, icmp_client_token(&psk, ts_c, session_id + 1));
        assert_ne!(token_c, icmp_client_token(&psk, ts_c + 1, session_id));

        let token_s = icmp_server_token(&psk, ts_c, ts_s, session_id);
        assert_ne!(token_c, token_s);
        assert_eq!(token_s, icmp_server_token(&psk, ts_c, ts_s, session_id));
        let km = derive_key_material_icmp(&psk, ts_c, ts_s, session_id);
        let km_tcp = derive_key_material_v2(&psk, ts_c, ts_s);
        assert_ne!(km.c2s, km.s2c);
        assert_ne!(km.c2s, km_tcp.c2s);

        let data_spec = IcmpSpec {
            src: dst,
            dst: src,
            icmp_type: ICMP_TYPE_ECHO_REPLY,
            icmp_id: 0x1234,
            icmp_seq: 0xabcd,
            session_id,
            flags: FLAG_ACK,
        };
        let cipher = make_cipher(&km.s2c);
        let payload = vec![0x5au8; MAX_UDP_PAYLOAD];
        let n = build_icmp_data_packet(&mut buf, &data_spec, &cipher, 42, &payload);
        assert_eq!(n, 20 + 8 + 12 + 8 + MAX_UDP_PAYLOAD + 16);
        assert_eq!(n, 1464);
        let p = parse_icmp(&buf[..n]).unwrap();
        assert_eq!(p.icmp_type, ICMP_TYPE_ECHO_REPLY);
        assert_eq!(p.flags, FLAG_ACK);
        assert_eq!(p.payload.len(), 8 + MAX_UDP_PAYLOAD + 16);
        assert_eq!(csum_fold(csum_add(0, &buf[20..n])), 0);
        let ctr = u64::from_be_bytes(p.payload[0..8].try_into().unwrap());
        assert_eq!(ctr, 42);
        let ct_off = p.payload_off + 8;
        let ct_len = p.payload.len() - 8;
        let plain_len = open_in_place(&cipher, ctr, &mut buf[ct_off..ct_off + ct_len]).unwrap();
        assert_eq!(&buf[ct_off..ct_off + plain_len], &payload[..]);

        // Zero-length encrypted keepalive roundtrip.
        let n = build_icmp_data_packet(&mut buf, &data_spec, &cipher, 43, &[]);
        assert_eq!(n, 20 + 8 + 12 + 8 + 16);
        let p = parse_icmp(&buf[..n]).unwrap();
        assert_eq!(p.payload.len(), 24);
        let mut wire = p.payload[8..].to_vec();
        assert_eq!(open_in_place(&cipher, 43, &mut wire).unwrap(), 0);
    }

    #[test]
    fn icmp_rejects_bad_packets() {
        let spec = IcmpSpec {
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
            icmp_type: ICMP_TYPE_ECHO_REQUEST,
            icmp_id: 1,
            icmp_seq: 2,
            session_id: 3,
            flags: FLAG_SYN,
        };
        let mut buf = [0u8; 80];
        let n = build_icmp_handshake(&mut buf, &spec, 1, 0, 2);
        assert!(parse_icmp(&buf[..n]).is_some());
        let mut bad = buf;
        bad[28] ^= 1; // wrong magic
        assert!(parse_icmp(&bad[..n]).is_none());
        let mut bad = buf;
        bad[21] = 1; // non-zero code
        assert!(parse_icmp(&bad[..n]).is_none());
        let mut bad = buf;
        bad[6] = 0x20; // MF fragment flag
        assert!(parse_icmp(&bad[..n]).is_none());
        let mut bad = buf;
        bad[9] = 6; // TCP protocol
        assert!(parse_icmp(&bad[..n]).is_none());
        assert!(parse_icmp(&buf[..39]).is_none());
    }

    #[test]
    fn replay_window() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(1));
        assert!(!w.accept(1));
        assert!(w.accept(1100));
        assert!(!w.accept(5));
        assert!(w.accept(1099));
        assert!(!w.accept(1099));
        assert!(!w.accept(50));
        assert!(w.accept(1101));
    }

    #[test]
    fn replay_window_matches_reference() {
        use std::collections::BTreeSet;
        let mut w = ReplayWindow::new();
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        let mut max: Option<u64> = None;
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..50_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let seq = (x >> 33) % 3000;
            let expected = match max {
                None => true,
                Some(m) => {
                    if seq > m {
                        true
                    } else if m - seq >= 1024 {
                        false
                    } else {
                        !seen.contains(&seq)
                    }
                }
            };
            assert_eq!(w.accept(seq), expected, "seq={} max={:?}", seq, max);
            if expected {
                max = Some(match max {
                    Some(m) if seq > m => {
                        seen.retain(|&s| seq - s < 1024);
                        seq
                    }
                    Some(m) => m,
                    None => seq,
                });
                seen.insert(seq);
            }
        }
    }
}
