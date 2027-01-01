# fastcp

**A high-performance UDP-over-fake-TCP/ICMP tunnel in Rust — a drop-in, much faster alternative to `udp2raw` fake-TCP and ICMP raw modes.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.77%2B-orange.svg)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-informational)
[![Release](https://img.shields.io/github/v/release/tje3d/fastcp)](https://github.com/tje3d/fastcp/releases)

`fastcp` carries UDP datagrams inside IPv4 **fake TCP** packets (default) or **ICMP Echo Request/Reply** packets (opt-in, `--mode icmp`) using raw sockets on Linux/macOS and embedded WinDivert on Windows. It is a **transport tunnel**, not a VPN by itself: point any UDP application or VPN (Hysteria2, WireGuard, DNS, game traffic, …) at `fastcp` on the client, and the server forwards those datagrams to a local UDP target such as Hysteria2. A single server process can serve fake-TCP and ICMP clients at the same time (`fastcp server --mode both`), while each client process uses one transport (`--mode tcp` or `--mode icmp`).

It was written to remove the CPU and packet-rate bottlenecks of `udp2raw` while keeping the same fake-TCP transport model and adding a lightweight ICMP transport.

---

## Table of Contents

- [Why fastcp?](#why-fastcp)
- [Features](#features)
- [Platform Support](#platform-support)
- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [Server Setup](#server-setup)
- [Client Setup](#client-setup)
- [Client Configuration File](#client-configuration-file)
- [Running a VPN over fastcp (Hysteria2 Example)](#running-a-vpn-over-fastcp-hysteria2-example)
- [Performance](#performance)
- [Building from Source](#building-from-source)
- [Troubleshooting](#troubleshooting)
- [Security Notes](#security-notes)
- [Limitations](#limitations)
- [License](#license)

---

## Why fastcp?

`udp2raw --raw-mode faketcp` is reliable but CPU-bound on a single core, uses software AES-CBC + HMAC-SHA1 per packet, and degrades sharply when the outer packet exceeds roughly 1375 bytes. `fastcp` was designed from scratch around modern I/O and crypto:

| Path (same server link, TCP 8080) | Download | Upload |
|---|---|---|
| **fastcp**, 1400 B UDP payload (8 s sustained) | ~150 Mbps for first 2 s, then **~110–113 Mbps sustained** | ~58–69 Mbps |
| **fastcp**, 1400 B payload (short burst) | 150 → 150, 200 → 181 Mbps for ~2 s | 60 → 60 Mbps |
| **fastcp**, 1424 B payload | **~60–63 Mbps** (outer 1500 B collapses on the 1492 B path MTU) | ~0–60 Mbps |
| Hysteria2 over fastcp, 1400 B cap, PMTU enabled (`up: 50`, `down: 120–140`) | **~85–94 Mbps** | ~46–58 Mbps |
| `udp2raw` raw, 1200 B payload | 143 Mbps | ~80 Mbps |
| `udp2raw` raw, 1400 B payload | 83 Mbps | ~0 Mbps |
| Snell (KCP) inside `udp2raw` | 58.9 / 53.5 Mbps | 51.7 / 37.9 Mbps |
| Hysteria2 (QUIC) inside `udp2raw` | 53.5–56.8 Mbps | 53.3–71.6 Mbps |
| Snell direct (real TCP, no tunnel) | 337–340 Mbps | 51–82 Mbps |
| Hysteria2 direct (real UDP, no tunnel) | up to ~460 Mbps | line-limited |

- **≈2× faster sustained** than Hysteria2/Snell inside `udp2raw` on the same link (~110–113 vs ~55 Mbps), and ~3× on short bursts. Hysteria2 over fastcp improves from ~53–57 Mbps to **~85–94 Mbps**.
- **Server RSS ≈ 2.2–2.5 MB**, macOS client RSS ≈ 1.0–1.8 MB.
- **CPU:** at 150 Mbps download the server uses ≈0–4% of one core and the client ≈48–50%; at 60 Mbps upload the server uses 3–6% and the client 10–12%.
- **Path shaping:** the tested ISP/path allows a short ~150–200 Mbps burst on a fake-TCP flow, then limits sustained throughput to ~110–113 Mbps at the 1400 B payload size (~10k packets/s class). A TLS-record-looking payload did **not** raise this cap (112 vs 110 Mbps), so payload obfuscation alone does not bypass it; real-TCP direct Snell (337–340 Mbps) and real-UDP direct Hysteria2 (~460 Mbps) are not subject to the same fake-TCP shaping.
- **Packet-size cliff:** outer IPv4 packets of 1484 B (payload 1408) sustained ~113 Mbps, while 1492 B (payload 1416) and 1500 B (payload 1424) collapsed to ~62 Mbps. `fastcp` therefore caps UDP payloads at **1400 B** (outer 1476 B) for a safe margin under common PPPoE/1492 B path MTUs.

> The 337–340 Mbps figure is Snell over a normal TCP connection **without** `udp2raw`; it is only a baseline showing the line capacity. `fastcp` runs inside the fake-TCP transport and is compared with the fake-TCP rows.

---

## Features

- **Fake TCP transport** — IPv4 + TCP packet with realistic headers, TCP timestamps, sequence/ACK numbers, and a SYN/SYN-ACK/ACK handshake.
- **ICMP transport (opt-in, v0.3.0)** — IPv4 Echo Request (type 8) client→server / Echo Reply (type 0) server→client with a 2-way BLAKE3-keyed handshake, AES-256-GCM data, replay protection, NAT-safe echo id/seq handling, and no ACK packets. The server can run `--mode tcp`, `--mode icmp`, or `--mode both` (fake-TCP on `--port` plus ICMP simultaneously in one process); each client process selects `--mode tcp` or `--mode icmp`.
- **Modern cryptography** — **AES-256-GCM** per datagram using the `aes-gcm` crate (hardware AES-NI on x86_64; ARMv8 PMULL/AES enabled by `.cargo/config.toml` on aarch64), payload counters, AAD `fastcp-v1-data`.
- **Zero-RTT authentication handshake** — the SYN/SYN-ACK initial sequence numbers are keyed **BLAKE3** values derived from the pre-shared key and handshake timestamps, so invalid peers fail the handshake without an extra round trip.
- **Replay protection** — 1024-packet sliding anti-replay window per direction.
- **Batched, low-overhead I/O** — Linux `recvmmsg`/`sendmmsg` with AF_PACKET; macOS `/dev/bpf` multi-record reads; in-place encrypt/decrypt directly in RX/TX buffers (no per-packet copies or buffer zero-fills); ~2 MB memory footprint.
- **NAT-friendly** — handshake material excludes IP addresses; multiple clients per server; each session gets its own UDP socket to the target.
- **Keepalive & recovery** — keepalives every 2 s, client re-handshake after 45 s of silence, 60 s server session expiry. Since **v0.2.3** keepalives are **encrypted zero-length data packets** (76 B) instead of bare ACK-only packets, because some Windows firewall/WFP paths drop payload-less TCP ACKs (which caused idle Windows clients to hit the 45 s timeout).
- **Middlebox/DPI-tolerant framing** — data packets use `ACK` only (no `PSH`) and TCP window `64240`; cumulative ACKs are sent for received data. This avoids a flow stall that occurs with `PSH` + small window.
- **Client config file** — `fastcp.conf` next to the executable is loaded automatically in client mode; CLI flags override it.
- **Systemd-ready** — the server keeps the kernel from sending TCP RSTs (fake-TCP) or ICMP echo replies (ICMP mode) via iptables DROP rules.

---

## Platform Support

| Platform | Role | Raw I/O backend | Status |
|---|---|---|---|
| **Linux x86_64** | Server + Client (TCP + ICMP) | `AF_PACKET` (`SOCK_DGRAM`) RX, `IPPROTO_RAW` + `IP_HDRINCL` TX | Tested (benchmarked; ICMP tested in Linux container) |
| **macOS arm64** | Client + Server (TCP + ICMP) | `/dev/bpf*` RX (TCP and/or ICMP filter), `IPPROTO_TCP` / `IPPROTO_ICMP` raw TX | Tested (TCP benchmarked; ICMP client tested live against Linux server) |
| **Windows x86_64** | Client + Server (TCP + ICMP) | Embedded **WinDivert 2.2.2** (WFP driver + DLL, auto-extracted) + `GetAdaptersInfo`; built with **MSVC** (`x86_64-pc-windows-msvc`, static CRT) | Cross-compiled; runtime testing on Windows is welcome |

**Windows requirements:** nothing to install — the exe is built with **MSVC (`x86_64-pc-windows-msvc`) and a static CRT** (no VC++ redistributable, no `VCRUNTIME140.dll`/UCRT DLLs), and `WinDivert.dll` and `WinDivert64.sys` (signed, unmodified official 2.2.2 binaries) are embedded in `fastcp.exe`, extracted on first run to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`, and the driver is installed/loaded on demand by `WinDivertOpen()`. Run `fastcp.exe` **as Administrator** — the executable carries a `requireAdministrator` UAC manifest, so simply double-clicking it (or right-click → *Run as administrator*) prompts for elevation; no need to open an Administrator terminal first. No Npcap/WinPcap, SDK, or installer is needed. See [Client on Windows](#client-on-windows) and [Third-Party Notices](#third-party-notices).

---

## How It Works

### Tunnel model

```
   UDP application / VPN client
               │  UDP 127.0.0.1:18444
               ▼
        ┌─────────────┐   fake TCP (IPv4) over port 8080   ┌─────────────┐
        │ fastcp      │ ══════════════════════════════════► │ fastcp      │
        │ client      │ ◄══════════════════════════════════ │ server      │
        └─────────────┘                                     └─────────────┘
                                                                  │ UDP
                                                                  ▼ 127.0.0.1:8443
                                                           UDP service / VPN server
```

The client accepts UDP datagrams on `--local` (default `127.0.0.1:18444`), encrypts each datagram, and sends it to the server's fake-TCP port (default `8080`) as an IPv4/TCP packet. The server validates/decrypts it and forwards the original UDP payload to `--target` (default `127.0.0.1:8443`). Replies from the target are encrypted and sent back inside fake TCP packets to the client, which forwards them to the last local UDP peer.

Multiple clients are supported simultaneously. In fake-TCP mode the server identifies sessions by `(client IPv4, client fake-TCP source port)`. In ICMP mode each client process uses a random 64-bit `session_id` in the fastcp header; the server keys sessions by `(client IPv4, session_id)` and echoes the latest observed ICMP `id`/`seq` on replies so NAT/conntrack maps them back. `--mode both` keeps separate TCP and ICMP session tables in one event loop, each session still owning its own UDP socket to `--target`.

### Wire format

| Field | Size | Notes |
|---|---:|---|
| IPv4 header | 20 B | protocol 6 (TCP), incremental IP ID |
| TCP header | 32 B | Timestamps option (`NOP,NOP,TS`); **44 B** on SYN with MSS / SACK-permitted / window-scale options |
| Counter | 8 B | big-endian per-direction packet counter |
| Ciphertext + tag | N B + 16 B | AES-256-GCM ciphertext and authentication tag (AAD `fastcp-v1-data`), nonce = `0x00000000 || counter_be64` |
| **Max UDP payload** | **1400 B** | total IPv4 packet = 20 + 32 + 8 + 1400 + 16 = 1476 B (safe under 1492 B path MTU) |

Overhead is **76 bytes per packet** on the wire (IPv4 + TCP + counter + tag) for data packets up to 1400 B. Inner UDP datagrams larger than 1400 B are dropped (matching QUIC/Hysteria2 path-MTU discovery so the inner protocol converges to a safe packet size).

**ICMP mode** uses IPv4 protocol 1 with no L4 ports:

| Field | Size | Notes |
|---|---:|---|
| IPv4 header | 20 B | protocol 1 (ICMP), incremental IP ID |
| ICMP Echo header | 8 B | type 8 request (client→server) / type 0 reply (server→client), id/seq echoed by server, checksum computed on TX |
| fastcp ICMP header | 12 B | magic `0xC3`, flags/type, 2 reserved bytes (future logical port, zero), `session_id` (8 B) |
| Counter | 8 B | big-endian per-direction packet counter |
| Ciphertext + tag | N B + 16 B | AES-256-GCM ciphertext + tag (same AAD/counter nonce as TCP) |
| **Max UDP payload** | **1400 B** | total IPv4 packet = 20 + 8 + 12 + 8 + 1400 + 16 = **1464 B** (even smaller than fake-TCP's 1476 B) |

Handshake packets are 52 B (20 IP + 8 ICMP + 12 fastcp header + 12 handshake body), data/keepalive packets start at 64 B (encrypted zero-length keepalive). There are no ICMP ACK-only packets; data packets are sent as echo requests and reply echo requests carry the encrypted response.

### Handshake

```
client                                   server
  │──── SYN  (seq = ISN_c, ts_c) ──────────►│  verify ISN_c = BLAKE3_keyed(psk, "syn"   || ts_c, 0,      cport, sport)
  │◄─── SYN-ACK (seq = ISN_s, ts_s, ack) ──│  ISN_s = BLAKE3_keyed(psk, "synack" || ts_c, ts_s, cport, sport)
  │──── ACK  (seq = ISN_c + 1, ack = ISN_s + 1) ─►│  session established
```

- `psk = BLAKE3(secret)`.
- Handshake material includes both timestamps only (v2, since 0.1.2), **not IP addresses or ports** — so NAT works and NAT/CPE source-port rewriting no longer breaks ISNs or key derivation. The server still accepts legacy v0.1.x handshakes that bind ports.
- Session keys `c2s` and `s2c` are derived with keyed BLAKE3 from the same transcript (`"keys"` label).
- The client retransmits SYN every 300 ms (up to 20 attempts) and re-handshakes after 45 s without inbound traffic.

**ICMP handshake** is a 2-way authenticated exchange:

```
client                                         server
  │── Echo req type 8: flags=SYN, ts_c, token_c ──►│  token_c = keyed BLAKE3(psk, "fastcp-icmp-syn", ts_c, session_id)
  │◄─ Echo rep type 0: flags=SYN|ACK, ts_c,       │  verify token_c; pick ts_s; token_s = keyed BLAKE3(psk,
  │                    ts_s, token_s ──────────────│     "fastcp-icmp-synack", ts_c, ts_s, session_id)
  │  verify token_s; derive c2s/s2c from (psk, ts_c, ts_s, session_id)   │
  │── Echo req type 8: flags=ACK, encrypted data ─►│  session active after first valid decrypt
```

The ICMP handshake keys are domain-separated from the TCP scheme (`fastcp-icmp-v1` labels). The client chooses random `session_id` and `ts_c`, retries every 300 ms, and re-handshakes after 45 s of silence (preserving its fixed echo id/seq). The server replaces a session with the same `(client_ip, session_id)` on a fresh handshake and expires idle sessions after 60 s; encrypted zero-length keepalives are sent every 2 s in both directions to keep NAT mappings and detect dead links.

### Data path and TCP behaviour

- Data packets are sent with `ACK` only (no `PSH`) and window `64240`, seq advancing by TCP payload length, ACK equal to the next expected sequence number.
- After each received batch containing data, the client sends a cumulative ACK-only packet. Idle keepalives (2 s) are encrypted zero-length data packets (since v0.2.3); both peers silently ignore the empty plaintext without forwarding it to the target. Sequence numbers and ACK numbers advance normally so stateful middleboxes see a plausible TCP stream.
- **Kernel RST suppression is mandatory.** Because no userspace TCP socket owns the fake port, the OS kernel would answer incoming SYN/data packets with RST. Add an iptables rule:
  ```bash
  iptables -I INPUT -p tcp --dport 8080 -j DROP
  ```
  Raw packet capture happens before netfilter, so fastcp still receives the packets while the kernel silently drops them. On a Linux client, also block the fake source port:
  ```bash
  iptables -I INPUT -p tcp --sport 8080 -j DROP
  ```
- `fastcp` preserves **UDP semantics**: it does not retransmit lost datagrams; any reliability or congestion control is provided by the protocol you tunnel (or not at all for raw UDP).

**ICMP behaviour and kernel echo suppression:** ICMP has no ports; the server's `--port` only applies to fake-TCP. On Linux, raw `AF_PACKET` capture sees inbound echo requests before netfilter, so add a DROP rule for kernel echo requests; this stops the kernel from replying itself while the raw socket still receives the packets:

```bash
iptables -I INPUT -p icmp --icmp-type echo-request -j DROP
```

On Windows, WinDivert captures and drops matching inbound ICMP echo requests before the Windows ICMP stack sees them (the client RX filter is narrowed by the expected echo `id`/`seq` body). macOS uses a BPF filter for ICMP type 8 (server) or type 0 + expected body (client). ICMP packets carry no TCP-like ACKs; encrypted data and zero-length keepalives are both echo requests/replies.

### Platform backends

- **Linux** — RX: `AF_PACKET` `SOCK_DGRAM` bound to the interface, reading batches with `recvmmsg` (1 MiB socket buffer requested via `SO_RCVBUFFORCE` when `CAP_NET_ADMIN` permits, falling back to `SO_RCVBUF`; UDP sockets use the same helper). TX: `AF_INET` `SOCK_RAW` + `IPPROTO_RAW` + `IP_HDRINCL`, sending batches with `sendmmsg`.
- **macOS** — RX: `/dev/bpf*` in immediate mode with a kernel BPF filter for TCP ports and/or ICMP type 8 / type 0+body, multiple records per `read()`, handling macOS's 18-byte BPF record header (512 KiB BPF buffer). Data packets are decrypted in place in the receive buffer and encrypted in place in the transmit batch; `.cargo/config.toml` enables ARMv8 AES/PMULL for aarch64 builds. TX: `IPPROTO_TCP` and/or `IPPROTO_ICMP` raw sockets (opened only for the enabled mode(s)) with the kernel prepending the IPv4 header; batched packets are routed to the socket matching their IPv4 protocol byte.
- **Windows** — **embedded WinDivert 2.2.2**: `WinDivert.dll` and `WinDivert64.sys` are compiled into the executable with `include_bytes!` and extracted to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`; `WinDivertOpen()` loads the signed WFP driver on demand (Administrator required) and locates the `.sys` next to the DLL. RX runs in a background thread using batched `WinDivertRecvEx` (up to 64 packets per call) into a bounded queue (1024 packets / 1 MiB) backed by a reusable buffer pool and signals an event on each batch; the main loop waits on that event together with per-UDP-socket WSA events via `WaitForMultipleObjects`, so both tunnel RX and local UDP wake it immediately (no timer-tick polling delay; >63 concurrent sessions fall back to short polling). Inbound matching TCP packets and ICMP echo requests are dropped by WinDivert, so the Windows stack never sees them and no firewall rule is needed. TX uses batched `WinDivertSendEx` (up to 255 packets per call) with `WINDIVERT_ADDRESS.Outbound = 1`; WinDivert filters are OR-combined for `--mode both` and client ICMP filters match the fixed echo `Body` (`id<<16|seq`). Local IPv4 comes from `GetAdaptersInfo` (`iphlpapi.dll`, loaded dynamically); local UDP sockets get 1 MiB `SO_RCVBUF`/`SO_SNDBUF` via `setsockopt` (WS2_32); tunnel packets are encrypted/decrypted in place. No import library is needed at build time.

---

## Quick Start

1. Download a binary for your platform from the [Releases](https://github.com/tje3d/fastcp/releases) page:

   | Platform | Release asset |
   |---|---|
   | Linux x86_64 | `fastcp-v0.3.0-linux-x86_64.tar.gz` (or raw binary) |
   | macOS arm64 | `fastcp-v0.3.0-macos-arm64.tar.gz` (or raw binary) |
   | Windows x86_64 | `fastcp-v0.3.0-windows-x86_64.zip` (contains `fastcp.exe`, `fastcp.conf.example`, WinDivert license/notice) |

2. On the **server** (Linux VPS, root), run fastcp pointing at your local UDP service (for example Hysteria2 on `127.0.0.1:8443`).
3. On the **client**, put `fastcp.conf` next to the executable with the same secret and the server address, then run `fastcp client`.

See [Server Setup](#server-setup) and [Client Setup](#client-setup) for complete instructions.

---

## Server Setup

### Requirements

- Linux x86_64 (root privileges; raw sockets required).
- `iptables` available (or equivalent nftables rules).
- For `--mode tcp` or `--mode both`: a VPS firewall / security group that allows **TCP 8080** (or your chosen port) inbound. Even though fastcp does not `listen()` on a TCP socket, the packets must reach the network interface before the raw socket can capture them.
- For `--mode icmp` or `--mode both`: the provider must allow inbound **ICMP Echo Request** (type 8). ICMP has no ports; one ICMP endpoint per server process (no `--port` needed).

### 1. Install the binary

```bash
sudo install -m 0755 fastcp /usr/local/bin/fastcp
```

### 2. Allow the transport through the network firewall and suppress kernel replies

For fake-TCP, open **TCP 8080** in your cloud/provider firewall and add the local iptables rule that stops the kernel from sending RSTs. For ICMP, allow ICMP echo requests at the provider and drop inbound echo requests so the kernel does not reply itself (raw packet capture still sees them):

```bash
iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || \
  iptables -I INPUT -p tcp --dport 8080 -j DROP
iptables -C INPUT -p icmp --icmp-type echo-request -j DROP 2>/dev/null || \
  iptables -I INPUT -p icmp --icmp-type echo-request -j DROP
```

> Keep these rules in place at boot. The systemd unit below adds them automatically in `ExecStartPre`. Use only the rules for the mode(s) you enable; the ICMP rule is mandatory for `--mode icmp`/`--mode both`.

### 3. Run the server manually

For both fake-TCP and ICMP in one process (recommended when migrating from `udp2raw` ICMP + fastcp TCP):

```bash
fastcp server \
  --mode both \
  --dev eth0 \
  --key 'YOUR_LONG_RANDOM_SECRET' \
  --port 8080 \
  --target 127.0.0.1:8443
```

Expected output:

```
[fastcp server] <server-ip> (dev eth0) fake-tcp port 8080 + icmp -> target 127.0.0.1:8443
[fastcp server] NOTE: block kernel TCP RSTs for this port, e.g. iptables -I INPUT -p tcp --dport 8080 -j DROP
[fastcp server] NOTE: block kernel ICMP echo replies, e.g. iptables -I INPUT -p icmp --icmp-type echo-request -j DROP
```

Use `--mode tcp` (default) or `--mode icmp` alone if you only need one transport. The server runs in the foreground. Press `Ctrl+C` to stop it.

### 4. Run the server as a systemd service (recommended)

Create `/etc/systemd/system/fastcp.service`:

```ini
[Unit]
Description=fastcp fake-TCP + ICMP tunnel (TCP 8080 + ICMP -> UDP 127.0.0.1:8443)
After=network-online.target hysteria.service
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/bin/sh -c 'iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || iptables -I INPUT -p tcp --dport 8080 -j DROP; iptables -C INPUT -p icmp --icmp-type echo-request -j DROP 2>/dev/null || iptables -I INPUT -p icmp --icmp-type echo-request -j DROP'
ExecStart=/usr/local/bin/fastcp server --mode both --dev eth0 --port 8080 --target 127.0.0.1:8443 --key REPLACE_WITH_YOUR_SECRET
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

> Remove `hysteria.service` from `After=` if the UDP target is not Hysteria2. Replace `eth0`, the port, target, and secret as needed. If you only use one mode, set `--mode tcp` or `--mode icmp` and keep only that mode's `ExecStartPre` rule. The secret is visible to root in the unit file, which is normal for a system service; protect `/etc/systemd/system/fastcp.service` accordingly. If migrating from `udp2raw` ICMP, stop/disable the old `udp2raw` service before enabling `--mode both` so only one process owns ICMP handling.

Enable and start:

```bash
systemctl daemon-reload
systemctl enable --now fastcp.service
systemctl status fastcp.service --no-pager
journalctl -u fastcp.service -f
```

Verify:

```bash
# The process should be active and there should be no TCP listener on 8080 (raw fake-TCP)
systemctl is-active fastcp
ss -tlnp | grep ':8080 ' || echo "no TCP listener on 8080 (expected)"
iptables -S INPUT | grep -E -- '--dport 8080|--icmp-type echo-request'
```

### Server CLI reference

```
fastcp server [--mode tcp|icmp|both] --dev IFACE --key SECRET [--port 8080] [--target 127.0.0.1:8443] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--mode MODE` | `tcp` | `tcp` = fake-TCP on `--port`; `icmp` = ICMP echo transport only (no port); `both` = fake-TCP on `--port` and ICMP simultaneously in one process. |
| `--dev IFACE` | `auto` | Interface for raw RX/TX (`eth0`, `en5`), a local IPv4 address, or `auto` (Linux/macOS: interface routed to the server; server: default-route interface; Windows: first adapter with a default gateway). |
| `--key SECRET`, `-k` | *required* | Pre-shared secret (use a long random value). |
| `--port PORT` | `8080` | Fake-TCP destination port (TCP only; ignored in `icmp` mode). |
| `--target IP:PORT` | `127.0.0.1:8443` | Local UDP target to forward decrypted payloads to. |
| `--stats` | off | Print 2-second throughput statistics (including active TCP/ICMP session counts). |

---

## Client Setup

### Client CLI reference

```
fastcp client [--mode tcp|icmp] --dev IFACE --key SECRET --remote SERVER_IP[:PORT] [--local 127.0.0.1:18444] [--sport N] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--mode MODE` | `tcp` | `tcp` = fake-TCP transport; `icmp` = ICMP echo transport. One client process uses exactly one mode (`both` is rejected on the client). |
| `--dev IFACE` | `auto` | Interface (Linux/macOS), local IPv4 address, or `auto` (default: interface routed to the server). On Windows: `auto`, an adapter description/name substring (e.g. `Wi-Fi`, `Realtek`), or a local IPv4 address. |
| `--key SECRET`, `-k` | *required* (or `fastcp.conf`) | Must match the server key. |
| `--remote ADDR` | *required* (or `fastcp.conf`) | Server address. For `tcp`: `IPV4:PORT`. For `icmp`: `IPV4` (or `IPV4:PORT`, port ignored with a note; ICMP has no ports). |
| `--local IP:PORT` | `127.0.0.1:18444` | Local UDP address fastcp listens on for applications. |
| `--sport N` | random | Fixed fake-TCP source port (`20000–60000` if omitted; ignored in `icmp` mode). |
| `--stats` | off | Print 2-second throughput statistics. |

`FASTCP_DEBUG=1` enables verbose packet debug output on the client.

### Client Configuration File

In **client mode only**, if a file named **`fastcp.conf`** exists in the same folder as the `fastcp` / `fastcp.exe` executable, it is loaded automatically before command-line flags. **CLI flags override values from the file.** With a complete `fastcp.conf`, the client needs no arguments at all:

```bash
fastcp client
```

Example `fastcp.conf` (also shipped as `fastcp.conf.example`):

```ini
# Place next to fastcp / fastcp.exe
key = change-me-to-a-strong-secret
mode = tcp              # tcp (default) or icmp; server must run matching --mode (or --mode both)
remote = 203.0.113.10:8080
# For ICMP mode: mode = icmp and remote = 203.0.113.10 (IPv4:port is accepted, port ignored)
dev = auto              # Linux/macOS: auto / interface / local IPv4; Windows: auto / adapter substring / local IPv4
local = 127.0.0.1:18444
sport = 24680           # fake-TCP source port (ignored in icmp mode)
stats = true
```

- Syntax: `name = value` per line (a single `:` is also accepted); `#` and `;` start comments; blank lines are ignored; values may be wrapped in single or double quotes; a UTF-8 BOM is tolerated.
- Supported keys and aliases:

  | Key | Aliases | Value |
  |---|---|---|
  | `key` | `psk`, `secret` | Pre-shared secret (same as server `--key`). |
  | `mode` | `transport`, `proto` | `tcp` (default) or `icmp`; `both` is not supported on clients. |
  | `dev` | `device`, `iface` | Optional, default `auto`. Linux/macOS: `auto` (interface routed to the server), interface name (`en5`/`eth0`), or local IPv4 address. Windows: `auto`, adapter description/name substring, or a local IPv4 address. |
  | `remote` | `server` | Server address: `IPV4:PORT` for `tcp`, or `IPV4` (also `IPV4:PORT`, port ignored) for `icmp`. |
  | `local` | `listen` | Local UDP listen address, default `127.0.0.1:18444`. |
  | `sport` | — | Optional fixed fake-TCP source port. |
  | `stats` | — | `1/true/yes/on` or `0/false/no/off`. |

- Unknown keys or invalid values print an error with the line number and exit with status 2. If the file is absent, the client behaves exactly as before and requires the corresponding CLI flags.

### Client on Windows

> **Windows backend (v0.2.0+):** embedded WinDivert 2.2.2 — **no Npcap/WinPcap or separate installer is required**. Since v0.2.1 the exe embeds a `requireAdministrator` manifest (UAC prompt on launch) and, when double-clicked with `fastcp.conf` beside it, starts directly in client mode. The signed `WinDivert.dll` and `WinDivert64.sys` are built into `fastcp.exe` and extracted on first run to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\` (with the LGPL license file). `WinDivertOpen()` installs/loads the driver automatically. **Administrator is required**; until v0.2.0 Windows support used Npcap, which is no longer used.

1. Download `fastcp-v0.3.0-windows-x86_64.zip` from [Releases](https://github.com/tje3d/fastcp/releases/latest) and extract it. You get:
   - `fastcp.exe` (embedded WinDivert 2.2.2, x64)
   - `fastcp.conf.example`
   - `LICENSE`, `LICENSE-WinDivert.txt`, `NOTICE-WinDivert.md`
2. Copy `fastcp.conf.example` to **`fastcp.conf` in the same folder as `fastcp.exe`** and edit it:

   ```ini
   key = YOUR_SECRET_FROM_THE_SERVER
   remote = YOUR_SERVER_IP:8080
   dev = auto
   local = 127.0.0.1:8443
   sport = 24680
   stats = true
   ```

   `dev` can be:
   - `auto` (or empty) — picks the first non-loopback IPv4 adapter that has a default gateway;
   - a substring of the adapter description or internal adapter name, e.g. `Wi-Fi`, `Ethernet`, `Realtek`, `Intel`;
   - an explicit local IPv4 address, e.g. `192.168.1.50` — this is the most deterministic choice on multi-homed machines (VPNs, Hyper-V/WSL virtual adapters, etc.).

   If the value cannot be found or is ambiguous, fastcp prints the available IPv4 adapters (`description [ip] adapter_name`) so you can copy the right one.

3. Run it (no separate "open PowerShell as Administrator" step needed: the exe requests UAC elevation via its manifest):
   - **Easiest:** double-click `fastcp.exe`. Because `fastcp.conf` is beside it, the exe asks for Administrator (UAC) and starts in **client mode** using that config.
   - Or right-click `fastcp.exe` → **Run as administrator** (same effect; any mode).
   - Or from any terminal / PowerShell:

   ```powershell
   .\fastcp.exe client
   ```

   Or pass flags explicitly (they override `fastcp.conf`):

   ```powershell
   .\fastcp.exe client --dev auto --key "YOUR_SECRET" --remote 203.0.113.10:8080 --local 127.0.0.1:8443 --stats
   ```

   The same binary also runs the server on Windows:

   ```powershell
   .\fastcp.exe server --dev auto --key "YOUR_SECRET" --port 8080 --target 127.0.0.1:8443 --stats
   ```

4. **No firewall rule or Npcap is needed.** WinDivert intercepts and drops matching inbound fake-TCP packets and (in ICMP mode) matching ICMP echo requests before the Windows stack, so Windows never answers with RSTs or its own echo replies. Windows Firewall/edge filtering must still allow the chosen port/ICMP through the network path (the packets are injected at the network layer). ICMP mode uses `--mode icmp` on both sides or server `--mode both`; `remote` may be just the server IPv4 (or IPv4:port with the port ignored).

> **Status note:** the Windows backend is cross-compiled with **MSVC (`x86_64-pc-windows-msvc`, static CRT)** using `cargo-xwin` + `clang-cl`/`llvm-lib`/`llvm-windres` + `lld-link` (see [Cross-compile for Windows x86_64 with MSVC](#cross-compile-for-windows-x86_64-with-msvc-from-macoslinux)). The resulting PE imports only `KERNEL32.dll`, `WS2_32.dll`, `bcryptprimitives.dll`, `ntdll.dll` and `api-ms-win-core-synch-l1-2-0.dll` (no `VCRUNTIME140.dll`, no UCRT `api-ms-win-crt-*`, no `wpcap.dll`). It has not yet been runtime-tested on a physical Windows machine in the development environment. **v0.2.3** makes idle keepalives encrypted zero-length data packets (not bare ACK-only), addressing the Windows-only `no inbound traffic for 45s, re-handshaking` idle disconnects reported on v0.2.x. **v0.2.4** makes the Windows wait event-driven (`WaitForMultipleObjects` on the WinDivert RX event plus WSA events for local UDP sockets), removing the ~10 ms latency penalty caused by 2 ms `WSAPoll` timeouts being quantized to the default ~15.6 ms Windows timer tick. **v0.2.5** enables ARMv8 crypto on macOS arm64, encrypts/decrypts in place without per-packet copies, pools the WinDivert RX queue, and tunes socket/BPF/WinDivert buffers for lower worst-case latency. **v0.2.6** makes `dev = auto` (the default when `dev`/`--dev` is omitted) work on Linux and macOS too: clients auto-select the interface routed to the server, servers use the default-route interface, and interface names or local IPv4 addresses remain supported. WinDivert (2.2.2) itself is a mature, signed WFP driver, but if something does not work, run with `FASTCP_DEBUG=1` (`$env:FASTCP_DEBUG=1`) and open an issue with the output. `FASTCP_DEBUG=1` prints the extraction directory, filters, and WinDivert errors. On first run the driver service `WinDivert` is installed automatically; to remove it: `sc.exe stop WinDivert` then `sc.exe delete WinDivert` (or delete the extracted files and reboot).

### Client on macOS

```bash
# find your active interface (e.g. en0, en5)
route get default | awk '/interface:/{print $2}'

sudo ./fastcp client \
  --dev auto \
  --key 'YOUR_SECRET_FROM_THE_SERVER' \
  --remote 203.0.113.10:8080 \
  --local 127.0.0.1:18444 \
  --stats
```

Or put the values into `fastcp.conf` next to the binary (`dev = auto`, or omit `dev`) and run:

```bash
sudo ./fastcp client
```

`sudo` (root) is required to open `/dev/bpf*` and raw sockets. The bundled binary is for Apple Silicon (`arm64`).

### Client on Linux

```bash
ip route get 203.0.113.10   # shows the outgoing interface, e.g. eth0 / wlan0

sudo iptables -C INPUT -p tcp --sport 8080 -j DROP 2>/dev/null || \
  sudo iptables -I INPUT -p tcp --sport 8080 -j DROP

sudo ./fastcp client \
  --dev eth0 \
  --key 'YOUR_SECRET_FROM_THE_SERVER' \
  --remote 203.0.113.10:8080 \
  --local 127.0.0.1:18444 \
  --stats
```

Or use `fastcp.conf` next to the binary (`dev = auto`, or omit `dev`) and run `sudo ./fastcp client`. Root/CAP_NET_RAW is required.

---

## Running a VPN over fastcp (Hysteria2 Example)

`fastcp` is transport-only. A typical deployment tunnels **Hysteria2** through it:

```
Clash / mihomo / Hysteria2 client ──UDP 127.0.0.1:8443──► fastcp client
        ──fake TCP (TCP 8080)──► fastcp server ──UDP 127.0.0.1:8443──► Hysteria2 server
```

### 1. Hysteria2 server

Configure Hysteria2 to listen on loopback UDP, e.g. `/etc/hysteria/config.yaml`:

```yaml
listen: 127.0.0.1:8443
tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key
obfs:
  type: salamander
  salamander:
    password: "YOUR_OBFS_PASSWORD"
auth:
  type: password
  password: "YOUR_HYSTERIA_PASSWORD"
```

### 2. fastcp server

```bash
fastcp server --mode both --dev eth0 --key 'FASTCP_SECRET' --port 8080 --target 127.0.0.1:8443
```

Use `--mode both` to accept both fake-TCP and ICMP clients from this one process, or set `--mode tcp` / `--mode icmp` for a single transport (or use the systemd unit from [Server Setup](#server-setup)).

### 3. fastcp client

`fastcp.conf` next to the client binary:

```ini
key = FASTCP_SECRET
mode = tcp              # or: mode = icmp, remote = 203.0.113.10 (no port)
remote = 203.0.113.10:8080
dev = auto              # Linux/macOS: auto / interface / IPv4; Windows: auto / adapter substring / IPv4
local = 127.0.0.1:8443  # Hysteria2 client will connect here
stats = true
```

Run `fastcp client` as Administrator (Windows) or with `sudo` (macOS/Linux). For an ICMP client, change `mode = icmp` and set `remote = 203.0.113.10` (an `:port` suffix is accepted and ignored).

### 4. Hysteria2 client (mihomo / Clash Meta)

Point the Hysteria2 client at the local fastcp UDP port (`127.0.0.1:8443`):

```yaml
proxies:
  - name: hy2-via-fastcp
    type: hysteria2
    server: 127.0.0.1
    port: 8443
    password: "YOUR_HYSTERIA_PASSWORD"
    sni: your.hysteria.sni.example
    skip-cert-verify: true
    obfs: salamander
    obfs-password: "YOUR_OBFS_PASSWORD"
```

> **Bandwidth settings:** mihomo requires integer values, not strings (`"50 Mbps"` fails to dial). For the tested link use `up: 50`, `down: 120`–`140`; this gave **~85–94 Mbps** download and ~46–58 Mbps upload (line upload ceiling). Without `up`/`down` (BBR) it is a little slower (~51–85 Mbps and more variable). Do not set aggressive values far above the tunnel capacity (~110–113 Mbps sustained raw); that only adds loss.
>
> **MTU / packet size:** keep Hysteria2's QUIC path-MTU discovery enabled (default) and let fastcp's 1400 B cap steer QUIC packet sizes; this measured ~85–94 Mbps. Setting `quic.disablePathMTUDiscovery: true` on the Hysteria2 server also works stably (~80–85 Mbps) but uses smaller QUIC packets and is slightly slower here. Do **not** raise fastcp's payload limit to 1424 B / 1500 B outer on PPPoE/1492-MTU links: throughput collapses to ~60 Mbps.

Other UDP VPNs work the same way: point their client-side server address at fastcp's `--local` UDP port and their server-side listen address at fastcp's `--target`.

---

## Performance

### Test setup

- Server: Linux x86_64 VPS, 2 vCPU, connected over TCP 8080 (fake TCP).
- Client: macOS arm64 over Wi-Fi; idle transport RTT measured **avg 53.8 ms** (min 52.5, max 60.5) at the UDP level.
- Paced UDP benchmark; download and upload measured separately.

### Current build (1400 B payload cap)

| Metric | Result |
|---|---|
| Sustained download, 1400 B payload, 150 Mbps offered for 8 s | ~150 Mbps for first 2 s, then **~110–113 Mbps** (per-second: 150, 150, 129, 111, 111, 110, 112, 112) |
| Sustained download, 1408 B payload (1484 B outer) | **~113–114 Mbps** |
| Sustained download, 1416 B payload (1492 B outer) | **~62 Mbps** (MTU cliff) |
| Sustained download, 1424 B payload (1500 B outer) | **~63 Mbps** |
| Upload, 1200 B payload, 80 Mbps offered for 5 s | ~58 Mbps (~36.7 MB received; line upload ceiling 60–80 Mbps depending on time) |
| **Hysteria2 over fastcp**, PMTU enabled, `up: 50`, `down: 120–140` | **~85–94 Mbps** down (50 MB: 4.27–4.73 s), ~46–58 Mbps up |
| Hysteria2 over fastcp, PMTU disabled (`disablePathMTUDiscovery: true`) | ~79–85 Mbps down |
| Hysteria2 over fastcp, old 1424 B cap + PMTU enabled | ~51–58 Mbps (outer 1493–1500 B packets hit the MTU cliff) |
| Server RSS | ~2.2–2.5 MB (idle → active) |
| Client RSS | ~1.0–1.8 MB |
| Server CPU | ~0–4% at 110–150 Mbps down; 3–6% at 60 Mbps up |
| Client CPU | ~48–50% at 150 Mbps down; 10–12% at 60 Mbps up |
| Binary size | Linux ~501 KB (513 KB with current changes) · macOS ~433 KB · Windows ~663 KB (MSVC static CRT + embedded WinDivert DLL+SYS ≈ 138 KB) |

> The measured table above is from the v0.2.4 benchmark run; v0.2.5 changes crypto placement/buffering and has not been re-benchmarked yet.

### Sustained path shaping (observed)

The tested path gives a fake-TCP flow a short burst (~150–200 Mbps for ~2 s at 1400–1408 B payload), then settles to **~110–113 Mbps** sustained. Larger outer packets (≥1492 B) fall off a cliff (~62 Mbps). A lab experiment that replaced the download payload with TLS-application-data-style records (`17 03 03 ...`) produced the same sustained 112 Mbps, and a pattern payload produced 110 Mbps, so this shaping is not simple payload-signature filtering; obfuscating the payload alone does not remove it. Real TCP (Snell direct, 337–340 Mbps) and real UDP (Hysteria2 direct, up to ~460 Mbps) are not subject to this fake-TCP shaping.

**Multi-flow test:** two concurrent fastcp flows from the same client (after fixing NAT source-port rewriting with the port-independent v2 handshake) each received ~83 Mbps for the first 2 s and then ~54 Mbps each — **~107 Mbps total sustained**, essentially identical to the single-flow ~110–113 Mbps ceiling. The shaping on this path is aggregate (shared across concurrent flows), so adding flows does not increase throughput; it only adds reordering/CPU overhead. Upload remains limited by the line's ~60–80 Mbps upload capacity.

### Why udp2raw was the bottleneck

1. **Single-core CPU saturation** — on the same server, `udp2raw` consumed 99–110% of one core during raw downloads and the Mac client hit ~116% CPU during uploads: per-packet raw sockets, software AES-CBC + HMAC-SHA1, extra copies, and limited batching.
2. **Packet-size cliff** — raw `udp2raw` at 1400 B payload exceeded the safe size on the tested path and collapsed from 143 Mbps (1200 B) to 83 Mbps down and ~0 Mbps up. `fastcp` now caps UDP payloads at 1400 B (outer 1476 B), staying safely below the ~1484–1492 B cliff.
3. **Tunnel-in-tunnel overhead** — Snell/KCP and Hysteria2/QUIC add their own ACK, retransmit, and congestion-control reactions on top of fake-TCP drops, capping them around 55–60 Mbps inside `udp2raw`; inside `fastcp` with the safe 1400 B cap, Hysteria2 reaches **~85–94 Mbps**.

`fastcp` removes bottlenecks (1) and (2) with batched syscalls (`recvmmsg`/`sendmmsg` on Linux, BPF multi-record reads on macOS, batched WinDivert `RecvEx`/`SendEx` on Windows), AES-256-GCM using hardware acceleration, keyed-BLAKE3 authentication without extra packets, compact session state, and MTU-safe packet sizing. The remaining ~110–113 Mbps sustained ceiling is the path's fake-TCP shaping on that link, not CPU or fastcp crypto.

---

## Building from Source

### Prerequisites

- Rust toolchain 1.77+ (tested with Rust 1.101).
- Linux/macOS host; Cargo.

### Native build (current platform)

```bash
cargo build --release
cargo test --release
```

Output: `target/release/fastcp`.

### Cross-compile for Linux x86_64 (from macOS)

The helper `zigcc-linux.sh` wraps Zig's C compiler as the linker:

```bash
chmod +x zigcc-linux.sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/zigcc-linux.sh" \
  cargo build --release --target x86_64-unknown-linux-gnu
```

Output: `target/x86_64-unknown-linux-gnu/release/fastcp`.

### Cross-compile for Windows x86_64 with MSVC (from macOS/Linux)

The official Windows release is built with the **MSVC** toolchain (`x86_64-pc-windows-msvc`) and a **static CRT**, the same recipe used for our other Windows Rust apps (`udp2gui`, `dazi`). No MinGW-w64 runtime, no VC++ redistributable and no Npcap are needed on the target machine.

```bash
./scripts/build-windows.sh
```

The script installs `cargo-xwin` and the `x86_64-pc-windows-msvc` target if missing, then runs `cargo xwin build --release --locked --target x86_64-pc-windows-msvc` with `RUSTFLAGS="-C target-feature=+crt-static -C link-arg=/ignore:4099"` and packages `dist/fastcp-v0.3.0-windows-x86_64.exe` + `.zip`.

Requirements:
- `rustup` + `cargo-xwin` (the script installs `cargo-xwin` if missing).
- LLVM tools: `clang-cl`, `llvm-lib`, `llvm-windres` (`lld-link` is optional; falls back to the Rust toolchain's `rust-lld`). On macOS: `brew install llvm` (tested with `llvm@22`, discovered automatically under `/opt/homebrew/opt/llvm@*/bin`); on Debian/Ubuntu: `apt install clang llvm`.
- `build.rs` compiles `windows/fastcp.rc` + `windows/fastcp.exe.manifest` with `llvm-windres --target=pe-x86-64` into a COFF resource object and links it into the exe, which gives the `requireAdministrator` UAC manifest. (`WINDRES` overrides the resource compiler; GNU builds use `x86_64-w64-mingw32-windres`.)

Output: `target/x86_64-pc-windows-msvc/release/fastcp.exe` (also packaged into `dist/`).

> **Verified PE properties of the MSVC build:** linker version 14.0, subsystem 6.0, `.rsrc` section containing the `requireAdministrator` manifest, embedded WinDivert 2.2.2 binaries, and imports limited to `KERNEL32.dll`, `WS2_32.dll`, `bcryptprimitives.dll`, `ntdll.dll`, `api-ms-win-core-synch-l1-2-0.dll` (static CRT: no `VCRUNTIME140.dll`, no `api-ms-win-crt-*`, no `wpcap.dll`).

<details>
<summary>Alternative: MinGW-w64 (x86_64-pc-windows-gnu) — not used for official releases</summary>

```bash
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --release --target x86_64-pc-windows-gnu
```

Output: `target/x86_64-pc-windows-gnu/release/fastcp.exe`.
`build.rs` uses `x86_64-w64-mingw32-windres` (or `$WINDRES`) for the resource object. GNU builds depend on UCRT runtime DLLs (`api-ms-win-crt-*`) and are kept only as a fallback.

</details>

### Release artifacts

Version `v0.3.0` artifacts attached to the GitHub Release:

| Asset | Contents |
|---|---|
| `fastcp-v0.3.0-linux-x86_64` / `.tar.gz` | Linux binary (+ `fastcp.conf.example`, docs) |
| `fastcp-v0.3.0-macos-arm64` / `.tar.gz` | macOS arm64 binary (+ docs) |
| `fastcp-v0.3.0-windows-x86_64.exe` / `.zip` | MSVC static-CRT Windows binary (`fastcp.exe` with embedded WinDivert 2.2.2 + `fastcp.conf.example` + licenses/notices) |
| `SHA256SUMS` | SHA-256 checksums for all assets |

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Client prints `no IPv4 address on <dev>` / `no IPv4 adapter matches` / `could not auto-detect` | Wrong interface/adapter selector. Leave `dev = auto` (default) to pick the interface routed to the server; otherwise use an explicit interface (`en5`/`eth0`), a local IPv4 address, or on Windows an adapter description substring (`Wi-Fi`, `Ethernet`, `Realtek`). |
| Nothing works, no handshake | Server firewall/security group must allow **TCP `<port>`** (e.g. 8080) for fake-TCP, or **ICMP Echo Request** for `--mode icmp`/`--mode both`. Check the matching iptables DROP rules exist on the server; without the TCP rule the kernel sends RSTs, without the ICMP rule the kernel replies itself. Confirm the client `--mode` matches the server (`tcp`/`icmp`, or server `both`). |
| ICMP mode: handshake succeeds/works locally but no reply over the Internet, or ping does not reach server | Provider/firewall must allow inbound ICMP Echo Request (type 8). Also make sure you are not still running `udp2raw` ICMP on the same IP with conflicting drop rules, and that only `fastcp server --mode icmp|both` owns ICMP handling. On Linux the INPUT rule `iptables -I INPUT -p icmp --icmp-type echo-request -j DROP` is required so the kernel does not answer instead of fastcp (AF_PACKET still captures the request). |
| ICMP mode: Linux client sees extra ICMP replies | The local kernel may also reply to echo requests generated by the client if it loops back (e.g. local testing); fastcp rejects non-matching/corrupt replies cryptographically. On a real remote server the server-side DROP rule prevents kernel replies. |
| Handshake works then stalls after ~128 KiB | Make sure you are running a current build (data packets ACK-only, window 64240, cumulative ACKs). The old PSH + small-window framing triggers a middlebox stall on some paths. |
| Server doesn't see any packets | Wrong interface/adapter (`--dev`), missing raw-capture permission (`sudo`/Administrator), or on Windows a WinDivert load failure. Check `FASTCP_DEBUG=1` on the client and `journalctl -u fastcp -f` on the server. |
| Low throughput inside Hysteria2 | Keep inner UDP packets ≤ 1400 B (QUIC/Hysteria2 PMTU enabled handles this when fastcp's cap is 1400 B). In mihomo use integer `up: 50`, `down: 120`–`140` (not `"50 Mbps"` strings and not hundreds of Mbps); do not disable PMTU unless needed. |
| Throughput collapses to ~60 Mbps with large packets | Outer IPv4 packets near 1500 B exceed a 1492 B path MTU. Use the current build (1400 B payload cap → 1476 B outer); do not raise the payload cap to 1424 B. |
| Hysteria2 dials time out with `up`/`down` set | mihomo expects integer Mbps values (`up: 50`, `down: 120`), not strings such as `"50 Mbps"`. |
| Two clients behind the same NAT confuse sessions | Give each client a different `--sport` (or fixed `sport` in `fastcp.conf`). |
| Windows client disconnects after ~45 s idle: `no inbound traffic for 45s, re-handshaking` | Fixed in **v0.2.3** on both client and server: keepalives are now encrypted zero-length data packets (not bare ACK-only packets, which some Windows firewall/WFP paths drop). Update the server too, since the server sends keepalives. If it still happens, run with `FASTCP_DEBUG=1`: `raw rx 1 packets` every ~2 s means keepalives arrive; no `raw rx` means Windows security software or the network path is dropping the inbound packets. |
| Windows: `WinDivertOpen ... Administrator privileges required (error 5)` | Run `fastcp.exe` from an Administrator terminal. |
| Windows: `cannot create WinDivert directory` / `cannot load embedded WinDivert.dll` | `%LOCALAPPDATA%` is not writable (locked-down profile/AV). Check permissions/antivirus; the files are extracted to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`. |
| Windows: `ERROR_DRIVER_BLOCKED (1275)` / `invalid digital signature (577)` / `BFE disabled (1753)` | Blocked by security software/VM policy, driver signature enforcement, or the Base Filtering Engine service is disabled — enable BFE or allow the signed WinDivert driver. |
| Windows: `adapter ... is ambiguous` | Use an explicit local IPv4 address (e.g. `dev = 192.168.1.50`) or a more specific adapter description from the printed list. |
| Linux server: kernel sends RST / connection reset | Add the iptables DROP rule above; keep it in `ExecStartPre` of the systemd unit. |

---

## Security Notes

- **Pre-shared key model:** all security derives from the shared `--key`. Use a long random secret (e.g. `openssl rand -hex 24`). Whoever knows the key can use the tunnel; there is no per-user authentication or accounting.
- **Cryptography:** AES-256-GCM provides confidentiality and integrity per datagram; counters prevent replay (1024-packet window) and are paired with BLAKE3 keyed ISNs for peer authentication. There is **no forward secrecy** (static PSK) — rotate the key if it leaks. ICMP mode uses the same AES-256-GCM data protection and a 2-way BLAKE3-keyed challenge handshake with domain-separated labels (`fastcp-icmp-*`); ICMP has no TCP-like ACK packets.
- **Handshake material** excludes IPs and (since v0.1.2, handshake v2) **ports**, so cookies/ISNs and session keys are bound only to the PSK and handshake timestamps. This supports NAT and upstream source-port rewriting; servers still accept legacy v1 (port-bound) clients for backward compatibility, so upgrade all clients to v0.2.0 to get port-independent handshakes. The ICMP handshake binds only `(ts_c, ts_s, session_id)` and the PSK (no IP/id/seq), so NAT rewrites of ICMP id/seq do not break it; the server echoes observed id/seq for reply routing.
- **ICMP visibility:** ICMP headers (type/code/id/seq) and packet sizes are visible to the network just like TCP headers; ICMP is not stealthier than fake-TCP. Use payload-level obfuscation (e.g. Hysteria2 Salamander) if DPI resistance is needed, and keep the kernel from generating its own echo replies on the server.
- **Privileges:** raw packet I/O requires root/Administrator. Run fastcp on a dedicated host/VM or under a dedicated service account with only the needed capabilities where possible. Do not run untrusted code on a machine whose fastcp key or `/etc/systemd/system/fastcp.service` is readable.
- **Traffic analysis:** fake TCP makes the flow look like TCP to simple filters, but it is not a guarantee of stealth against deep packet inspection. Use obfuscation at the tunneled protocol layer (e.g. Hysteria2 salamander) if needed.
- **No reliability or congestion control:** fastcp forwards UDP datagrams without retransmission, duplication, or FEC; any loss on the outer path passes through to the inner flow, so use a reliable inner protocol (QUIC/Hysteria2/TCP) or tolerate loss. Under overload, kernel socket buffers still drop; the Linux build requests 1 MiB socket buffers with `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (root/CAP_NET_ADMIN) so they are not silently clamped to small `net.core.rmem_max`/`wmem_max` defaults.

---

## Limitations

- IPv4 only; no IPv6 transport or inner-payload parsing (inner UDP payloads are treated as opaque bytes).
- Inner UDP datagrams larger than **1400 B** are dropped on purpose to keep outer IPv4 packets ≤ 1476 B; configure inner protocols (e.g. Hysteria2 QUIC) to stay within that size.
- One UDP target per server instance (`--target`), one fake-TCP port per server process, and one ICMP transport per server process. ICMP has no L4 ports / logical port parameter yet (the 2 reserved header bytes are kept zero for a future optional logical-port/ACL extension); server `--port` applies only to fake-TCP. Each client process uses one mode (`tcp` or `icmp`), not both simultaneously.
- Linux server requires iptables/nftables rules to suppress kernel RSTs (fake-TCP) and kernel echo replies (ICMP mode); Windows requires Administrator (embedded WinDivert drops matching TCP packets and ICMP echo requests automatically; no Npcap); macOS requires root (`/dev/bpf*`).
- Payload obfuscation is not implemented: experiments showed TLS-record-looking payloads did not change the path's sustained fake-TCP shaping (~110–113 Mbps). Hysteria2's Salamander obfuscation inside the tunnel is unaffected by this limit.
- Windows backend (embedded WinDivert 2.2.2, MSVC static CRT since v0.2.2) is cross-compiled and not yet runtime-tested on a Windows host in the development environment.
- No forward secrecy, per-client keys, or traffic shaping/QoS.
- `fastcp` is a transport tunnel, not a full VPN; pair it with Hysteria2/WireGuard/etc. for encryption, authentication, and routing policy.

---

## License

MIT — see [LICENSE](LICENSE).

Copyright (c) 2027 Moein Porkamel

### Third-Party Notices

- **WinDivert 2.2.2** (`WinDivert.dll`, `WinDivert64.sys`) — Copyright (c) Basil; dual-licensed under **LGPLv3 / GPLv2**. Unmodified official x64 binaries are stored in [`third_party/windivert/`](third_party/windivert/) (see `NOTICE.md`, `LICENSE`, `SHA256SUMS`), embedded into `fastcp.exe`, and extracted alongside the LGPL license to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`. Source code: <https://github.com/basil00/WinDivert>.
- No Npcap/WinPcap code or binaries are included or required as of v0.2.0.
