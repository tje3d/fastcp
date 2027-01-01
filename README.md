# fastcp

**A high-performance UDP-over-fake-TCP tunnel in Rust — a drop-in, much faster alternative to `udp2raw --raw-mode faketcp`.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.77%2B-orange.svg)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-informational)
[![Release](https://img.shields.io/github/v/release/tje3d/fastcp)](https://github.com/tje3d/fastcp/releases)

`fastcp` carries UDP datagrams inside IPv4 **fake TCP** packets (raw sockets on Linux/macOS, Npcap on Windows). It is a **transport tunnel**, not a VPN by itself: point any UDP application or VPN (Hysteria2, WireGuard, DNS, game traffic, …) at `fastcp` on the client, and the server forwards those datagrams to a local UDP target such as Hysteria2.

It was written to remove the CPU and packet-rate bottlenecks of `udp2raw` while keeping the same fake-TCP transport model.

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
| **fastcp**, 1200 B UDP payload | 148 Mbps @ 150 offered · **~155–159 Mbps ceiling** | 40 → 40, 60 → 60 · **~69 Mbps ceiling** |
| **fastcp**, 1400 B UDP payload | 150 → 150, 200 → 181 Mbps · **~181–185 Mbps ceiling** | 60 → 60 · **~69 Mbps ceiling** |
| `udp2raw` raw, 1200 B payload | 143 Mbps | ~80 Mbps |
| `udp2raw` raw, 1400 B payload | 83 Mbps | ~0 Mbps |
| Snell (KCP) inside `udp2raw` | 58.9 / 53.5 Mbps | 51.7 / 37.9 Mbps |
| Hysteria2 (QUIC) inside `udp2raw` | 53.5–56.8 Mbps | 53.3–71.6 Mbps |
| Snell direct (real TCP, no tunnel) | 337–340 Mbps | 51–82 Mbps |

- **≈3× faster** than Hysteria2/Snell running inside `udp2raw` on the same link.
- **Server RSS ≈ 2.2–2.5 MB**, macOS client RSS ≈ 1.0–1.8 MB.
- **CPU:** at 150 Mbps download the server uses ≈0–4% of one core and the client ≈48–50%; at 60 Mbps upload the server uses 3–6% and the client 10–12%.
- The remaining ~160–185 Mbps downlink ceiling is the path/fake-TCP limit of that test link, not CPU.

> The 337–340 Mbps figure is Snell over a normal TCP connection **without** `udp2raw`; it is only a baseline showing the line capacity. `fastcp` runs inside the fake-TCP transport and is compared with the fake-TCP rows.

---

## Features

- **Fake TCP transport** — IPv4 + TCP packet with realistic headers, TCP timestamps, sequence/ACK numbers, and a SYN/SYN-ACK/ACK handshake.
- **Modern cryptography** — **AES-256-GCM** per datagram using the `aes-gcm` crate (hardware AES-NI / PMULL / CLMUL where available), payload counters, AAD `fastcp-v1-data`.
- **Zero-RTT authentication handshake** — the SYN/SYN-ACK initial sequence numbers are keyed **BLAKE3** values derived from the pre-shared key and handshake timestamps, so invalid peers fail the handshake without an extra round trip.
- **Replay protection** — 1024-packet sliding anti-replay window per direction.
- **Batched, low-overhead I/O** — Linux `recvmmsg`/`sendmmsg` with AF_PACKET; macOS `/dev/bpf` multi-record reads; ~2 MB memory footprint.
- **NAT-friendly** — handshake material excludes IP addresses; multiple clients per server; each session gets its own UDP socket to the target.
- **Keepalive & recovery** — ACK keepalives every 2 s, client re-handshake after 45 s of silence, 60 s server session expiry.
- **Middlebox/DPI-tolerant framing** — data packets use `ACK` only (no `PSH`) and TCP window `64240`; cumulative ACKs are sent for received data. This avoids a flow stall that occurs with `PSH` + small window.
- **Client config file** — `fastcp.conf` next to the executable is loaded automatically in client mode; CLI flags override it.
- **Systemd-ready** — the server keeps the kernel from sending TCP RSTs for the fake flow via an iptables DROP rule.

---

## Platform Support

| Platform | Role | Raw I/O backend | Status |
|---|---|---|---|
| **Linux x86_64** | Server + Client | `AF_PACKET` (`SOCK_DGRAM`) RX, `IPPROTO_RAW` + `IP_HDRINCL` TX | Tested (benchmarked) |
| **macOS arm64** | Client + Server | `/dev/bpf*` RX, `IPPROTO_TCP` raw TX | Tested (benchmarked) |
| **Windows x86_64** | Client + Server | Npcap/WinPcap (`wpcap.dll`) + `GetAdaptersInfo`/`SendARP` | Cross-compiled; runtime testing on Windows is welcome |

**Windows requirements:** install [Npcap](https://npcap.com) (the `wpcap.dll` API) and run `fastcp.exe` from an **Administrator** terminal. See [Client on Windows](#client-on-windows).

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

Multiple clients are supported simultaneously. The server identifies sessions by `(client IPv4, client fake-TCP source port)`.

### Wire format

| Field | Size | Notes |
|---|---:|---|
| IPv4 header | 20 B | protocol 6 (TCP), incremental IP ID |
| TCP header | 32 B | Timestamps option (`NOP,NOP,TS`); **44 B** on SYN with MSS / SACK-permitted / window-scale options |
| Counter | 8 B | big-endian per-direction packet counter |
| Ciphertext + tag | N B + 16 B | AES-256-GCM ciphertext and authentication tag (AAD `fastcp-v1-data`), nonce = `0x00000000 || counter_be64` |
| **Max UDP payload** | **1424 B** | total IPv4 packet = 20 + 32 + 8 + 1424 + 16 = 1500 B |

Overhead is **76 bytes per packet** on the wire (IPv4 + TCP + counter + tag).

### Handshake

```
client                                   server
  │──── SYN  (seq = ISN_c, ts_c) ──────────►│  verify ISN_c = BLAKE3_keyed(psk, "syn"   || ts_c, 0,      cport, sport)
  │◄─── SYN-ACK (seq = ISN_s, ts_s, ack) ──│  ISN_s = BLAKE3_keyed(psk, "synack" || ts_c, ts_s, cport, sport)
  │──── ACK  (seq = ISN_c + 1, ack = ISN_s + 1) ─►│  session established
```

- `psk = BLAKE3(secret)`.
- Handshake material includes both timestamps and both ports, **not IP addresses** (so NAT works).
- Session keys `c2s` and `s2c` are derived with keyed BLAKE3 from the same transcript (`"keys"` label).
- The client retransmits SYN every 300 ms (up to 20 attempts) and re-handshakes after 45 s without inbound traffic.

### Data path and TCP behaviour

- Data packets are sent with `ACK` only (no `PSH`) and window `64240`, seq advancing by TCP payload length, ACK equal to the next expected sequence number.
- After each received batch containing data, the client sends a cumulative ACK-only packet (plus a 2 s keepalive). Sequence numbers and ACK numbers advance normally so stateful middleboxes see a plausible TCP stream.
- **Kernel RST suppression is mandatory.** Because no userspace TCP socket owns the fake port, the OS kernel would answer incoming SYN/data packets with RST. Add an iptables rule:
  ```bash
  iptables -I INPUT -p tcp --dport 8080 -j DROP
  ```
  Raw packet capture happens before netfilter, so fastcp still receives the packets while the kernel silently drops them. On a Linux client, also block the fake source port:
  ```bash
  iptables -I INPUT -p tcp --sport 8080 -j DROP
  ```
- `fastcp` preserves **UDP semantics**: it does not retransmit lost datagrams; any reliability or congestion control is provided by the protocol you tunnel (or not at all for raw UDP).

### Platform backends

- **Linux** — RX: `AF_PACKET` `SOCK_DGRAM` bound to the interface, reading batches with `recvmmsg` (8 MB socket buffer). TX: `AF_INET` `SOCK_RAW` + `IPPROTO_RAW` + `IP_HDRINCL`, sending batches with `sendmmsg`.
- **macOS** — RX: `/dev/bpf*` in immediate mode with a kernel BPF port filter, multiple records per `read()`, handling macOS's 18-byte BPF record header. TX: `IPPROTO_TCP` raw socket with the kernel prepending the IPv4 header (macOS rewrites the protocol field on `IPPROTO_RAW` sockets).
- **Windows** — dynamically loads `wpcap.dll` (Npcap/WinPcap) and `iphlpapi.dll` using `LoadLibraryA`/`GetProcAddress`; adapter IPv4/MAC/gateway come from `GetAdaptersInfo`, next-hop MAC resolution from `SendARP`/`GetBestRoute`; packets are sent/received as complete Ethernet frames via `pcap_sendpacket` / `pcap_next_ex`. No import library is needed at build time.

---

## Quick Start

1. Download a binary for your platform from the [Releases](https://github.com/tje3d/fastcp/releases) page:

   | Platform | Release asset |
   |---|---|
   | Linux x86_64 | `fastcp-v0.1.0-linux-x86_64.tar.gz` (or raw binary) |
   | macOS arm64 | `fastcp-v0.1.0-macos-arm64.tar.gz` (or raw binary) |
   | Windows x86_64 | `fastcp-v0.1.0-windows-x86_64.zip` (contains `fastcp.exe` + `fastcp.conf.example`) |

2. On the **server** (Linux VPS, root), run fastcp pointing at your local UDP service (for example Hysteria2 on `127.0.0.1:8443`).
3. On the **client**, put `fastcp.conf` next to the executable with the same secret and the server address, then run `fastcp client`.

See [Server Setup](#server-setup) and [Client Setup](#client-setup) for complete instructions.

---

## Server Setup

### Requirements

- Linux x86_64 (root privileges; raw sockets required).
- `iptables` available.
- A VPS firewall / security group that allows **TCP 8080** (or your chosen port) inbound. Even though fastcp does not `listen()` on a TCP socket, the packets must reach the network interface before the raw socket can capture them.

### 1. Install the binary

```bash
sudo install -m 0755 fastcp /usr/local/bin/fastcp
```

### 2. Allow the fake-TCP port through the network firewall and suppress kernel RSTs

Open **TCP 8080** in your cloud/provider firewall, then add the local iptables rule that stops the kernel from sending RSTs:

```bash
iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || \
  iptables -I INPUT -p tcp --dport 8080 -j DROP
```

> Keep this rule in place at boot. The systemd unit below adds it automatically in `ExecStartPre`.

### 3. Run the server manually

```bash
fastcp server \
  --dev eth0 \
  --key 'YOUR_LONG_RANDOM_SECRET' \
  --port 8080 \
  --target 127.0.0.1:8443
```

Expected output:

```
[fastcp server] <server-ip> (dev eth0) fake-tcp port 8080 -> target 127.0.0.1:8443
[fastcp server] NOTE: block kernel TCP RSTs for this port, e.g. iptables -I INPUT -p tcp --dport 8080 -j DROP
```

The server runs in the foreground. Press `Ctrl+C` to stop it.

### 4. Run the server as a systemd service (recommended)

Create `/etc/systemd/system/fastcp.service`:

```ini
[Unit]
Description=fastcp fake-TCP tunnel (TCP 8080 -> UDP 127.0.0.1:8443)
After=network-online.target hysteria.service
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/bin/sh -c 'iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || iptables -I INPUT -p tcp --dport 8080 -j DROP'
ExecStart=/usr/local/bin/fastcp server --dev eth0 --port 8080 --target 127.0.0.1:8443 --key REPLACE_WITH_YOUR_SECRET
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

> Remove `hysteria.service` from `After=` if the UDP target is not Hysteria2. Replace `eth0`, the port, target, and secret as needed. The secret is visible to root in the unit file, which is normal for a system service; protect `/etc/systemd/system/fastcp.service` accordingly.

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
iptables -S INPUT | grep -- '--dport 8080'
```

### Server CLI reference

```
fastcp server --dev IFACE --key SECRET [--port 8080] [--target 127.0.0.1:8443] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--dev IFACE` | *required* | Network interface for raw RX/TX, e.g. `eth0`. |
| `--key SECRET`, `-k` | *required* | Pre-shared secret (use a long random value). |
| `--port PORT` | `8080` | Fake-TCP destination port (TCP). |
| `--target IP:PORT` | `127.0.0.1:8443` | Local UDP target to forward decrypted payloads to. |
| `--stats` | off | Print 2-second throughput statistics. |

---

## Client Setup

### Client CLI reference

```
fastcp client --dev IFACE --key SECRET --remote SERVER_IP:PORT [--local 127.0.0.1:18444] [--sport N] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--dev IFACE` | *required* (or `fastcp.conf`) | Interface (Linux/macOS) or Npcap adapter description/name (Windows). |
| `--key SECRET`, `-k` | *required* (or `fastcp.conf`) | Must match the server key. |
| `--remote IP:PORT` | *required* (or `fastcp.conf`) | Server IPv4 address and fake-TCP port. |
| `--local IP:PORT` | `127.0.0.1:18444` | Local UDP address fastcp listens on for applications. |
| `--sport N` | random | Fixed fake-TCP source port (`20000–60000` if omitted). |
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
remote = 203.0.113.10:8080
dev = Ethernet
local = 127.0.0.1:18444
sport = 24680
stats = true
```

- Syntax: `name = value` per line (a single `:` is also accepted); `#` and `;` start comments; blank lines are ignored; values may be wrapped in single or double quotes; a UTF-8 BOM is tolerated.
- Supported keys and aliases:

  | Key | Aliases | Value |
  |---|---|---|
  | `key` | `psk`, `secret` | Pre-shared secret (same as server `--key`). |
  | `dev` | `device`, `iface` | Interface name (Linux/macOS) or Npcap device/adapter substring (Windows). |
  | `remote` | `server` | `IPV4:PORT` of the fastcp server. |
  | `local` | `listen` | Local UDP listen address, default `127.0.0.1:18444`. |
  | `sport` | — | Optional fixed fake-TCP source port. |
  | `stats` | — | `1/true/yes/on` or `0/false/no/off`. |

- Unknown keys or invalid values print an error with the line number and exit with status 2. If the file is absent, the client behaves exactly as before and requires the corresponding CLI flags.

### Client on Windows

1. Install **Npcap** from <https://npcap.com> (keep the default "Install Npcap in WinPcap API-compatible Mode" option if offered).
2. Download `fastcp-v0.1.0-windows-x86_64.zip` from Releases and extract it. You get:
   - `fastcp.exe`
   - `fastcp.conf.example`
3. Copy `fastcp.conf.example` to **`fastcp.conf` in the same folder as `fastcp.exe`** and edit it:

   ```ini
   key = YOUR_SECRET_FROM_THE_SERVER
   remote = YOUR_SERVER_IP:8080
   dev = Ethernet
   local = 127.0.0.1:8443
   sport = 24680
   stats = true
   ```

   `dev` can be:
   - a full Npcap device name such as `\Device\NPF_{GUID}`,
   - a substring of the Npcap device description (usually the adapter name), or
   - the Windows adapter description/GUID substring, e.g. `Ethernet`, `Wi-Fi`, `Realtek`, `Intel`.

   If the name cannot be found or is ambiguous, fastcp prints the available Npcap devices and adapters so you can copy the right one.

4. Open **PowerShell as Administrator**, `cd` to the folder and run:

   ```powershell
   .\fastcp.exe client
   ```

   Or pass flags explicitly (they override `fastcp.conf`):

   ```powershell
   .\fastcp.exe client --dev "Ethernet" --key "YOUR_SECRET" --remote 203.0.113.10:8080 --local 127.0.0.1:8443 --stats
   ```

> **Status note:** the Windows backend is cross-compiled from the same source with the GNU toolchain (`x86_64-pc-windows-gnu`) and links only standard Windows DLLs plus `wpcap.dll` loaded dynamically at runtime. It has not yet been runtime-tested on a physical Windows machine in the development environment. If something does not work, run with `FASTCP_DEBUG=1` and open an issue with the output and the device list printed by fastcp.

### Client on macOS

```bash
# find your active interface (e.g. en0, en5)
route get default | awk '/interface:/{print $2}'

sudo ./fastcp client \
  --dev en5 \
  --key 'YOUR_SECRET_FROM_THE_SERVER' \
  --remote 203.0.113.10:8080 \
  --local 127.0.0.1:18444 \
  --stats
```

Or put the values into `fastcp.conf` next to the binary (`dev = en5`) and run:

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

Or use `fastcp.conf` next to the binary (`dev = eth0`) and run `sudo ./fastcp client`. Root/CAP_NET_RAW is required.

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
fastcp server --dev eth0 --key 'FASTCP_SECRET' --port 8080 --target 127.0.0.1:8443
```

(or the systemd unit from [Server Setup](#server-setup)).

### 3. fastcp client

`fastcp.conf` next to the client binary:

```ini
key = FASTCP_SECRET
remote = 203.0.113.10:8080
dev = Ethernet          # Windows; use en5 / eth0 on macOS / Linux
local = 127.0.0.1:8443  # Hysteria2 client will connect here
stats = true
```

Run `fastcp client` as Administrator (Windows) or with `sudo` (macOS/Linux).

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

> **Bandwidth settings:** omit `up` / `down` so Hysteria2 uses its adaptive congestion control (BBR-like behaviour), or set conservative values (for example `up: 40`, `down: 100`). Do not configure aggressive Brutal bandwidths larger than the fastcp tunnel capacity (~50–180 Mbps depending on the path); doing so causes queue build-up and loss inside the tunnel.

Other UDP VPNs work the same way: point their client-side server address at fastcp's `--local` UDP port and their server-side listen address at fastcp's `--target`.

---

## Performance

### Test setup

- Server: Linux x86_64 VPS, 2 vCPU, connected over TCP 8080 (fake TCP).
- Client: macOS arm64 over Wi-Fi.
- Paced UDP benchmark; download and upload measured separately.
- Server RSS measured after sessions; CPU sampled during transfer.

| Metric | 1200 B payload | 1400 B payload |
|---|---|---|
| Download @ 100 Mbps offered | 100.0 Mbps (100%) | — |
| Download @ 150 Mbps offered | 148.3 Mbps (99%) | 150.0 Mbps (100%) |
| Download @ 200 Mbps offered | 154.2 Mbps (77%) | 181.1 Mbps (91%) |
| Observed download ceiling | ~155–159 Mbps | ~181–185 Mbps |
| Upload @ 40 / 60 Mbps offered | 40 / 60 Mbps | — |
| Upload @ 80 Mbps offered | 69 Mbps | 69 Mbps |
| Upload ceiling (line limit at test time) | ~69 Mbps | ~69 Mbps |
| Server RSS | ~2.2–2.5 MB | ~2.2–2.5 MB |
| Client RSS | ~1.0–1.8 MB | ~1.0–1.8 MB |
| Server CPU (150 Mbps down / 60 Mbps up) | ~0–4% / 3–6% | — |
| Client CPU (150 Mbps down / 60 Mbps up) | ~48–50% / 10–12% | — |
| Binary size | Linux ~501 KB · macOS ~433 KB · Windows ~483 KB | — |

### Why udp2raw was the bottleneck

1. **Single-core CPU saturation** — on the same server, `udp2raw` consumed 99–110% of one core during raw downloads and the Mac client hit ~116% CPU during uploads: per-packet raw sockets, software AES-CBC + HMAC-SHA1, extra copies, and limited batching.
2. **1400-byte payload cliff** — with 1400 B payloads the outer packet exceeds the safe size (~1375 B threshold / fragmentation on the tested path), collapsing raw `udp2raw` throughput from 143 Mbps to 83 Mbps down and to ~0 Mbps up.
3. **Tunnel-in-tunnel overhead** — Snell/KCP and Hysteria2/QUIC add their own ACK, retransmit, and congestion-control reactions on top of fake-TCP drops, capping them around 55–60 Mbps.

`fastcp` removes bottlenecks (1) and (2) with batched syscalls (`recvmmsg`/`sendmmsg`, BPF multi-record reads, pcap non-blocking reads), AES-256-GCM using hardware acceleration, keyed-BLAKE3 authentication without extra packets, and compact session state. The remaining ~160–185 Mbps ceiling is the path's fake-TCP limit on that link, not CPU.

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

### Cross-compile for Windows x86_64 (from macOS/Linux)

Install the GNU target and a mingw-w64 linker (on macOS: `brew install mingw-w64`):

```bash
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --release --target x86_64-pc-windows-gnu
```

Output: `target/x86_64-pc-windows-gnu/release/fastcp.exe`.

> The Windows binary dynamically loads `wpcap.dll` and `iphlpapi.dll`, so no Npcap SDK or import library is required at build time.

### Release artifacts

Version `v0.1.0` artifacts attached to the GitHub Release:

| Asset | Contents |
|---|---|
| `fastcp-v0.1.0-linux-x86_64` / `.tar.gz` | Linux binary (+ `fastcp.conf.example`, docs) |
| `fastcp-v0.1.0-macos-arm64` / `.tar.gz` | macOS arm64 binary (+ docs) |
| `fastcp-v0.1.0-windows-x86_64.exe` / `.zip` | Windows binary (`fastcp.exe` + `fastcp.conf.example`) |
| `SHA256SUMS` | SHA-256 checksums for all assets |

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Client prints `no IPv4 address on <dev>` / can't find device | Wrong interface name. On Linux: `ip route get SERVER_IP`; macOS: `route get default`; Windows: use an Npcap device name or adapter substring (`Ethernet`, `Wi-Fi`, adapter description). On Windows, make sure Npcap is installed and you are Administrator. |
| Nothing works, no handshake | Server firewall/security group must allow **TCP `<port>`** (e.g. 8080). Check `iptables -I INPUT -p tcp --dport 8080 -j DROP` (or equivalent nftables rule) exists on the server; without it the kernel sends RSTs. |
| Handshake works then stalls after ~128 KiB | Make sure you are running a current build (data packets ACK-only, window 64240, cumulative ACKs). The old PSH + small-window framing triggers a middlebox stall on some paths. |
| Server doesn't see any packets | Wrong interface, raw capture permission (`sudo`/Administrator), or missing Npcap on Windows (`wpcap.dll not found`). Check `FASTCP_DEBUG=1` on the client and `journalctl -u fastcp -f` on the server. |
| Low throughput inside Hysteria2 | Remove Hysteria2 `up`/`down` (Brutal) settings or set them below the tunnel capacity; use BBR/adaptive mode. Also try `--sport` fixed to keep the same NAT mapping. |
| Two clients behind the same NAT confuse sessions | Give each client a different `--sport` (or fixed `sport` in `fastcp.conf`). |
| Windows: `wpcap.dll not found` | Install Npcap from <https://npcap.com> and run as Administrator. |
| Windows: `device ... is ambiguous` | Use the full Npcap device name from the printed list as `dev`. |
| `pcap_compile`/`pcap_open_live` permission error (Windows) | Run the terminal as Administrator (Npcap restricts raw access). |
| Linux server: kernel sends RST / connection reset | Add the iptables DROP rule above; keep it in `ExecStartPre` of the systemd unit. |

---

## Security Notes

- **Pre-shared key model:** all security derives from the shared `--key`. Use a long random secret (e.g. `openssl rand -hex 24`). Whoever knows the key can use the tunnel; there is no per-user authentication or accounting.
- **Cryptography:** AES-256-GCM provides confidentiality and integrity per datagram; counters prevent replay (1024-packet window) and are paired with BLAKE3 keyed ISNs for peer authentication. There is **no forward secrecy** (static PSK) — rotate the key if it leaks.
- **Handshake material excludes IPs** to support NAT, so cookies/ISNs are bound to timestamps and ports only.
- **Privileges:** raw packet I/O requires root/Administrator. Run fastcp on a dedicated host/VM or under a dedicated service account with only the needed capabilities where possible. Do not run untrusted code on a machine whose fastcp key or `/etc/systemd/system/fastcp.service` is readable.
- **Traffic analysis:** fake TCP makes the flow look like TCP to simple filters, but it is not a guarantee of stealth against deep packet inspection. Use obfuscation at the tunneled protocol layer (e.g. Hysteria2 salamander) if needed.
- **No reliability or congestion control:** datagrams can be lost under overload; inner protocols must handle retransmission or tolerate loss.

---

## Limitations

- IPv4 only; no IPv6 transport or inner-payload parsing (inner UDP payloads are treated as opaque bytes).
- One UDP target per server instance (`--target`), one fake-TCP port per server process.
- Linux server requires iptables/nftables rule to suppress kernel RSTs; Windows requires Npcap and Administrator; macOS client requires root (`/dev/bpf*`).
- Windows backend is cross-compiled and not yet runtime-tested on a Windows host in the development environment.
- No forward secrecy, per-client keys, or traffic shaping/QoS.
- `fastcp` is a transport tunnel, not a full VPN; pair it with Hysteria2/WireGuard/etc. for encryption, authentication, and routing policy.

---

## License

MIT — see [LICENSE](LICENSE).

Copyright (c) 2027 Moein Porkamel
