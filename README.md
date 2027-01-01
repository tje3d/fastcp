# fastcp

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.77%2B-orange.svg)](Cargo.toml)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-informational)
[![Release](https://img.shields.io/github/v/release/tje3d/fastcp)](https://github.com/tje3d/fastcp/releases)

**High-performance UDP-over-fake-TCP/ICMP tunnel in Rust (Linux, macOS, Windows)**

`fastcp` carries UDP datagrams inside IPv4 packets that look like **fake TCP** (default) or **ICMP Echo Request/Reply** (opt-in). It is a transport tunnel, not a VPN by itself: point any UDP application or VPN — Hysteria2, WireGuard, DNS, game traffic — at `fastcp` on the client, and the server forwards the datagrams to a local UDP service.

It is designed as a faster, more efficient alternative to [`udp2raw`](https://github.com/wangyu-/udp2raw), removing its CPU, packet-rate, and MTU bottlenecks while keeping a simple deployment model and serving both fake-TCP and ICMP from a single server process.

---

## Table of Contents

- [Features](#features)
- [Platform Support](#platform-support)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
  - [Server CLI reference](#server-cli-reference)
  - [Client CLI reference](#client-cli-reference)
  - [Client configuration file](#client-configuration-file)
  - [Platform notes](#platform-notes)
- [How It Works](#how-it-works)
  - [Tunnel model](#tunnel-model)
  - [Transports and modes](#transports-and-modes)
  - [Wire format](#wire-format)
  - [Handshakes](#handshakes)
  - [Data path and keepalives](#data-path-and-keepalives)
  - [Platform backends](#platform-backends)
- [Deployment](#deployment)
- [Examples](#examples)
- [Performance](#performance)
  - [Test setup](#test-setup)
  - [Throughput and resource usage](#throughput-and-resource-usage)
  - [Path shaping](#path-shaping)
  - [ICMP mode](#icmp-mode)
  - [Comparison with udp2raw](#comparison-with-udp2raw)
- [Security Notes](#security-notes)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Building from Source](#building-from-source)
- [Contributing](#contributing)
- [License](#license)

---

## Features

### Transports

- **Fake-TCP transport (default)** — IPv4/TCP packets with realistic headers, TCP timestamps, sequence/ACK numbers, and a SYN/SYN-ACK/ACK handshake.
- **ICMP transport (opt-in)** — IPv4 Echo Request (type 8) from client to server and Echo Reply (type 0) from server to client. ICMP has no L4 ports; sessions are identified by a random 64-bit `session_id`, and echo `id`/`seq` are echoed per session so NAT/conntrack routing works.
- **Dual-mode server** — one `fastcp server --mode both` process serves fake-TCP on `--port` and ICMP simultaneously, with separate session tables in one event loop.
- **Client modes** — `--mode tcp` or `--mode icmp`; one client process uses one transport. TCP remains the default, so existing TCP configurations keep working unchanged.

### Security and protocol

- **AES-256-GCM** per datagram with hardware acceleration (AES-NI on x86_64, ARMv8 AES/PMULL on aarch64).
- **BLAKE3-keyed authentication**:
  - Fake-TCP: zero-RTT keyed SYN/SYN-ACK validation (no extra handshake round trip).
  - ICMP: 2-way keyed challenge/response (`SYN` / `SYN-ACK`) with domain-separated handshake labels.
- **Replay protection** — 1024-packet sliding anti-replay window per direction.
- **Encrypted keepalives** — zero-length encrypted data packets every 2 seconds, resistant to middleboxes that drop empty ACK-only packets.
- **Port-independent fake-TCP handshake** — handshake material excludes IP addresses and ports, so NAT and upstream source-port rewriting do not break sessions.
- **NAT-safe ICMP sessions** — handshake keys exclude IP, ICMP id/seq, and ports; the server echoes the latest authenticated id/seq for each session.
- **UDP semantics preserved** — no hidden retransmission; reliability and congestion control remain the job of the tunneled protocol.

### Performance and efficiency

- **Batched I/O** — Linux `recvmmsg`/`sendmmsg`, macOS `/dev/bpf` multi-record reads, Windows batched WinDivert `RecvEx`/`SendEx`.
- **In-place cryptography** — encrypt/decrypt directly in RX/TX buffers without per-packet copies or zero-fills.
- **Compact wire format** — 76 B overhead for fake-TCP; ICMP packets are smaller still (max 1464 B outer for a 1400 B UDP payload).
- **Small memory footprint** — about 2.2–2.5 MB RSS on the Linux server and 1.0–1.8 MB on the macOS client in benchmark conditions.
- **MTU-safe payload cap** — 1400 B max inner UDP payload keeps outer packets below common PPPoE/1492 B path-MTU cliffs.

### Operations

- **Client config file** — `fastcp.conf` next to the executable is loaded automatically; CLI flags override it.
- **Systemd-ready server** — the unit can install the required kernel-suppression rules in `ExecStartPre`.
- **Cross-platform** — Linux, macOS, and Windows; the Windows executable embeds WinDivert 2.2.2 (no Npcap, no installer, no VC++ redistributable).
- **Built-in statistics** — `--stats` prints throughput, packet counts, and active TCP/ICMP session counts every 2 seconds.

---

## Platform Support

| Platform | Roles | Raw I/O backend | Status |
|---|---|---|---|
| **Linux x86_64** | Server + client, TCP + ICMP | `AF_PACKET` (`SOCK_DGRAM`) RX; `IPPROTO_RAW` + `IP_HDRINCL` TX | Tested and benchmarked; ICMP tested in Linux container and live server |
| **macOS arm64** | Server + client, TCP + ICMP | `/dev/bpf*` RX with kernel BPF filter; `IPPROTO_TCP` / `IPPROTO_ICMP` raw TX | Tested; TCP benchmarked; ICMP client tested live against Linux server |
| **Windows x86_64** | Server + client, TCP + ICMP | Embedded **WinDivert 2.2.2** + `GetAdaptersInfo`; MSVC static CRT | Cross-compiled and compile-checked; runtime testing on physical Windows hardware is welcome |

### Privileges

- **Linux**: root (or equivalent raw-socket capabilities). The server needs iptables/nftables rules to suppress kernel TCP RSTs and, for ICMP, kernel echo replies.
- **macOS**: run with `sudo` (`/dev/bpf*` and raw sockets).
- **Windows**: run as Administrator. The executable includes a `requireAdministrator` manifest, so launching it prompts for UAC elevation automatically. `WinDivert.dll` and `WinDivert64.sys` are embedded in the executable and extracted on first run to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`; no Npcap, SDK, or installer is required.

---

## Installation

### Prebuilt binaries

Release artifacts are published on the [GitHub Releases](https://github.com/tje3d/fastcp/releases) page. For **v0.3.0**:

| Platform | Asset |
|---|---|
| Linux x86_64 | `fastcp-v0.3.0-linux-x86_64` or `.tar.gz` |
| macOS arm64 | `fastcp-v0.3.0-macos-arm64` or `.tar.gz` |
| Windows x86_64 | `fastcp-v0.3.0-windows-x86_64.exe` or `.zip` |

Download the binary for your platform, make it executable (`chmod +x fastcp` on Linux/macOS), and place it in `PATH` or next to a `fastcp.conf` file.

### Build from source

```bash
cargo build --release
cargo test --release
```

The binary is written to `target/release/fastcp`. See [Building from Source](#building-from-source) for cross-compilation and prerequisites.

---

## Quick Start

### 1. Start the server (Linux)

```bash
# Suppress kernel RSTs for fake-TCP and kernel echo replies for ICMP.
iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || \
  iptables -I INPUT -p tcp --dport 8080 -j DROP
iptables -C INPUT -p icmp --icmp-type echo-request -j DROP 2>/dev/null || \
  iptables -I INPUT -p icmp --icmp-type echo-request -j DROP

# Serve both fake-TCP (port 8080) and ICMP in one process.
sudo fastcp server \
  --mode both \
  --dev eth0 \
  --key 'YOUR_LONG_RANDOM_SECRET' \
  --port 8080 \
  --target 127.0.0.1:8443
```

Open **TCP 8080** and allow **ICMP Echo Request** in your VPS/provider firewall.

### 2. Connect the client

Create `fastcp.conf` next to the executable (one client process uses one transport):

**ICMP client**

```ini
key = YOUR_LONG_RANDOM_SECRET
mode = icmp
remote = 203.0.113.10
local = 127.0.0.1:18444
stats = true
```

**Fake-TCP client**

```ini
key = YOUR_LONG_RANDOM_SECRET
mode = tcp
remote = 203.0.113.10:8080
local = 127.0.0.1:18444
stats = true
```

Run the client:

```bash
# Linux/macOS
sudo fastcp client

# Windows: double-click fastcp.exe (UAC prompt) with fastcp.conf beside it,
# or run from an Administrator terminal:
fastcp.exe client
```

The client listens on `--local` (default `127.0.0.1:18444`) and forwards decrypted traffic to the server's `--target`.

---

## Configuration

### Server CLI reference

```text
fastcp server [--mode tcp|icmp|both] [--dev auto|IFACE] --key SECRET [--port 8080] [--target 127.0.0.1:8443] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--mode MODE` | `tcp` | `tcp` = fake-TCP on `--port`; `icmp` = ICMP echo transport only (no port); `both` = fake-TCP on `--port` and ICMP simultaneously in one process. |
| `--dev IFACE` | `auto` | Interface (`eth0`, `en5`), a local IPv4 address, or `auto`. On Linux/macOS, `auto` uses the interface routed to the server (server: default-route interface). On Windows, `auto` picks the first IPv4 adapter with a default gateway. |
| `--key SECRET`, `-k` | required | Pre-shared secret. Use a long random value (for example, `openssl rand -hex 24`). |
| `--port PORT` | `8080` | Fake-TCP destination port. Ignored in `icmp` mode. |
| `--target IP:PORT` | `127.0.0.1:8443` | Local UDP target for decrypted payloads. |
| `--stats` | off | Print 2-second throughput and session statistics (includes TCP/ICMP session counts). |

### Client CLI reference

```text
fastcp client [--mode tcp|icmp] [--dev auto|IFACE] --key SECRET --remote ADDR [--local 127.0.0.1:18444] [--sport N] [--stats]
```

| Flag | Default | Description |
|---|---|---|
| `--mode MODE` | `tcp` | `tcp` or `icmp`. `both` is rejected: one client process uses one transport. |
| `--dev IFACE` | `auto` | Linux/macOS: `auto` (interface routed to the server), an interface name (`en5`/`eth0`), or a local IPv4 address. Windows: `auto`, an adapter name/description substring (`Wi-Fi`, `Realtek`), or a local IPv4 address. |
| `--key SECRET`, `-k` | required (or config) | Must match the server key. |
| `--remote ADDR` | required (or config) | Server address. For `tcp`: `IPV4:PORT`. For `icmp`: `IPV4` (or `IPV4:PORT`; the port is ignored with a note). |
| `--local IP:PORT` | `127.0.0.1:18444` | Local UDP address fastcp listens on for applications. |
| `--sport N` | random | Fixed fake-TCP source port (`20000–60000` if omitted); ignored in ICMP mode. |
| `--stats` | off | Print 2-second throughput statistics. |

`FASTCP_DEBUG=1` enables verbose client packet debug output.

### Client configuration file

In client mode, `fastcp.conf` next to the `fastcp` / `fastcp.exe` executable is loaded automatically before command-line flags. CLI flags override file values. With a complete config, `fastcp client` needs no arguments.

Example TCP config (also available as [`fastcp.conf.example`](fastcp.conf.example)):

```ini
# Place next to fastcp / fastcp.exe
key = change-me-to-a-strong-secret
mode = tcp
remote = 203.0.113.10:8080
dev = auto              # Linux/macOS: auto / interface / local IPv4; Windows: auto / adapter substring / local IPv4
local = 127.0.0.1:18444
sport = 24680           # fake-TCP source port (ignored in icmp mode)
stats = true
```

Example ICMP config:

```ini
key = change-me-to-a-strong-secret
mode = icmp
remote = 203.0.113.10   # ICMP has no port; IP:port is accepted and the port is ignored
dev = auto
local = 127.0.0.1:18444
stats = true
```

Config syntax and keys:

- Format: `key = value` (a single `:` is also accepted). `#` and `;` start comments; blank lines are ignored; values may be single- or double-quoted; UTF-8 BOM is tolerated.
- Unknown keys or invalid values print an error with the file path and line number, and exit with status 2.
- If no config file exists, CLI flags are required as before.

| Key | Aliases | Value |
|---|---|---|
| `key` | `psk`, `secret` | Pre-shared secret (same as server `--key`). |
| `mode` | `transport`, `proto` | `tcp` (default) or `icmp`. `both` is not supported on clients. |
| `dev` | `device`, `iface` | Default `auto`; see `--dev` above. |
| `remote` | `server` | `IPV4:PORT` for `tcp`; `IPV4` (or `IPV4:PORT`, port ignored) for `icmp`. |
| `local` | `listen` | Local UDP listen address, default `127.0.0.1:18444`. |
| `sport` | — | Optional fixed fake-TCP source port. |
| `stats` | — | `1/true/yes/on` or `0/false/no/off`. |

### Platform notes

- **Linux**: run as root. For fake-TCP clients, add `iptables -I INPUT -p tcp --sport 8080 -j DROP` to suppress local RSTs.
- **macOS**: run with `sudo`. For ICMP mode, the client opens an `IPPROTO_ICMP` raw TX socket and a BPF filter for inbound echo replies matching the expected echo body.
- **Windows**: run as Administrator (the exe prompts via UAC). WinDivert intercepts matching inbound fake-TCP and ICMP echo packets before the Windows stack, so no firewall rule is required for local RST/echo-reply suppression. Windows Firewall/edge filtering must still permit the tunnel traffic on the network.
- **NAT / multiple clients**: fake-TCP clients behind the same NAT should use distinct `--sport` values; ICMP clients are separated by their 64-bit `session_id`.

### Kernel-suppression rules (Linux server)

Because no userspace TCP/ICMP socket owns these flows, the kernel would answer with TCP RSTs or its own ICMP echo replies. Raw capture still sees the packets if you install DROP rules:

```bash
# Fake-TCP: suppress kernel RSTs on the server port.
iptables -C INPUT -p tcp --dport 8080 -j DROP 2>/dev/null || \
  iptables -I INPUT -p tcp --dport 8080 -j DROP

# ICMP: suppress kernel echo replies on the server.
iptables -C INPUT -p icmp --icmp-type echo-request -j DROP 2>/dev/null || \
  iptables -I INPUT -p icmp --icmp-type echo-request -j DROP
```

Install only the rules for the transport(s) you enable. For `--mode both`, install both. On a Linux **client**, also block the fake source port:

```bash
iptables -I INPUT -p tcp --sport 8080 -j DROP
```

### Running the server manually

**Both transports (recommended for migration):**

```bash
sudo fastcp server \
  --mode both \
  --dev eth0 \
  --key 'YOUR_LONG_RANDOM_SECRET' \
  --port 8080 \
  --target 127.0.0.1:8443
```

**Fake-TCP only (v0.2.x-compatible behavior):**

```bash
sudo fastcp server --dev eth0 --key 'YOUR_LONG_RANDOM_SECRET' --port 8080 --target 127.0.0.1:8443
```

**ICMP only:**

```bash
sudo fastcp server --mode icmp --dev eth0 --key 'YOUR_LONG_RANDOM_SECRET' --target 127.0.0.1:8443
```

Expected startup output for `--mode both`:

```text
[fastcp server] <server-ip> (dev eth0) fake-tcp port 8080 + icmp -> target 127.0.0.1:8443
[fastcp server] NOTE: block kernel TCP RSTs for this port, e.g. iptables -I INPUT -p tcp --dport 8080 -j DROP
[fastcp server] NOTE: block kernel ICMP echo replies, e.g. iptables -I INPUT -p icmp --icmp-type echo-request -j DROP
```

---

## How It Works

Deeper design rationale lives in [`docs/protocol.md`](docs/protocol.md) (framing, MTU cap, handshake binding, replay window) and [`docs/platform-backends.md`](docs/platform-backends.md) (raw I/O, socket buffers, WinDivert, Windows cross-build).

### Tunnel model

```text
   UDP application / VPN client
               │  UDP 127.0.0.1:18444
               ▼
        ┌─────────────┐   fake-TCP (TCP 8080) or ICMP    ┌─────────────┐
        │ fastcp      │ ═══════════════════════════════► │ fastcp      │
        │ client      │ ◄═══════════════════════════════ │ server      │
        └─────────────┘   one transport per client       └─────────────┘
                                                                  │ UDP
                                                                  ▼ 127.0.0.1:8443
                                                           UDP service / VPN server
```

The client encrypts each UDP datagram and sends it inside a fake-TCP or ICMP packet. The server authenticates/decrypts it and forwards the original payload to `--target`. Replies take the reverse path and are delivered to the last local UDP peer.

Multiple clients are supported simultaneously:

- Fake-TCP sessions are keyed by `(client IPv4, client fake-TCP source port)`.
- ICMP sessions are keyed by `(client IPv4, session_id)`.
- Every session owns its own UDP socket to `--target`.

### Transports and modes

| Server mode | Fake-TCP on `--port` | ICMP | Typical use |
|---|---|---|---|
| `tcp` (default) | Yes | No | Existing fake-TCP deployments |
| `icmp` | No | Yes | ICMP-only fallback or provider that rate-limits TCP tunnels |
| `both` | Yes | Yes | One process serving both transports simultaneously |

On the server, `--port` applies only to fake-TCP. ICMP has no ports; `--port` is ignored in `icmp` mode and a note is printed if it was explicitly passed.

On the client, `--mode tcp` and `--mode icmp` are mutually exclusive; `--mode both` is rejected on the client. For `--mode icmp`, `--remote` accepts an IPv4 address or `IPV4:PORT` (the port is ignored with a note).

### Wire format

**Fake-TCP (data packet)**

| Field | Size | Notes |
|---|---:|---|
| IPv4 header | 20 B | protocol 6 (TCP), incremental IP ID |
| TCP header | 32 B | Timestamps option; 44 B on SYN |
| Counter | 8 B | big-endian per-direction packet counter |
| Ciphertext + tag | N B + 16 B | AES-256-GCM; nonce = `0x00000000 \|\| counter_be64`; AAD `fastcp-v1-data` |
| **Maximum UDP payload** | **1400 B** | total outer packet = 20 + 32 + 8 + 1400 + 16 = **1476 B** |

**ICMP**

| Field | Size | Notes |
|---|---:|---|
| IPv4 header | 20 B | protocol 1 (ICMP), incremental IP ID |
| ICMP Echo header | 8 B | type 8 (request) / type 0 (reply), id, seq, checksum |
| fastcp ICMP header | 12 B | magic `0xC3`, flags/type, 2 reserved bytes (future logical port, zero), `session_id` |
| Counter | 8 B | big-endian per-direction counter |
| Ciphertext + tag | N B + 16 B | same AES-256-GCM construction as fake-TCP |
| **Maximum UDP payload** | **1400 B** | total outer packet = 20 + 8 + 12 + 8 + 1400 + 16 = **1464 B** |

ICMP handshake packets are 52 B; ICMP data/keepalive packets start at 64 B (encrypted zero-length keepalive). Inner UDP datagrams larger than 1400 B are dropped, matching the inner protocol's PMTU behavior.

### Handshakes

**Fake-TCP (zero-RTT authentication)**

```text
client                                         server
  │── SYN (seq = ISN_c, ts_c) ─────────────────►│ verify ISN_c = BLAKE3_keyed(psk, "syn" ...)
  │◄─ SYN-ACK (seq = ISN_s, ts_s, ack) ─────────│ ISN_s = BLAKE3_keyed(psk, "synack" ...)
  │── ACK ─────────────────────────────────────►│ session established
```

- `psk = BLAKE3(secret)`.
- Handshake v2 excludes IP addresses and ports; the server retains compatibility with legacy v0.1.x port-bound handshakes.
- Session keys `c2s`/`s2c` are derived with keyed BLAKE3 from the same transcript.
- The client retries SYN every 300 ms (up to 20 attempts) and re-handshakes after 45 seconds without inbound traffic.

**ICMP (2-way keyed handshake)**

```text
client                                         server
  │── Echo request: SYN, ts_c, token_c ────────►│ verify token_c = BLAKE3_keyed(psk, "fastcp-icmp-syn", ts_c, session_id)
  │◄─ Echo reply: SYN|ACK, ts_c, ts_s, token_s ─│ choose ts_s; token_s = BLAKE3_keyed(psk, "fastcp-icmp-synack",
  │                                              │   ts_c, ts_s, session_id)
  │ verify token_s; derive c2s/s2c               │
  │── Echo request: ACK + encrypted data ──────►│ session active after first valid decrypt
```

ICMP uses domain-separated labels (`fastcp-icmp-v1` / `fastcp-icmp-*`) so its handshake keys are independent of the fake-TCP scheme. The client chooses a random 64-bit `session_id`, `ts_c`, and a fixed random non-zero echo `id`/`seq`. The server replies to the latest observed `id`/`seq` for that session, so NAT/conntrack rewrite behavior is preserved. Idle sessions expire after 60 seconds on the server; clients re-handshake after 45 seconds of silence.

### Data path and keepalives

- **Fake-TCP**: data packets use `ACK` only (no `PSH`) with window `64240`; sequence numbers advance by payload length and ACK numbers track the next expected sequence. After a batch containing data, the client sends a cumulative ACK-only packet. Idle keepalives are encrypted zero-length data packets every 2 seconds.
- **ICMP**: there are no ACK packets. Echo requests carry encrypted data or encrypted zero-length keepalives every 2 seconds; echo replies carry the reverse direction. Sequence/id fields are not used for transport ordering; counters and the replay window protect the session.
- **Latency**: both transports use an event-driven main loop. The server handles all sessions in one process; the Windows client uses `WaitForMultipleObjects` on the WinDivert RX event plus local UDP socket events rather than polling timeouts.

### Platform backends

- **Linux** — RX: `AF_PACKET` `SOCK_DGRAM` bound to the interface, batched with `recvmmsg` (1 MiB socket buffer requested via `SO_RCVBUFFORCE`, falling back to `SO_RCVBUF`). TX: `AF_INET` `SOCK_RAW` + `IPPROTO_RAW` + `IP_HDRINCL`, batched with `sendmmsg`. Raw capture happens before netfilter, so kernel-suppression DROP rules do not block fastcp.
- **macOS** — RX: `/dev/bpf*` in immediate mode with a kernel BPF filter for the enabled transport(s): TCP destination/source port and/or ICMP type 8 (server) or type 0 + expected echo body (client). Multiple records per `read()` are supported with the 18-byte BPF record header. TX: `IPPROTO_TCP` and/or `IPPROTO_ICMP` raw sockets (opened only for enabled modes); the kernel prepends the IPv4 header. ARMv8 AES/PMULL is enabled via `.cargo/config.toml`.
- **Windows** — **embedded WinDivert 2.2.2**: the DLL and signed driver are compiled into the exe, extracted to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`, and loaded on demand by `WinDivertOpen()` (Administrator required). RX runs in a background thread using batched `WinDivertRecvEx` into a bounded queue backed by a reusable buffer pool; matching inbound TCP packets and ICMP echo requests are dropped by WinDivert before the Windows stack sees them. TX uses batched `WinDivertSendEx` with `Outbound = 1`. Filters for `--mode both` are OR-combined, and client ICMP filters match the fixed echo `Body` (`id<<16 | seq`). No Npcap or import library is required.

### Repository layout

```text
src/
  main.rs      CLI parsing, client config file, mode dispatch
  server.rs    dual-mode server event loop and session tables
  client.rs    client event loop, handshake/retry, local UDP relay
  proto.rs     packet format, AES-256-GCM, BLAKE3 keying, replay window
  raw.rs       Linux/macOS raw I/O backends (AF_PACKET, BPF, raw TX)
  raw_win.rs   Windows backend (embedded WinDivert, batched I/O)
windows/       UAC manifest and Windows resource script
third_party/   vendored WinDivert 2.2.2 binaries, checksums, and licenses
scripts/       Windows cross-build script
docs/          protocol and platform-backend design notes
```

---

## Deployment

### Run as a systemd service (recommended)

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

Notes:

- Remove `hysteria.service` from `After=` if your UDP target is not Hysteria2.
- For single-transport deployments, set `--mode tcp` or `--mode icmp` and keep only that mode's `ExecStartPre` rule.
- If migrating from `udp2raw` ICMP, stop and disable the old service before enabling `--mode both`, so only one process owns ICMP handling. Remove stale `udp2raw` iptables/nft chains as well.
- The secret is visible to root in the unit file (normal for a system service); protect the unit file accordingly.

Enable and verify:

```bash
sudo cp fastcp /usr/local/bin/fastcp
sudo chmod 0755 /usr/local/bin/fastcp
sudo systemctl daemon-reload
sudo systemctl enable --now fastcp.service
sudo systemctl status fastcp.service --no-pager

systemctl is-active fastcp
ss -tlnp | grep ':8080 ' || echo "no TCP listener on 8080 (expected)"
iptables -S INPUT | grep -E -- '--dport 8080|--icmp-type echo-request'
journalctl -u fastcp.service -f
```

---

## Examples

### Running a VPN over fastcp (Hysteria2)

`fastcp` is a transport tunnel; pair it with a VPN/UDP protocol such as Hysteria2.

```text
Clash / mihomo / Hysteria2 client ──UDP 127.0.0.1:8443──► fastcp client
        ──fake-TCP (TCP 8080) or ICMP──► fastcp server ──UDP 127.0.0.1:8443──► Hysteria2 server
```

1. Configure Hysteria2 to listen on loopback UDP, for example `/etc/hysteria/config.yaml`:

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

2. Start fastcp server with both transports (or choose `--mode tcp` / `--mode icmp`):

```bash
sudo fastcp server --mode both --dev eth0 --key 'FASTCP_SECRET' --port 8080 --target 127.0.0.1:8443
```

3. Configure a fastcp client (for example on a local port that your VPN client connects to):

```ini
key = FASTCP_SECRET
mode = icmp              # or: mode = tcp, remote = 203.0.113.10:8080
remote = 203.0.113.10    # ICMP; use 203.0.113.10:8080 for fake-TCP
dev = auto
local = 127.0.0.1:8443
stats = true
```

Run the client with `sudo` on Linux/macOS or as Administrator on Windows.

4. Point your Hysteria2/mihomo client at the local fastcp UDP port (`127.0.0.1:8443`). For best throughput with the measured path, keep PMTU enabled and use integer values such as `up: 50`, `down: 120`–`140` (not strings like `"50 Mbps"`).

---

## Performance

### Test setup

The numbers below are from the v0.2.4 benchmark series on the same test path; v0.2.5 buffering/crypto-placement changes and the v0.3.0 ICMP transport were not re-benchmarked for throughput. Use them as engineering measurements, not as guaranteed ISP speeds.

- **Server**: Linux x86_64 VPS, 2 vCPU, TCP 8080 fake-TCP path.
- **Client**: macOS arm64 over Wi-Fi; idle transport RTT averaged **53.8 ms** (min 52.5 ms, max 60.5 ms) at the UDP level.
- Paced UDP benchmark; download and upload measured separately.

### Throughput and resource usage

| Metric | Result |
|---|---|
| Sustained download, 1400 B payload, 150 Mbps offered for 8 s | ~150 Mbps for first 2 s, then **~110–113 Mbps** (per-second: 150, 150, 129, 111, 111, 110, 112, 112) |
| Sustained download, 1408 B payload (1484 B outer) | ~113–114 Mbps |
| Sustained download, 1416 B payload (1492 B outer) | ~62 Mbps (MTU cliff) |
| Sustained download, 1424 B payload (1500 B outer) | ~63 Mbps |
| Upload, 1200 B payload, 80 Mbps offered for 5 s | ~58 Mbps (line upload ceiling 60–80 Mbps depending on time) |
| **Hysteria2 over fastcp**, PMTU enabled, `up: 50`, `down: 120–140` | **~85–94 Mbps down**, ~46–58 Mbps up |
| Hysteria2 over fastcp, PMTU disabled | ~79–85 Mbps down |
| Hysteria2 over fastcp, old 1424 B cap + PMTU | ~51–58 Mbps (outer packets hit the MTU cliff) |
| **Server memory (RSS)** | **~2.2–2.5 MB** idle → active; v0.3.0 `--mode both` live server measured ~2.4 MB |
| **Client memory (RSS)** | **~1.0–1.8 MB** |
| **Server CPU** | **~0–4% of one core** at 110–150 Mbps down; **~3–6%** at 60 Mbps up |
| **Client CPU** | **~48–50%** at 150 Mbps down; **~10–12%** at 60 Mbps up |
| Binary size (v0.3.0) | Linux ~545 KB (`.tar.gz` ~281 KB) · macOS ~500 KB · Windows ~703 KB (static CRT + embedded WinDivert DLL/SYS) |

### Path shaping

The tested path gives a fake-TCP flow a short burst (~150–200 Mbps for ~2 s at 1400–1408 B payload), then settles to **~110–113 Mbps sustained**. Larger outer packets (≥1492 B) fall off a cliff (~62 Mbps). Replacing payloads with TLS-application-data-looking records (`17 03 03 ...`) produced the same sustained ~112 Mbps, and a patterned payload produced ~110 Mbps, so this shaping is not simple payload-signature filtering; payload obfuscation alone does not remove it. Real TCP (Snell direct, 337–340 Mbps) and real UDP (Hysteria2 direct, up to ~460 Mbps) are not subject to this fake-TCP shaping.

**Multi-flow test:** two concurrent fastcp flows from the same client each got ~83 Mbps for the first 2 s and then ~54 Mbps each — **~107 Mbps total sustained**, essentially the same as one flow's ~110–113 Mbps. The shaping is aggregate on this path; adding flows does not increase throughput.

### ICMP mode

ICMP mode uses the same batched event loop, AES-256-GCM cryptography, replay window, and 1400 B payload cap as fake-TCP, with smaller outer packets (1464 B max) and no ACK packets. Throughput in practice depends heavily on the path's ICMP rate limits and provider policies and was not benchmarked on the test path; use `--stats` to measure your own server/client link.

### Comparison with udp2raw

**Measured comparison (same server link):**

| Path | Download | Upload |
|---|---|---|
| **fastcp fake-TCP**, 1400 B payload, 8 s sustained | **~110–113 Mbps** | ~58–69 Mbps (line-limited) |
| **fastcp fake-TCP**, 1400 B payload, short burst | **150 → 150, 200 → 181 Mbps** (~2 s) | 60 → 60 Mbps |
| **Hysteria2 over fastcp**, 1400 B cap, PMTU enabled | **~85–94 Mbps** | ~46–58 Mbps |
| `udp2raw` raw, 1200 B payload | 143 Mbps | ~80 Mbps |
| `udp2raw` raw, 1400 B payload | 83 Mbps | ~0 Mbps (MTU cliff) |
| Snell (KCP) inside `udp2raw` | 58.9 / 53.5 Mbps | 51.7 / 37.9 Mbps |
| Hysteria2 (QUIC) inside `udp2raw` | 53.5–56.8 Mbps | 53.3–71.6 Mbps |
| Snell direct (real TCP, no tunnel) | 337–340 Mbps | 51–82 Mbps |
| Hysteria2 direct (real UDP, no tunnel) | up to ~460 Mbps | line-limited |

**Where fastcp wins:**

- **~2× higher sustained download** for real tunneled protocols: Hysteria2/Snell inside `udp2raw` top out around **~55–59 Mbps**, while fastcp reaches **~110–113 Mbps** sustained (and ~150–180 Mbps in short bursts, roughly **3×**).
- **Hysteria2 throughput**: **~85–94 Mbps** over fastcp versus **~53–57 Mbps** over `udp2raw` on the same link.
- **No packet-size cliff at the chosen cap**: `udp2raw` raw throughput collapses from 143 Mbps at 1200 B payload to 83 Mbps down / ~0 Mbps up at 1400 B on this path. fastcp caps payloads at 1400 B (outer 1476 B TCP / 1464 B ICMP), safely below the cliff.
- **CPU efficiency**: `udp2raw` saturated **99–110% of one core** on the server during raw downloads and ~116% on the Mac client during uploads (single-core CPU-bound, software AES-CBC + HMAC-SHA1, per-packet raw socket work, limited batching). fastcp uses **~0–4% of one core** on the server at 110–150 Mbps down and **~3–6%** at 60 Mbps up, thanks to batched syscalls and hardware AES-GCM.
- **Memory**: fastcp server RSS stays around **2.2–2.5 MB** even with active sessions.

**Important caveats:**

- On raw transport-only throughput at 1200 B payload, `udp2raw` reached **143 Mbps download** on the test link, higher than fastcp's sustained ~110–113 Mbps shaped ceiling (fastcp's short burst is ~150–200 Mbps). The fastcp advantage is largest with real tunneled protocols, where `udp2raw` is CPU/buffering-limited, and because fastcp avoids the 1400 B MTU cliff.
- Upload results are **mixed/comparable**, not uniformly better: Hysteria2 over fastcp measured ~46–58 Mbps up versus ~53–72 Mbps over `udp2raw`, and raw `udp2raw` at 1200 B reached ~80 Mbps. Upload is close to the test line's 60–80 Mbps ceiling in both cases.
- The test path imposes fake-TCP shaping around ~110–113 Mbps; other networks may allow more, and ISP ICMP rate limits may make ICMP mode slower or unusable while fake-TCP works (or vice versa). Treat the numbers as comparative measurements on one link, not universal guarantees.

**Why udp2raw was the bottleneck:**

1. **Single-core CPU saturation** — per-packet raw socket handling, software AES-CBC + HMAC-SHA1, extra copies, and limited batching.
2. **Packet-size cliff** — outer packets above roughly 1375–1400 B lost throughput sharply on the test path.
3. **Tunnel-in-tunnel overhead** — Snell/KCP and Hysteria2/QUIC add their own ACK, retransmit, and congestion-control reactions on top of outer drops, capping them around 55–60 Mbps inside `udp2raw`.

fastcp removes bottlenecks (1) and (2) with batched syscalls, hardware AES-GCM, keyed-BLAKE3 authentication without extra packets, compact session state, and MTU-safe sizing. The remaining ~110–113 Mbps sustained ceiling on this link is path shaping, not fastcp CPU or crypto.

---

## Security Notes

- **Pre-shared key model**: all security derives from `--key`. Use a long random secret (for example, `openssl rand -hex 24`). Anyone who knows the key can use the tunnel; there is no per-user authentication or accounting.
- **Cryptography**: AES-256-GCM provides per-datagram confidentiality and integrity; monotonic counters prevent replay (1024-packet sliding window) and are paired with BLAKE3-keyed handshake material for peer authentication. There is **no forward secrecy** (static PSK); rotate the key if it leaks.
- **Handshake binding**:
  - Fake-TCP handshake material excludes IP addresses and ports (v2), supporting NAT and upstream source-port rewriting. Legacy v1 handshakes remain accepted for compatibility.
  - ICMP handshakes bind `(ts_c, ts_s, session_id)` and the PSK, not IP addresses or echo id/seq, so NAT rewrites do not break sessions.
- **Traffic visibility**: fake-TCP looks like TCP to simple filters but does not guarantee stealth against deep packet inspection. ICMP headers (type/code/id/seq) and packet sizes are visible just like TCP headers; ICMP is not inherently stealthier. Use payload-level obfuscation such as Hysteria2 Salamander if DPI resistance is needed.
- **Kernel suppression**: on Linux servers, do not omit the DROP rules; otherwise the kernel can answer with RSTs or ICMP echo replies instead of or alongside fastcp. Windows uses WinDivert to drop matching inbound packets before the stack.
- **Privileges**: raw packet I/O requires root/Administrator. Run fastcp on a dedicated host/VM or under a dedicated service account with only the required capabilities. Protect the key and service unit file.
- **No reliability layer**: fastcp forwards UDP datagrams without retransmission, duplication, or FEC. Packet loss passes through to the inner protocol; use a reliable inner protocol (QUIC/Hysteria2/TCP) or tolerate loss. Under overload, kernel socket buffers can still drop packets; Linux requests 1 MiB buffers with `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` when permitted.

---

## Limitations

- IPv4 only; no IPv6 transport. Inner UDP payloads are treated as opaque bytes.
- Inner UDP datagrams larger than **1400 B** are dropped to keep outer packets MTU-safe (1476 B fake-TCP / 1464 B ICMP). Configure inner protocols such as Hysteria2/QUIC PMTU accordingly.
- One UDP target (`--target`) per server process; one fake-TCP port per server process; one ICMP endpoint per server process. ICMP has no L4/logical port parameter yet (reserved bytes are kept zero for a future extension).
- Each client process uses one transport (`tcp` or `icmp`); the server can serve both with `--mode both`.
- Linux server requires iptables/nftables rules to suppress kernel RSTs and ICMP echo replies; macOS requires root (`/dev/bpf*`); Windows requires Administrator.
- No forward secrecy, per-client keys, traffic shaping, or QoS.
- Payload obfuscation is not implemented; use the obfuscation features of the tunneled protocol.
- Windows backend is cross-compiled with MSVC and compile-checked, but has not yet been runtime-tested on a physical Windows host in this development environment.
- `fastcp` is a transport tunnel, not a full VPN; pair it with Hysteria2, WireGuard, or another VPN/protocol for authentication, routing policy, and reliable transport as needed.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Client prints `no IPv4 address on <dev>` / `no IPv4 adapter matches` / `could not auto-detect` | Wrong interface/adapter selector. Leave `dev = auto`, or use an explicit interface (`en5`/`eth0`), a local IPv4 address, or a Windows adapter substring (`Wi-Fi`, `Ethernet`, `Realtek`). |
| Nothing works, no handshake | Allow **TCP `<port>`** for fake-TCP and **ICMP Echo Request** for ICMP in the provider firewall. Make sure the server has the matching iptables DROP rules and the client `--mode` matches the server (`tcp`/`icmp`, or server `both`). |
| ICMP mode: works locally but not over the Internet, or ping to server fails | Provider/firewall blocks inbound ICMP Echo Request. Also ensure no old `udp2raw` ICMP service/rules conflict with fastcp, and the server has `iptables -I INPUT -p icmp --icmp-type echo-request -j DROP` so the kernel does not answer instead of fastcp. Ping to the server not responding is expected while this rule is active; test with a fastcp ICMP client instead. |
| ICMP mode: Linux client sees unexpected ICMP replies | The local kernel may also reply if traffic loops locally; fastcp rejects mismatched/corrupt replies cryptographically. A real remote server with the DROP rule suppresses kernel replies. |
| Handshake works then stalls after ~128 KiB | Use a current build (ACK-only data packets, window 64240, cumulative ACKs). Old PSH + small-window framing triggers a middlebox stall on some paths. |
| Server does not see any packets | Wrong `--dev`, missing root/Administrator privileges, or on Windows a WinDivert load failure. Set `FASTCP_DEBUG=1` on the client and check `journalctl -u fastcp -f` on the server. |
| Low throughput inside Hysteria2 | Keep inner UDP payload ≤ 1400 B. Enable PMTU; in mihomo use integer `up: 50`, `down: 120`–`140` rather than strings or very high values. |
| Throughput collapses to ~60 Mbps with large packets | Outer packets near 1500 B exceed a 1492 B path MTU. Use the current build (1400 B cap → 1476 B outer fake-TCP / 1464 B ICMP). |
| Two fake-TCP clients behind the same NAT confuse sessions | Give each client a different `--sport` / `sport` value. |
| Windows client disconnects after ~45 s idle (`no inbound traffic for 45s, re-handshaking`) | Fixed in v0.2.3+ with encrypted zero-length keepalives. Update both client and server. With `FASTCP_DEBUG=1`, `raw rx 1 packets` every ~2 s means keepalives arrive; none means security software/network path is dropping them. |
| Windows: `WinDivertOpen ... Administrator privileges required (error 5)` | Run `fastcp.exe` as Administrator (accept the UAC prompt or use an Administrator terminal). |
| Windows: `cannot create WinDivert directory` / `cannot load embedded WinDivert.dll` | `%LOCALAPPDATA%` is not writable (locked-down profile or antivirus). Check permissions/AV; files extract to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`. |
| Windows: `ERROR_DRIVER_BLOCKED (1275)` / `invalid digital signature (577)` / `BFE disabled (1753)` | Blocked by security software/VM policy, driver signature enforcement, or disabled Base Filtering Engine. Enable BFE or allow the signed WinDivert driver. |
| Windows: `adapter ... is ambiguous` | Use an explicit local IPv4 address (for example `dev = 192.168.1.50`) or a more specific adapter description from the printed list. |
| Linux server sends RST / connection reset | Add the fake-TCP iptables DROP rule and keep it in the systemd unit `ExecStartPre`. |
| Linux ICMP mode: kernel replies instead of fastcp | Add `iptables -I INPUT -p icmp --icmp-type echo-request -j DROP` and make sure it runs before `fastcp` traffic is processed. |

---

## Building from Source

### Prerequisites

- Rust 1.77 or newer (see `rust-version` in [`Cargo.toml`](Cargo.toml)).
- Linux or macOS build host; Cargo.

### Native build

```bash
cargo build --release
cargo test --release
```

Output: `target/release/fastcp`.

### Cross-compile for Linux x86_64 (from macOS)

[`zigcc-linux.sh`](zigcc-linux.sh) wraps Zig's C compiler as the linker:

```bash
chmod +x zigcc-linux.sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/zigcc-linux.sh" \
  cargo build --release --target x86_64-unknown-linux-gnu
```

Output: `target/x86_64-unknown-linux-gnu/release/fastcp`.

### Cross-compile for Windows x86_64 with MSVC (from macOS/Linux)

Official Windows releases use the MSVC toolchain with a static CRT. No MinGW runtime, VC++ redistributable, or Npcap is needed on the target machine.

```bash
./scripts/build-windows.sh
```

The script installs `cargo-xwin` and the `x86_64-pc-windows-msvc` target if missing, builds with `RUSTFLAGS="-C target-feature=+crt-static -C link-arg=/ignore:4099"`, compiles the UAC manifest/resources, and packages `dist/fastcp-v0.3.0-windows-x86_64.exe` + `.zip`.

Requirements:

- `rustup` + `cargo-xwin` (installed automatically by the script if missing).
- LLVM tools: `clang-cl`, `llvm-lib`, `llvm-windres` (`lld-link` optional; falls back to the toolchain `rust-lld`). On macOS: `brew install llvm` (tested with `llvm@22`, found automatically under `/opt/homebrew/opt/llvm@*/bin`); on Debian/Ubuntu: `apt install clang llvm`.
- `build.rs` compiles `windows/fastcp.rc` and `windows/fastcp.exe.manifest` for the `requireAdministrator` UAC manifest. (`WINDRES` overrides the resource compiler.) See [`docs/platform-backends.md`](docs/platform-backends.md#windows-cross-build-scriptsbuild-windowssh) for details and the native-Windows build note.

### Release artifacts (v0.3.0)

| Asset | Contents |
|---|---|
| `fastcp-v0.3.0-linux-x86_64` / `.tar.gz` | Linux x86_64 binary (`fastcp`, `fastcp.conf.example`, `README.md`, `LICENSE`) |
| `fastcp-v0.3.0-macos-arm64` / `.tar.gz` | macOS arm64 binary (`fastcp`, `fastcp.conf.example`, `README.md`, `LICENSE`) |
| `fastcp-v0.3.0-windows-x86_64.exe` / `.zip` | MSVC static-CRT Windows binary with embedded WinDivert 2.2.2 + `fastcp.conf.example` + licenses/notices |
| `SHA256SUMS` | SHA-256 checksums for the release assets |

---

## Contributing

Contributions are welcome — bug reports, platform testing (especially on physical Windows hardware), documentation fixes, and pull requests.

- **Questions and bugs**: open an issue on the [issue tracker](https://github.com/tje3d/fastcp/issues).
- **Before submitting a PR**: run `cargo test --release` and `cargo build --release`, keep changes consistent with the existing code style, and update the README or config example if you change behavior or flags.
- **Protocol or wire-format changes**: state clearly whether they are backward compatible; legacy handshake compatibility is intentional and should be preserved unless there is a strong reason.

---

## License

MIT License — see [`LICENSE`](LICENSE).

Copyright (c) 2027 Moein Porkamel

### Third-party notices

- **WinDivert 2.2.2** (`WinDivert.dll`, `WinDivert64.sys`) — Copyright (c) Basil; dual-licensed under **LGPLv3 / GPLv2**. Unmodified official x64 binaries are stored in [`third_party/windivert/`](third_party/windivert/) (see [`NOTICE.md`](third_party/windivert/NOTICE.md), [`LICENSE`](third_party/windivert/LICENSE), [`SHA256SUMS`](third_party/windivert/SHA256SUMS)), embedded into `fastcp.exe`, and extracted alongside the LGPL license to `%LOCALAPPDATA%\fastcp\windivert-2.2.2\`. Source: <https://github.com/basil00/WinDivert>.
- No Npcap/WinPcap code or binaries are included or required.
