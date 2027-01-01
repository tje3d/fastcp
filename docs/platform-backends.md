# Platform backends

Implementation details for the Linux, macOS, and Windows raw I/O backends and the Windows
cross-build recipe. See the [README](../README.md#platform-support) for the support matrix.

## Socket buffers and latency

`SOCKET_BUFFER_BYTES` is 1 MiB (down from an earlier 4–8 MiB) to limit worst-case
queueing latency under load: at 110 Mbps, 1 MiB is roughly 70 ms of buffered data while
still absorbing several batches of 64 x 1500 B packets. Per-session server UDP sockets
also multiply by session count, so smaller buffers save kernel memory as well.

### Linux SO_*BUF clamping

Linux clamps `SO_RCVBUF`/`SO_SNDBUF` to `net.core.rmem_max`/`wmem_max` (often only
~212 KB), which drops bursts before the userspace loop can drain them. The backend tries
the `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` variants first (requires `CAP_NET_ADMIN`; fastcp
runs as root) so the requested multi-megabyte buffers actually take effect, then falls
back to the regular options.

### Linux raw I/O

RX uses `AF_PACKET` `SOCK_DGRAM` bound to the interface, batched with `recvmmsg`
(1 MiB socket buffer). TX uses `AF_INET` `SOCK_RAW` + `IPPROTO_RAW` + `IP_HDRINCL`,
batched with `sendmmsg`. Raw capture happens before netfilter, so kernel-suppression
DROP rules do not block fastcp.

## macOS backend

- RX uses `/dev/bpf*` in immediate mode with a kernel BPF filter for the enabled
  transport(s): TCP destination/source port and/or ICMP type 8 (server) or type 0 plus
  the expected echo body (client). Multiple records per `read()` are supported using the
  18-byte BPF record header.
- The BPF buffer length is 512 KiB (`1 << 19`), which bounds queueing latency to roughly
  25 ms at 110 Mbps while still holding a burst. It must be set via `BIOCSBLEN` before
  `BIOCSETIF`.
- Filter offsets assume Ethernet + a fixed 20-byte IPv4 header; fastcp never emits IP
  options.
- Classic BPF opcodes used: `LD H ABS=0x28`, `LD W ABS=0x20`, `LD B ABS=0x30`,
  `JEQ K=0x15`, `RET K=0x06`.
- TX opens one raw-IP socket per enabled protocol (`IPPROTO_TCP` / `IPPROTO_ICMP`):
  macOS overwrites the IP protocol field with the socket protocol (`IPPROTO_RAW => 255`),
  so a single raw socket cannot carry both. macOS raw IP sockets take the IP header by
  default; `IP_HDRINCL` makes `sendto()` fail with `EINVAL`, so leave it unset and send
  from byte 20 (skipping the IPv4 header).
- ARMv8 AES/PMULL backends are enabled via `.cargo/config.toml`; without the cfgs,
  aarch64 builds silently fall back to software AES/GHASH.

## Windows backend (WinDivert)

`WinDivert.dll` and `WinDivert64.sys` from `third_party/windivert/` are compiled into the
executable with `include_bytes!` and extracted to
`%LOCALAPPDATA%\fastcp\windivert-2.2.2\` on first use. `WinDivertOpen()` auto-loads the
signed driver on demand (Administrator required). No Npcap, SDK, import library, or
separate installer is needed.

### Receive path

- A background thread blocks in `WinDivertRecvEx()` (batched up to 64 packets) and feeds
  a queue drained by `recv_packets()`.
- Each push signals an event that `wait_io()` waits on together with per-UDP-socket WSA
  events via `WaitForMultipleObjects`, so inbound tunnel packets wake the main loop
  immediately.
- Captured inbound packets are dropped by WinDivert, so the Windows TCP stack never sees
  them and never sends RSTs (no iptables rule required).
- `RxState` pools reusable packet buffers: the RX thread copies into pooled `Vec`s (no
  per-packet heap allocation after warm-up) and `recv_packets` returns them to the free
  list after use.
- WinDivert handle parameters: `WD_PARAM_QUEUE_LENGTH = 1024`, queue size =
  `SOCKET_BUFFER_BYTES`; failures are ignored.

### Transmit path

`WinDivertSendEx()` batches outbound injections (up to 255 packets per call) with
`WINDIVERT_ADDRESS.Outbound = 1`. The RX handle filter is inbound-only, so injected
outbound packets are never captured by our own RX handle.

- Client filters: RX = inbound `tcp.SrcPort == sport and tcp.DstPort == dport`; TX =
  outbound `tcp.SrcPort == dport and tcp.DstPort == sport`.
- Server filters: RX = inbound `tcp.DstPort == port`; TX = outbound reply direction.
- `WINDIVERT_ADDRESS` layout on x86_64 is 80 bytes: `INT64 Timestamp`; `UINT32
  Layer:8, Event:8, bits...`; `UINT32 Reserved2`; union `{ UINT32 IfIdx; UINT32 SubIfIdx; }`
  padded by `UINT8 Reserved3[64]`. `Outbound` is bit 17 (`WD_OUTBOUND_BIT`).
- An all-zero `WINDIVERT_ADDRESS` is a valid inbound NETWORK-layer address with no
  checksum flags.
- `IpAdapterInfo` layout constants are verified against mingw-w64 `<iptypes.h>` for
  x86_64 (sizeof = 704). WinDivert works at the IP layer, so an explicit local IPv4
  address is sufficient for `dev`.

### Event-driven wait

The previous implementation polled the UDP sockets with a 2 ms `WSAPoll` timeout while
re-checking the RX queue between iterations; Windows quantises that timeout to the
default ~15.6 ms timer tick, adding ~8–10 ms average latency to inbound tunnel packets.
The current event-driven wait wakes immediately on RX packets or readable UDP sockets.

- Index 0 of the handle array is the auto-reset RX event (consumed by the wait itself).
  For a UDP event (index >= 1), enumerate and reset it so it does not stay signaled; the
  next loop iteration confirms readiness with `WSAPoll(0)`.
- `WaitForMultipleObjects` accepts at most 64 handles, and one is the WinDivert RX
  event, leaving 63 UDP sessions (`MAX_UDP_WAIT`). With more than 63 UDP sessions, the
  backend falls back to short polling; socket events stay registered and are reset on
  demand if the count later drops back to <= 63.
- `WSAPoll` errors such as `WSAEINTR` are treated as "no socket ready" and retried.
- `WinDivertSendEx` failures with queue-full/transient error codes are retried briefly
  before giving up.
- If there are no UDP sockets yet (e.g. a server waiting for the first SYN), the loop
  sleeps on the RX event.
- RX error handling: `ERROR_OPERATION_ABORTED`/`ERROR_INVALID_HANDLE` (995/6) means the
  handle was shut down; `ERROR_INSUFFICIENT_BUFFER` (122) re-reads a single oversized
  packet with a 64 KiB buffer.
- One mutex acquisition is taken per WinDivert batch rather than per packet.
- The LGPL notice is extracted alongside the embedded binaries.

## Windows cross-build (`scripts/build-windows.sh`)

Cross-compiles fastcp for Windows (x86-64 MSVC, static CRT) from macOS/Linux using
`cargo-xwin` + `clang-cl`/`llvm-lib`/`llvm-windres` + `lld-link` (or `rust-lld`), with
`-C target-feature=+crt-static` so the exe needs no `VCRUNTIME140.dll` / UCRT
redistributable. `build.rs` compiles `windows/fastcp.rc` + `windows/fastcp.exe.manifest`
with `llvm-windres --target=pe-x86-64` and links the COFF resource object.

Requirements:

- `rustup` (the `x86_64-pc-windows-msvc` target is installed automatically).
- `cargo-xwin` (installed automatically if missing).
- `clang-cl`, `llvm-lib`, and `llvm-windres` from LLVM (macOS: `brew install llvm` or
  `llvm@22`; Debian/Ubuntu: `apt install clang llvm`).
- `lld-link` is optional; the script falls back to `rust-lld` from the active toolchain.

Usage: `./scripts/build-windows.sh` (extra `RUSTFLAGS` are preserved).
`cargo-xwin` looks up its tools by name on `PATH`, so the script exposes them through a
private temporary bin directory. `-C link-arg=/ignore:4099` silences missing-PDB notes
from the xwin MSVC import libraries.

On Windows itself, build natively with Visual Studio Build Tools + LLVM
(`clang-cl`/`llvm-windres`) via
`cargo build --release --target x86_64-pc-windows-msvc`; set `WINDRES` to
`llvm-windres.exe` if it is not in `PATH`.
