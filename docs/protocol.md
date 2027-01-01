# Protocol and design notes

Design rationale for the fastcp wire protocol, client relay behavior, and framing choices.
For the packet layouts and handshake diagrams, see the [README](../README.md#how-it-works).

## Payload cap and MTU safety

`MAX_UDP_PAYLOAD` is 1400 B so the outer IPv4 packet stays within 1476 B for fake-TCP
(20 IP + 32 TCP + 8 counter + 1400 payload + 16 tag) and 1464 B for ICMP
(20 IP + 8 ICMP + 12 fastcp header + 8 counter + 1400 payload + 16 tag).

Many paths (PPPoE, tunnels) have an effective MTU below 1500 B. Lab measurements on the
target path collapsed from ~113 Mbps at 1408 B payload (1484 B outer) to ~62 Mbps at
1416 B payload (1492 B outer), so 1400 B leaves a safe margin while retaining ~99%
efficiency.

## ICMP packet layout

IPv4 Echo Request (type 8) travels client -> server; Echo Reply (type 0) travels
server -> client. After the 8-byte ICMP echo header, the payload is:

- 12-byte fastcp ICMP header: magic/version (1 B), flags (1 B), reserved (2 B, kept zero
  for a future logical port), `session_id` (8 B).
- Handshake body (12 B): `tsval_c` (4 B), `tsval_s` (4 B), `auth_token` (4 B).
- Or data body: counter (8 B) + ciphertext + 16-byte GCM tag.

ICMP handshake packets are 52 B; data and keepalive packets start at 64 B.

## Handshake binding and NAT

Fake-TCP handshake material (v2) excludes IP addresses and ports. Without that, NAT/CPE
source-port rewriting would make the server derive a different ISN/session key than the
client and silently drop legitimate handshakes. Legacy v0.1.x port-bound handshakes are
still accepted for compatibility.

ICMP handshake material is domain-separated from fake-TCP (different label plus
`session_id` binding), so the two schemes never share key material even if the same
`tsval_c`/`tsval_s` pair is reused. The client picks a random 64-bit `session_id` and a
fixed, non-zero echo `id`/`seq` for the lifetime of the process. Keeping the echo
`id`/`seq` fixed lets the Windows/macOS kernel filters match `icmp.Body == id<<16 | seq`
without reinstalling filters; the server always replies to the latest authenticated
`id`/`seq` it observed for the session, which preserves NAT/conntrack rewrites.

## Replay window

`ReplayWindow` is a 1024-bit ring. Sequence `max - d` lives at bit position
`(pos + 1024 - d) & 1023`. Advancing `max` by the common 1-packet step is O(1) without
shifting the whole window; larger advances clear only the newly skipped bits, which must
be empty.

## Keepalives

Idle keepalives are encrypted zero-length data packets every 2 seconds rather than bare
ACK-only packets. Some Windows firewall/WFP paths drop payload-less TCP ACKs, which
caused idle Windows clients to hit the 45-second "no inbound traffic" timer and
re-handshake. Old peers already decrypt these packets, skip the zero-byte UDP send, and
refresh `last_rx`, so the change is backward compatible.

On the server, sending a keepalive must not refresh `last_activity`; otherwise dead
sessions would never expire.

## Client relay

- The local UDP socket towards the tunneled application is `connect()`ed once the peer is
  known, so reply datagrams use `send` without a per-packet destination lookup and
  receive filtering is cheaper.
- To preserve the behavior where a restarted local application comes from a new ephemeral
  port, a connected socket is rebound unconnected after 2 s without local receive
  traffic, then the next packet discovers the new peer. `AF_UNSPEC` disconnect is not
  portable (notably on macOS), hence the rebind. The last peer is kept so
  downstream-only traffic can still be delivered via `send_to` until the local app sends
  a packet and is re-connected.
- The client sends cumulative ACKs for received data. This matches real TCP behavior and
  keeps DPI/stateful middleboxes happy; without them the downlink stalls after roughly
  106 packets.
- Handshake retry runs every 300 ms; after a longer failure the client re-rolls the
  handshake state instead of retrying stale material.
