# Pure-Omega Hosted WebSocket over TLS 1.3 (`hosted/native_wss`)

100% pure-Omega RFC 6455 WebSocket client running directly over pure-Omega TLS 1.3
([`hosted/native_https/tls13_channel.omg`](../native_https/tls13_channel.omg)) and
[`{system}`] sockets:

- **Zero `ForeignCodeExecution`**, **zero `libsoup-3.0`**, **zero GLib**, **zero OpenSSL**,
  **zero `libc`** (`ldd` reports `not a dynamic executable`), and **zero `FilesystemContentRead`**.
- **Explicit authority & boundaries:** caller supplies the canonical `wss://<authority>` grant,
  pinned IPv4/IPv6 `race::Candidate` matching the URL port, `SecurityPolicy` trust anchor
  (Ed25519, ECDSA P-256, ECDSA P-384, or RSA-2048..4096 1-/2-cert chains), explicit UTC validity
  timestamp, explicit TLS 1.3 + WebSocket nonce + frame-mask seed entropy, and monotonic timeout.
- **Full RFC 6455 client discipline:**
  - Derives `Origin: https://<authority>` from the validated `wss://` URL and verifies exact
    `101 Switching Protocols`, `Connection: Upgrade` (no `close`), `Upgrade: websocket`,
    case-sensitive `Sec-WebSocket-Accept`, no unsolicited extensions, and optional exact
    case-sensitive `Sec-WebSocket-Protocol` (`protocol_to`).
  - Masks every outbound client frame with fresh per-frame SplitMix64-derived masks, validates
    outbound UTF-8 text and RFC 6455 close codes, rejects masked server frames (§5.1) and
    invalid UTF-8, reassembles fragmented server messages up to 16 KiB, automatically echoes
    server `PING` frames with masked `PONG` even mid-fragmentation, and drives clean client-
    and peer-initiated `CLOSE` handshakes.

## Route

- Entry points: [`run_to`](client.omg) and [`protocol_to`](client.omg).
- Opening handshake: [`clients/websocket/opening.omg`](../../clients/websocket/opening.omg).
- Frame codec & message state: [`protocols/websocket/wire.omg`](../../protocols/websocket/wire.omg),
  [`protocols/websocket/messages.omg`](../../protocols/websocket/messages.omg).
- Live peer verification: [`tests/native_wss/Makefile`](../../tests/native_wss/Makefile)
  (`make -f tests/native_wss/Makefile trace`).
