# Pure-Omega Static WebSocket over HTTP/2 (RFC 8441 + TLS 1.3)

[client.omg](client.omg) opens one or two multiplexed RFC 8441 Extended CONNECT
WebSocket tunnels (`:method = CONNECT`, `:protocol = websocket`) over **one
fresh pure-Omega TLS 1.3 connection** requiring ALPN `h2`. It never falls back
to HTTP/1.1, never speaks TLS 1.2, never resolves DNS implicitly, and never
sends application bytes before ALPN `h2` and CA/SAN/UTC verification succeed.

## Authority boundary

- **Zero C libraries:** Zero `ForeignCodeExecution`, zero `FilesystemContentRead`,
  zero OpenSSL (`libssl`/`libcrypto`), zero `libsoup-3.0`, zero `libc`
  (`ldd` == `not a dynamic executable`).
- **Explicit policy and entropy:** Callers supply a pre-authorized numeric
  `Candidate` endpoint, explicit `SecurityPolicy` (Ed25519 / ECDSA P-256 /
  ECDSA P-384 / RSA-2048..4096 `TrustAnchor`, explicit UTC timestamp, preferred
  TLS 1.3 AEAD cipher suite, and ECDHE entropy), and explicit `mask_entropy`
  (4 bytes per outbound masked WebSocket frame, up to `MAX_MASK_ENTROPY = 1024`).
- **Pure application callbacks:** Implement [`Application`](application.omg)
  with `reaches none`. Stream `1` corresponds to `grant`/`requested` and stream
  `3` corresponds to `second_grant`/`second_requested`.

## Verification

Run `make -f tests/native_wss2/Makefile check` (or `trace` with `strace` socket
accounting) to verify multiplexed streams, fragmented UTF-8 straddling a `PING`
and sibling stream reply, subprotocol negotiation, 2-cert ECDSA P-256/P-384 &
RSA-2048 chains, IPv4 & IPv6, `SETTINGS_ENABLE_CONNECT_PROTOCOL` refusal,
no-ALPN zero-premature-bytes refusal, TLS 1.2 refusal, CA/UTC/SAN refusals, and
exact socket closure under `ulimit -s 3072`.
