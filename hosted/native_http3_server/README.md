# Native HTTP/3 Server (Pure-Omega QUIC v1 + RFC 9114)

A 100% pure-Omega hosted HTTP/3 over QUIC v1 server backed directly by
[`clients/quic_native`](../../clients/quic_native/),
[`protocols/http3`](../../protocols/http3/), and `{system}/network` UDP
datagrams — **zero `ForeignCodeExecution`, zero `libquiche`, zero OpenSSL,
zero `libc`, and zero ambient filesystem, clock, or entropy access.**

## Capabilities

- **QUIC v1 + TLS 1.3 server handshake (`ALPN h3`):** supports Ed25519,
  ECDSA P-256 (`0x0403`), and ECDSA P-384 (`0x0503`) leaf certificates with
  X25519 ephemeral key exchange derived per connection via SHA-256 from
  caller-supplied seed entropy, RFC 9000 §14.1 1200-byte anti-amplification
  enforcement, coalesced `[Initial || Handshake || 1-RTT]` client flights,
  `HANDSHAKE_DONE`, and `KeyUpdate`.
- **RFC 9114 HTTP/3 + gRPC server:** emits the server unidirectional control
  stream (`0x00` + `SETTINGS`), validates client control streams via
  [`protocols/http3/server.omg`](../../protocols/http3/server.omg) (refusing
  duplicate `SETTINGS` or illegal frames with `H3_FRAME_UNEXPECTED`), decodes
  client bidirectional request streams (`HEADERS` + multi-frame `DATA` with
  sliding `MAX_STREAM_DATA` / `MAX_DATA` flow-control updates), and encodes
  QPACK response `HEADERS`, multi-packet streaming `DATA`, and optional
  trailing `HEADERS` (e.g. `grpc-status: 0`) with stream retirement so
  persistent connections serve many sequential requests.

## Route

- [`build.omg`](build.omg): package recipe (`network_native_http3_server`) with
  only `{system}` time and UDP datagram services.
- [`server.omg`](server.omg): public `ServerConfig`, `H3Request`, `H3Response`,
  `H3Handler<State>`, and `serve_loop` entry point.
- Verified live against both external `aioquic` and pure-Omega
  [`hosted/native_http3`](../native_http3/) clients (zero C libraries on
  either side) in [`tests/native_http3_server`](../../tests/native_http3_server/).
