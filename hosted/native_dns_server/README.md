# Pure-Omega Static Authoritative DNS Server (`hosted/native_dns_server`)

100% pure-Omega authoritative DNS server (`network_native_dns_server`) serving one shared `clients/dns/server.omg::Zone` over **all five production DNS transports** with **zero OpenSSL, zero `libsoup`, zero `libquiche`, zero `libc`, zero `ForeignCodeExecution`, and zero `FilesystemContentRead`**:

- **Plain UDP (RFC 1035):** `udp_tcp_dot.omg::serve_udp` over `{system}` datagrams.
- **Plain TCP (RFC 1035 §4.2.2 / RFC 7766):** `udp_tcp_dot.omg::serve_tcp` with persistent multi-query 2-byte big-endian length framing.
- **DNS-over-TLS (RFC 7858 DoT):** `udp_tcp_dot.omg::serve_dot` directly over pure-Omega TLS 1.3 (`hosted/native_server/tls13_server.omg`, `SERVER_ALPN_DOT` negotiating `ALPN dot`, ECDSA P-256 & P-384, persistent multi-query framing, clean `close_notify`).
- **DNS-over-HTTPS (RFC 8484 DoH):** `doh.omg::serve_doh` delegating directly to `hosted/native_server/server.omg::serve` (HTTPS/1.1 & HTTP/2 `ALPN h2`) with `POST /dns-query` (`application/dns-message` enforcement, `415`/`400` refusals), `GET /dns-query?dns=<base64url>` (`protocols/dns/doh.omg::decode_get_target` canonical Base64URL enforcement, `400`/`404`/`405` refusals), and `200 OK` `application/dns-message` replies.
- **DNS-over-QUIC (RFC 9250 DoQ):** `doq.omg::serve_doq` directly over pure-Omega QUIC v1 (`clients/quic_native/session.omg`, `ALPN doq` enforcement, RFC 9000 §14.1 1200-byte anti-amplification, persistent sequential bidirectional streams `0, 4, 8, ...`, `protocols/dns/doq.omg::{decode_question, encode_response}` enforcing `QID == 0`, `DOQ_PROTOCOL_ERROR (0x2)` `CONNECTION_CLOSE` on non-zero QID or malformed framing, and immediate new-peer Initial handoff).

## Verification

Run from the repository root:

```bash
make -f tests/native_dns_server/Makefile check
```

Verifies `ldd` == `not a dynamic executable` on both server and client fixtures under `ulimit -s 3072` against both external tools (`curl --tlsv1.3 --http1.1/--http2`, Python `socket`/`ssl`/`aioquic` DoQ) and our 100% static pure-Omega [`hosted/native_dns`](../native_dns/) client (zero C libraries on either side) across IPv4/IPv6 and ECDSA P-256/P-384.
