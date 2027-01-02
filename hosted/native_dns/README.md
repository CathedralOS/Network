# Native Encrypted DNS (DoT, DoH, DoQ — pure Omega)

`hosted/native_dns` implements all three modern encrypted DNS transports in
100% pure Omega with zero OpenSSL, zero `libsoup`, zero `libquiche`, and zero
`libc` (`ldd` reports `not a dynamic executable`):

- **DNS-over-TLS ([`dot.omg`](dot.omg), RFC 7858):** Drives 2-byte
  length-prefixed DNS messages over
  [`hosted/native_https/tls13_channel.omg`](../native_https/tls13_channel.omg),
  reusing a single authenticated TLS 1.3 connection across CNAME follow-ups.
- **DNS-over-HTTPS ([`doh.omg`](doh.omg), RFC 8484):** Drives both `POST`
  (`Content-Type: application/dns-message`) and `GET` (`?dns=<base64url>` via
  [`protocols/dns/doh.omg`](../../protocols/dns/doh.omg)) over
  [`hosted/native_https/client.omg`](../native_https/client.omg) (HTTP/1.1 or
  HTTP/2 `ALPN h2`), reusing a single persistent HTTPS connection across CNAME
  follow-ups and rejecting non-200 status codes or missing/wrong/duplicate
  `Content-Type` headers.
- **DNS-over-QUIC ([`doq.omg`](doq.omg), RFC 9250):** Drives `ALPN "doq"` over
  pure-Omega [`clients/quic_native`](../../clients/quic_native/) (QUIC v1/v2),
  enforcing RFC 9250 §4.2.1 `QID == 0` and 2-byte length framing via
  [`protocols/dns/doq.omg`](../../protocols/dns/doq.omg) across sequential
  bidirectional streams (`0, 4, 8, ...`) on one authenticated QUIC connection
  with linear `DatagramHandle` socket cleanup.

All three transports require explicit trust anchors (Ed25519, ECDSA P-256,
ECDSA P-384, or RSA 2048..4096), explicit UTC certificate validity timestamps,
explicit handshake entropy, and exact grant/peer pinning before opening any
socket.

## Verification

```bash
make -f tests/native_dns/Makefile check
make -f tests/native_dns/Makefile trace
```
