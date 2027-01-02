# Pure-Omega Native HTTPS/1.1 + HTTPS/2 Client (zero OpenSSL, zero `libsoup`, zero FFI)

[`client.omg`](client.omg) and [`tls13_channel.omg`](tls13_channel.omg) provide a
100% pure-Omega hosted HTTPS/1.1 and HTTPS/2 client over Linux `x86_64` built
directly from Network's own formally verified protocol state machines —
**zero `ForeignCodeExecution`, zero OpenSSL (`libssl`/`libcrypto`), zero
`libsoup-3.0`/`libglib-2.0`, zero `libc`, and zero ambient clock, RNG, or
filesystem reads**:

- **Grant & URL boundary (`client.omg`):** `execute`, `request_http11`, and
  `request_http2` validate the canonical HTTPS origin grant via
  [`protocols/url`](../../protocols/url/), explicit numeric endpoint grants and
  target port match via [`clients/racing`](../../clients/racing/), HTTP method
  token syntax, extra-header framing (with RFC 9113 §8.2.2 forbidden-header
  refusal for HTTP/2), typed trust anchor (`KEY_KIND_ED25519`,
  `KEY_KIND_P256`, or `KEY_KIND_RSA` 2048..4096-bit), and a shared monotonic deadline.
- **Dialer:** [`hosted/racing`](../racing/) races approved IPv4/IPv6 candidates
  and guarantees socket closure on every return path.
- **Pure-Omega TLS 1.3 transport (`tls13_channel.omg`):** Drives
  [`clients/tls13`](../../clients/tls13/) (`client_begin_dual_ecdh`, offering
  both X25519 + NIST P-256 `secp256r1` ECDHE in 1 RTT, Ed25519 + ECDSA P-256
  `0x0403` + RSASSA-PSS `0x0804`/`0x0805` 1- and 2-cert CA→intermediate→leaf
  chains, and all three RFC 8446 AEAD cipher suites) directly over `{system}`
  `ConnectedFlow` with strict monotonic readiness polling, explicit UTC validity
  checks, explicit caller entropy, O(1) stack buffers (`ChannelBuffers`),
  mandatory ALPN `"h2"` enforcement for HTTP/2, and zero plaintext release
  before full handshake authentication (`STATE_ESTABLISHED` +
  `cert_verified == 1` + `cv_verified == 1` + `time_verified == 1`).
- **HTTP/1.1 & HTTP/2:** Drives [`clients/http/streaming.omg`](../../clients/http/streaming.omg),
  [`clients/http/server.omg`](../../clients/http/server.omg), and
  [`clients/http/http2/session.omg`](../../clients/http/http2/session.omg) for
  full-method (`GET`, `HEAD`, 24 KiB streaming `POST`, `PUT`, `DELETE`)
  requests over TLS 1.3.
- **Persistent connection reuse (`open` / `send` / `close`):** Caller-owned
  `SessionState` + linear `ConnectionHandle` (compile-time socket-leak
  prevention) reuse one authenticated TLS 1.3 connection across sequential
  HTTP/1.1 keep-alive requests (honoring server `Connection: close` retirement)
  or sequential odd HTTP/2 streams (`1, 3, 5, ...` via `next_request`,
  preserving HPACK dynamic table state and connection flow-control windows)
  while enforcing strict origin pinning on every request.

Verify live against non-root `nginx` serving 2-cert ECDSA P-256 and RSA-2048
chains (including single-connection `$connection_requests` keep-alive and HTTP/2
multi-stream reuse plus the `ldd` static-ELF `not a dynamic executable` check
under a strict 3 MiB stack) with `make -f tests/native_https/Makefile check`.
