# Hosted networking

Choose the narrowest entry that fits the application.

- **Pure-Omega static HTTPS (zero OpenSSL, zero `libsoup`, zero `libc`):** Start
  with [native HTTPS](native_https/) (full-method streaming HTTP/1.1 + HTTP/2
  directly over pure-Omega [clients/tls13](../clients/tls13/) and
  [racing](racing/) with zero `ForeignCodeExecution` and zero
  `FilesystemContentRead`, verified as a static ELF against live `nginx` over a
  2-cert ECDSA P-256 chain in [tests/native_https](../tests/native_https/)).
- **Pure-Omega static HTTP/3 (zero `libquiche`, zero OpenSSL, zero `libc`):**
  Use [native HTTP/3](native_http3/) (RFC 9114 + static QPACK directly over
  pure-Omega [clients/quic_native](../clients/quic_native/) with persistent
  multi-stream reuse, 0-RTT PSK resumption, Retry/Version Negotiation/KeyUpdate,
  and zero `ForeignCodeExecution`, verified as a static ELF against live
  `aioquic` over a 2-cert ECDSA P-256 chain in
  [tests/native_http3](../tests/native_http3/)).
- **Pure-Omega static MQTT 3.1.1 & 5.0 over TLS 1.3 (zero OpenSSL, zero `libc`):**
  Use [native MQTT](native_mqtt/) (MQTT 3.1.1 + 5.0 directly over
  [tls13_channel.omg](native_https/tls13_channel.omg) and
  [clients/mqtt](../clients/mqtt/) with zero `ForeignCodeExecution` and zero
  `FilesystemContentRead`, verified as a 100% static ELF against live
  `mosquitto` TLS 1.3 over IPv4/IPv6 and 2-cert ECDSA P-256, ECDSA P-384, and
  RSA-2048 chains in [tests/native_mqtt](../tests/native_mqtt/)).
- **Pure-Omega static WebSocket over TLS 1.3 (zero `libsoup`, zero OpenSSL, zero `libc`):**
  Use [native WSS](native_wss/) (RFC 6455 opening handshake, `Origin` +
  exact `Sec-WebSocket-Protocol`, masked client frames, fragmented UTF-8/binary
  reassembly, automatic `PING`/`PONG`, and close handshakes directly over
  [tls13_channel.omg](native_https/tls13_channel.omg) with zero
  `ForeignCodeExecution` and zero `FilesystemContentRead`, verified as a 100%
  static ELF across 27 live TLS 1.3 `wsproto` cases in
  [tests/native_wss](../tests/native_wss/)) or [native WSS over HTTP/2](native_wss2/)
  (RFC 8441 Extended CONNECT multiplexed streams over ALPN `h2` +
  [tls13_channel.omg](native_https/tls13_channel.omg) and
  [clients/websocket/http2](../clients/websocket/http2/), verified as a 100%
  static ELF across 20 live Node.js `nghttp2` + `ws` cases in
  [tests/native_wss2](../tests/native_wss2/)).
- **Pure-Omega static EventSource / SSE over TLS 1.3 (zero `libsoup`, zero OpenSSL, zero `libc`):**
  Use [native EventSource](native_eventsource/) (WHATWG Server-Sent Events over
  HTTP/1.1 chunked/identity and HTTP/2 `ALPN h2` directly over
  [tls13_channel.omg](native_https/tls13_channel.omg) with `Last-Event-ID`
  resume, clamped `retry:` scheduling, `204` stop, single `text/event-stream`
  enforcement, and zero `ForeignCodeExecution`/`FilesystemContentRead`, verified
  as a 100% static ELF across 23 live `nginx` + chunked TLS 1.3 cases in
  [tests/native_eventsource](../tests/native_eventsource/)).
- **Pure-Omega static TLS 1.3 multi-protocol server (zero OpenSSL, zero `libsoup`, zero `libc`):**
  Use [native server](native_server/) (HTTPS/1.1 keep-alive/SSE, HTTP/2 + gRPC
  trailers via RFC 7301 ALPN `h2`/`http/1.1`, and RFC 6455 WebSocket `101`
  upgrade with mandatory client masking directly over [clients/tls13](../clients/tls13/)
  and `{system}` `NetworkServe`, verified as a 100% static ELF against `curl`,
  `openssl s_client`, Python `wsproto`, and pure-Omega `native_https`/`native_wss`
  clients in [tests/native_server](../tests/native_server/)).
- **Pure-Omega static HTTP/3 over QUIC v1 server (zero `libquiche`, zero OpenSSL, zero `libc`):**
  Use [native HTTP/3 server](native_http3_server/) (RFC 9000/9001 QUIC v1 +
  RFC 9114 HTTP/3 + RFC 9204 QPACK + gRPC trailing `HEADERS` directly over
  [clients/quic_native](../clients/quic_native/), [protocols/http3](../protocols/http3/),
  and `{system}` UDP datagrams with zero `ForeignCodeExecution` and zero
  `FilesystemContentRead`, verified as a 100% static ELF against live external
  `aioquic` and our 100% static pure-Omega [native HTTP/3](native_http3/) client
  across ECDSA P-256 IPv4/IPv6 and ECDSA P-384 in
  [tests/native_http3_server](../tests/native_http3_server/)).
- **Pure-Omega static encrypted DNS — DoT, DoH & DoQ (zero OpenSSL, zero `libsoup`, zero `libquiche`, zero `libc`):**
  Use [native DNS](native_dns/) (RFC 7858 DoT over
  [tls13_channel.omg](native_https/tls13_channel.omg), RFC 8484 DoH `POST` and
  `GET ?dns=<base64url>` over [native HTTPS](native_https/) HTTP/1.1 & HTTP/2,
  and RFC 9250 DoQ over [clients/quic_native](../clients/quic_native/) with zero
  `ForeignCodeExecution` and zero `FilesystemContentRead`, verified as a 100%
  static ELF against live `dnsmasq`, `nginx`, OpenSSL 3, and `aioquic` over
  2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains in
  [tests/native_dns](../tests/native_dns/)).
- **Pure-Omega static authoritative DNS server — UDP, TCP, DoT, DoH & DoQ (zero OpenSSL, zero `libsoup`, zero `libquiche`, zero `libc`):**
  Use [native DNS server](native_dns_server/) (shared `clients/dns/server.omg::Zone`
  over RFC 1035 UDP/TCP, RFC 7858 DoT TLS 1.3 `ALPN dot`, RFC 8484 DoH HTTP/1.1 &
  HTTP/2 `ALPN h2` `POST`/`GET`, and RFC 9250 DoQ QUIC v1 `ALPN doq` with `QID == 0`
  and `DOQ_PROTOCOL_ERROR (0x2)` enforcement; zero `ForeignCodeExecution` and zero
  `FilesystemContentRead`, verified as 100% static ELFs against both external
  `curl`/Python `ssl`/`aioquic` and our pure-Omega static [native DNS](native_dns/)
  client across IPv4/IPv6 and ECDSA P-256/P-384 in
  [tests/native_dns_server](../tests/native_dns_server/)).
- **Pure-Omega static proxy client — SOCKS5, HTTP CONNECT & nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT (zero OpenSSL, zero `libsoup`, zero `libc`):**
  Use [native proxy](native_proxy/) (RFC 1928/1929 SOCKS5 `NO_AUTH`/`USERPASS`
  over IPv4/Domain/IPv6, RFC 9110 §9.3.6 plaintext HTTP `CONNECT` anonymous &
  Basic auth, and true nested TLS 1.3-in-TLS 1.3 encrypted HTTPS `CONNECT` over
  a single TCP socket with independent proxy & origin trust anchors and HTTP/1.1
  + HTTP/2 `ALPN h2` directly over [native HTTPS](native_https/),
  [clients/socks5](../clients/socks5/), [clients/http/tunnel.omg](../clients/http/tunnel.omg),
  and [clients/tls13](../clients/tls13/) with zero `ForeignCodeExecution` and
  zero `FilesystemContentRead`, verified as a 100% static ELF across 18 live
  `nginx` + proxy peer cases in [tests/native_proxy](../tests/native_proxy/)).
- **First-party libsoup-free HTTPS (OpenSSL 3 TLS):** Use [unified HTTPS](unified/)
  (full-method streaming HTTP/1.1 + HTTP/2 directly over [tls_flow](tls_flow/)
  with zero `libsoup-3.0`/`libglib-2.0` linkage, verified in
  [tests/native_https](../tests/native_https/)).
- **Browser profiles and legacy HTTP:** Use [navigation](navigation/browser.omg)
  for same-origin policy, [http](http/fetch.omg) for the legacy `libsoup` path,
  or [http3_browser](http3_browser/) / [http3](http3/) for `libquiche` QUIC.

| Caller needs | Entry |
| --- | --- |
| Full-method streaming HTTPS with zero OpenSSL and zero `libsoup` | [Native HTTPS](native_https/) over [clients/tls13](../clients/tls13/) and [racing](racing/) |
| Pure-Omega proxy tunneling (SOCKS5, HTTP CONNECT, nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT) with zero OpenSSL and zero `libsoup` | [Native proxy](native_proxy/) over [clients/socks5](../clients/socks5/), [clients/http/tunnel.omg](../clients/http/tunnel.omg), [clients/tls13](../clients/tls13/), and [native HTTPS](native_https/) |
| Pure-Omega HTTP/3 with zero `libquiche` and zero OpenSSL | [Native HTTP/3](native_http3/) over [clients/quic_native](../clients/quic_native/) and [protocols/http3](../protocols/http3/) |
| Pure-Omega HTTP/3 over QUIC v1 server with zero `libquiche` and zero OpenSSL | [Native HTTP/3 server](native_http3_server/) over [clients/quic_native](../clients/quic_native/) and [protocols/http3](../protocols/http3/) |
| Pure-Omega MQTT 3.1.1 & 5.0 over TLS 1.3 with zero OpenSSL | [Native MQTT](native_mqtt/) over [tls13_channel](native_https/tls13_channel.omg) and [clients/mqtt](../clients/mqtt/) |
| Pure-Omega WebSocket over TLS 1.3 with zero `libsoup` and zero OpenSSL | [Native WSS](native_wss/) (HTTP/1.1) and [Native WSS2](native_wss2/) (RFC 8441 HTTP/2) over [tls13_channel](native_https/tls13_channel.omg) |
| Pure-Omega EventSource (HTTP/1.1 & HTTP/2 SSE) over TLS 1.3 with zero `libsoup` and zero OpenSSL | [Native EventSource](native_eventsource/) over [tls13_channel](native_https/tls13_channel.omg), [clients/eventsource](../clients/eventsource/), and [protocols/sse](../protocols/sse/) |
| Pure-Omega TLS 1.3 server (HTTPS/1.1 + HTTP/2 + gRPC + SSE + WSS) with zero OpenSSL | [Native server](native_server/) over [clients/tls13](../clients/tls13/), [clients/http](../clients/http/), [clients/http/http2](../clients/http/http2/), and [protocols/websocket](../protocols/websocket/) |
| Pure-Omega encrypted DNS client (DoT, DoH, DoQ) with zero OpenSSL/`libsoup`/`libquiche` | [Native DNS](native_dns/) over [tls13_channel](native_https/tls13_channel.omg), [native HTTPS](native_https/), and [clients/quic_native](../clients/quic_native/) |
| Pure-Omega authoritative DNS server (UDP, TCP, DoT, DoH, DoQ) with zero OpenSSL/`libsoup`/`libquiche` | [Native DNS server](native_dns_server/) over [clients/dns/server.omg](../clients/dns/server.omg), [native server](native_server/), and [clients/quic_native](../clients/quic_native/) |
| Full-method streaming HTTPS without `libsoup` (OpenSSL 3 TLS) | [Unified HTTPS](unified/) over [TLS flow](tls_flow/) and [racing](racing/) |
| Resolve through a trusted peer (OpenSSL/`libsoup`/`libquiche` fallbacks) | [DNS over TLS](dot/), [HTTPS](doh/) or [QUIC](doq/) |
| Verify names locally | [DNSSEC](dnssec/), [validated HTTPS](validated_https/) and [validated navigation](validated_navigation/) |
| Restrict the destination or TLS policy | [TLS guard](tls_guard/), [routed HTTPS](routed_https/) or [routed browser](routed_browser/) |
| Apply host-assisted web policy | [IDNA](idna/), [PSL](psl/), [HSTS](hsts/) and [CORS](cors/) |
| Publish or subscribe through a TLS broker (OpenSSL fallback) | [MQTT 3.1.1 & 5.0](mqtt/) |
| Deliver events or messages (legacy `libsoup`/OpenSSL paths) | [EventSource](eventsource/) or [secure WebSocket](wss/), [secure WebSocket over HTTP/2](wss2/), [browser upgrade](wss_browser/), [browser HTTP/2 upgrade](wss_browser/http2/) |

Check the chosen build for native bindings and the corresponding
[peer tests](../docs/verification.md) for trust, cancellation and limits.
