# Hosted networking

Choose the narrowest entry that fits the application.

- **First-party libsoup-free HTTPS:** Start with [unified HTTPS](unified/)
  (full-method streaming HTTP/1.1 + HTTP/2 directly over [tls_flow](tls_flow/)
  with zero `libsoup-3.0`/`libglib-2.0` linkage, verified in
  [tests/native_https](../tests/native_https/)).
- **Browser profiles and legacy HTTP:** Use [navigation](navigation/browser.omg)
  for same-origin policy, [http](http/fetch.omg) for the legacy `libsoup` path,
  or [http3_browser](http3_browser/) / [http3](http3/) for QUIC.

| Caller needs | Entry |
| --- | --- |
| Full-method streaming HTTPS without `libsoup` | [Unified HTTPS](unified/) over [TLS flow](tls_flow/) and [racing](racing/) |
| Resolve through a trusted peer | [DNS over TLS](dot/), [HTTPS](doh/) or [QUIC](doq/) |
| Verify names locally | [DNSSEC](dnssec/), [validated HTTPS](validated_https/) and [validated navigation](validated_navigation/) |
| Restrict the destination or TLS policy | [TLS guard](tls_guard/), [routed HTTPS](routed_https/) or [routed browser](routed_browser/) |
| Apply host-assisted web policy | [IDNA](idna/), [PSL](psl/), [HSTS](hsts/) and [CORS](cors/) |
| Publish or subscribe through a TLS broker | [MQTT 3.1.1](mqtt/) |
| Deliver events or messages | [EventSource](eventsource/) or [secure WebSocket](wss/), [secure WebSocket over HTTP/2](wss2/), [browser upgrade](wss_browser/), [browser HTTP/2 upgrade](wss_browser/http2/) |

Check the chosen build for native bindings and the corresponding
[peer tests](../docs/verification.md) for trust, cancellation and limits.
