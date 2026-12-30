# Hosted networking

Choose the narrowest entry that fits the application. Start with a
[browser profile](navigation/browser.omg) for same-origin policy or
[HTTP requests](http/fetch.omg) for explicit transport control. For
HTTP/3 select [browser policy](http3_browser/) or [QUIC requests](http3/).

| Caller needs | Entry |
| --- | --- |
| Resolve through a trusted peer | [DNS over TLS](dot/), [HTTPS](doh/) or [QUIC](doq/) |
| Verify names locally | [DNSSEC](dnssec/) and [validated navigation](validated_navigation/) |
| Restrict the destination | [Routed HTTPS](routed_https/) or [routed browser](routed_browser/) |
| Publish or subscribe through a TLS broker | [MQTT 3.1.1](mqtt/) |
| Deliver events or messages | [EventSource](eventsource/) or [secure WebSocket](wss/), [secure WebSocket over HTTP/2](wss2/), [browser upgrade](wss_browser/) |

Check the chosen build for native bindings and the corresponding
[peer tests](../docs/verification.md) for trust, cancellation and limits.
