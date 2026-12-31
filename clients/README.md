# Client and pure endpoint decisions

Pure (`reaches none`) client and server state machines with explicit clocks,
bounded buffers, and zero host I/O.

- **Naming and addressing:** [DNS client and authoritative server](dns/),
  [DHCPv4](dhcp/), [DHCPv6](dhcpv6/), [SNTP](ntp/), and [dual-stack racing](racing/).
- **HTTP and web policy:** [HTTP/1.1 streaming client and server](http/),
  [HTTP/2 client and gRPC server](http/http2/), [cookies](cookies/),
  [private cache](cache/), [CORS](cors/), [HSTS](hsts/), and [Alt-Svc](alt_svc/).
  For browser integration start at [hosted navigation](../hosted/navigation/).
- **Pure TLS 1.3 and proxies:** [TLS 1.3 client and server](tls13/) (zero
  OpenSSL; X25519 + ChaCha20-Poly1305 + SHA-256/HKDF + X.509 SAN checks) and
  [SOCKS5 proxy client](socks5/).
- **Long-lived sessions and P2P:** [MQTT](mqtt/), [EventSource](eventsource/),
  [WebSocket opening](websocket/), [WebSocket over HTTP/2](websocket/http2/),
  [STUN](stun/), [authenticated STUN](stun_auth/), [TURN](turn/),
  [Full ICE + DTLS-SRTP](ice/) (RFC 8445/5764), and [ICE Lite](ice_lite/)
  (lightweight nomination/consent subset).

Check each build for provider dependencies such as [STUN authentication](stun_auth/).
Note that pure WebSocket and HTTP/3 servers live alongside their wire codecs in
[protocols/websocket/server.omg](../protocols/websocket/server.omg) and
[protocols/http3/server.omg](../protocols/http3/server.omg).
