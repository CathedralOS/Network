# hosted/native_server

100% pure-Omega hosted TLS 1.3 multi-protocol server over `{system}` `NetworkService` (`network_native_server`):

- **Zero C libraries:** ZERO `ForeignCodeExecution`, ZERO OpenSSL (`libssl`/`libcrypto`), ZERO `libsoup-3.0`, ZERO `libc`, ZERO outbound dial / DNS / filesystem / ambient clock or entropy reads (`ldd` reports `not a dynamic executable`).
- **Protocols served over one pure-Omega TLS 1.3 listener:**
  - **TLS 1.3 (RFC 8446 + RFC 7301 ALPN):** ECDSA P-256 (`0x0403`), ECDSA P-384 (`0x0503`), and Ed25519 (`0x0807`) leaf certificates; X25519, `secp256r1`, and `secp384r1` ECDHE; all three AEAD suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`); RFC 7301 ALPN negotiation (`h2`, `http/1.1`).
  - **HTTPS/1.1 (`clients/http/server.omg`):** persistent keep-alive, `GET`/`POST`/`HEAD`, request-smuggling refusal (`400 Bad Request`), and Server-Sent Events (SSE).
  - **HTTPS/2 + gRPC (`clients/http/http2/server.omg`):** RFC 9113 connection preface, `SETTINGS`/`PING` ACK, multiplexed streams, dynamic HPACK request decoding, flow-control enforcement, `HEADERS`/`DATA`/trailing `HEADERS` (`grpc-status`), and `GOAWAY`/`RST_STREAM` refusal.
  - **WebSocket over TLS 1.3 (`protocols/websocket/server.omg` + `clients/websocket/challenge.omg`):** RFC 6455 `101 Switching Protocols` upgrade, mandatory client masking enforcement (refuses unmasked client frames with `CLOSE 1002`), `TEXT`/`BINARY` echo/dispatch, `PING` -> `PONG`, and `CLOSE` handshake.
- **Explicit capability boundary:** requires only `TimeHost`, `Network`, `NetworkServe`, `NetworkSend`, and `NetworkReceive`. Every `ConnectedFlow` and `ListenerSocket` is deterministically closed before returning.

## Entry points

- [tls13_server.omg](tls13_server.omg): TLS 1.3 server channel (`accept_handshake`, `read_app`, `write_app`, `write_close`).
- [server.omg](server.omg): multi-protocol listener loop (`serve`, `serve_on_listener`) dispatching to pure `reaches none` `HttpHandler<State>` and `WsHandler<State>` callbacks.
- Verified end-to-end in [tests/native_server/](../../tests/native_server/) against `curl --tlsv1.3 --http1.1`, `curl --tlsv1.3 --http2`, `openssl s_client -tls1_3`, Python `wsproto` + `ssl`, and pure-Omega `hosted/native_https` + `hosted/native_wss` clients.
