# hosted/native_http3 (`network_native_http3`)

100% pure-Omega hosted **HTTP/3** client over **QUIC v1 / v2 + TLS 1.3**
(`RFC 9114` + `RFC 9204` + `RFC 9000` + `RFC 9001` + `RFC 9369`).

- **Zero C libraries:** no `libquiche`, no OpenSSL (`libssl`/`libcrypto`), no
  `libsoup`, no `libc`. Compiles to a statically linked ELF (`ldd` reports
  `not a dynamic executable`).
- **Zero `ForeignCodeExecution` and zero `FilesystemContentRead`:** only
  explicit `{system}` UDP network and monotonic clock grants.
- **Zero ambient secrets or clock:** callers pass explicit `TrustAnchor`
  (Ed25519, ECDSA P-256, ECDSA P-384, or RSA 2048..4096-bit CA pin), explicit
  `Entropy` (refused if all-zero), and explicit `utc_unix_seconds` (> 0) for
  RFC 5280 certificate validity.
- **Compile-time socket-leak prevention:** `open` and `open_0rtt` return a
  linear `DatagramHandle` that must be consumed by `close`.
- **Bounded caller-owned state:** `SessionState` holds the QUIC session and
  wire scratch buffers so stack frames stay tiny (`ulimit -s 3072`).

## Route from caller to helpers

1. **`window(options)`** — computes explicit deadline and QUIC v1/v2 + Key Update
   options from monotonic time.
2. **`open(state, url, peer, allowed, allowed_port, policy, win)`** — enforces
   `https://` origin, exact host/port grant, CA trust anchor, non-zero entropy,
   and UTC time; drives pure-Omega QUIC + TLS 1.3 handshake (`clients/quic_native`)
   with Retry and Version Negotiation; sends HTTP/3 control stream (Stream 2).
3. **`send(state, handle, method, url, extra_headers, body, response_body, win)`**
   — encodes RFC 9114 + static QPACK request prefixes (`protocols/http3/client.omg::encode_request_prefix`),
   streams arbitrary uploads (up to 64 KiB) across 900B 1-RTT QUIC `STREAM`
   frames with non-blocking ACK draining while honoring peer-negotiated RFC 9000
   transport parameters (`0x04`/`0x06`/`0x07`), streams arbitrary responses
   (up to 64 KiB) directly through `stack/quic`'s sliding-window 2 KiB ring into
   `response_body` via `protocols/http3/client.omg::StreamDecoder` while emitting
   live RFC 9000 `MAX_DATA` + `MAX_STREAM_DATA` window updates, skips 1xx/grease
   frames, enforces `HEAD`/204/205/304 and `Content-Length`, and retires each
   completed stream slot via `clients/quic_native::retire_stream` so one
   connection runs sequential streams `0, 4, 8, 12, 16, 20, ...`.
4. **`open_0rtt(...)`** — resumes with a server-issued `ResumptionTicket`
   (enforcing SNI match and RFC 8470 idempotent `GET`/`HEAD`/`OPTIONS` with
   empty body), emitting HTTP/3 control + Stream 0 in genuine QUIC 0-RTT packets
   before `ServerHello`.
5. **`poll_ticket` / `has_ticket` / `take_ticket` / `close` / `request`** —
   session ticket retrieval, graceful `CONNECTION_CLOSE` + socket close, and
   single-shot convenience wrapper.
6. **`pool_policy.omg` (`reaches none`) + `pool.omg` (`PoolHandles` / `PoolState`)**
   — formally verified 4-slot multi-origin HTTP/3 connection pool with caller-owned
   zero-heap storage, strict `(host, port, quic_version, trust_anchor, UTC window)`
   isolation, monotonic idle TTL expiration (`sweep_expired`), strict LRU eviction,
   compile-time linear `PoolHandles` socket-leak prevention (`close_all`), and a
   formally verified 4-entry single-use SNI+port+version+trust-bound RFC 8470
   0-RTT ticket cache (`capture_ticket` + automatic 0-RTT resumption restricted
   to idempotent `GET`/`HEAD` with empty bodies).

## Verification

- Static verification: `omega --check --verify hosted/native_http3/build.omg`
- Live independent peer verification: `make -f tests/native_http3/Makefile check`
  (100% static zero-BSS ELF verified against 5 local `aioquic` HTTP/3 origins
  over 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains including 24 KiB
  streaming downloads, 16 KiB streaming uploads/echoes, multi-origin pooling
  with LRU eviction, and SNI/port/trust-bound single-use 0-RTT ticket
  resumption under `ulimit -s 3072`).
