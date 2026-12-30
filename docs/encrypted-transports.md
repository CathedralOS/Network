# Encrypted transport boundary

## Decision

Keep TLS record visibility independent of endpoint authentication. An offline
observer can report a captured record header and its available extent. Never
label an encrypted application-data record as HTTP or infer its inner type.
Treat truncated ciphertext, an unseen handshake and unknown application
protocol as ordinary incomplete evidence. No decryption keys are required.

For hosted clients, prefer an existing maintained provider through a separate
adapter. In the reviewed Omega revision, NetworkService transports bytes.
It provides no TLS peer verification. Cathedral's
[session implementation](https://github.com/CathedralOS/Cathedral/blob/a7e77ec6d5c292aa235f546633242f8a88cc4f41/source/platform/services/network/tls/session.omg)
and [manifest](https://github.com/CathedralOS/Cathedral/blob/a7e77ec6d5c292aa235f546633242f8a88cc4f41/source/platform/services/network/tls/build.omg)
bind OpenSSL 3 DLLs on Windows x86-64 and exercise a paired client/server
through memory BIOs. That is a useful boundary precedent. It does not
establish a portable TLS implementation on Linux or a live trust store.
No TLS endpoint, QUIC transport or HTTP/3 support is claimed here.

## Provider contract for a future adapter

- The host owns trust anchors, expected service name, ALPN choices, clock,
  randomness, key storage and grant lifetime. Require name and chain
  validation against the intended service. SNI alone cannot establish identity.
- Expose incremental results for input needed, output available, established,
  peer shutdown, transport EOF, cancellation and terminal failure. Bound
  handshake bytes, buffered records and deadlines. Preserve unsent output
  across partial writes. Stop on revocation and release provider resources.
- Release application bytes only after the required authentication and ALPN
  policy succeeds. Keep early data disabled by default. A failed handshake
  must never trigger plaintext fallback. Keep traffic secrets and raw
  application bytes out of logs, fixtures and observation events.
- Use local controlled peers and independent clients to validate success,
  untrusted issuer, wrong name, expiration, incomplete transport shutdown,
  mismatched protocol, cancellation and backpressure on each supported host.

QUIC needs a provider that explicitly supports its TLS integration, transport
parameters, packet number spaces, loss recovery and stream flow control.
A TLS-over-TCP adapter cannot supply those semantics. Keep HTTP/3 behind
a tested QUIC stream API. Decide packaging and host targets when a specific
application requires them.
