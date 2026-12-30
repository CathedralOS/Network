# Encrypted transport boundary

## Decision

Keep TLS record visibility independent of endpoint authentication. An offline
observer can report a captured record header and its available extent. Never
label an encrypted application-data record as HTTP or infer its inner type.
Treat truncated ciphertext, an unseen handshake and unknown application
protocol as ordinary incomplete evidence. No decryption keys are required.

Hosted clients select a provider through a separate adapter. In the reviewed Omega revision, NetworkService transports bytes.
It provides no TLS peer verification. Cathedral's
[session implementation](https://github.com/CathedralOS/Cathedral/blob/3f243d88215bb68fca5fb5c016dc560007a6b044/source/platform/services/network/tls/session.omg)
and [manifest](https://github.com/CathedralOS/Cathedral/blob/3f243d88215bb68fca5fb5c016dc560007a6b044/source/platform/services/network/tls/build.omg)
bind OpenSSL 3 DLLs on Windows x86-64 and exercise a paired client/server
through memory BIOs. That is a useful boundary precedent. It does not
establish a portable TLS implementation on Linux or a live trust store.
## Hosted choices

| Caller | Provider and trust | Boundaries |
| --- | --- | --- |
| [HTTP exchange and batch](../hosted/http/) | libsoup 3, GIO TLS and zlib, libbrotlidec, host resolver, system roots or a replacement PEM database | Origin grant, ALPN, HTTP/1.1 and HTTP/2, decoded bodies. Batch uses a shared session and timer. Single exchange exposes normalized fields. |
| [DNSSEC](../hosted/dnssec/) | libunbound with a caller-supplied DNS trust anchor and separate TLS CA file | Single numeric DoT forwarder with authenticated name. Only locally secured answers are usable. |
| [DNS over TLS](../hosted/dot/) | [OpenSSL over a connected flow](../hosted/tls_flow/) with system or replacement trust. | One granted numeric endpoint and authenticated name. ALPN `dot` only, no cleartext fallback. |
| [Routed HTTPS](../hosted/routed_https/) | Explicit numeric DoH or DoT peer, dual-stack TCP dialer and OpenSSL 3 memory BIOs. Separate system or replacement trust for each service. | Single origin and endpoint grants. SNI, SAN and Host retain the original DNS identity. HTTP/1.1 only on the winning socket. |
| [HTTP/3](../hosted/http3/) | quiche 0.30.2 with BoringSSL, TLS 1.3 and an additional PEM bundle | Caller pins IPv4 or IPv6 endpoints and authorizes any alternative port separately. Only h3 is offered. Consumer refusal cancels a stream. No automatic retry on another transport. |
| [WebSocket opening](../clients/websocket/) | [Cryptography](https://github.com/CathedralOS/Cryptography/tree/29a81b9b08873f3cffd2b248bd214ca0c8f909b9159553acaca92db656656f07/openssl) computes the opening challenge through EVP | The challenge checks protocol participation. It does not authenticate a server. The raw echo fixture has no TLS. |

The PEM arguments have **different semantics**. Supplying a private root
to the HTTP/3 provider does not exclude system roots. Do not select HTTP/3
when the policy requires a replacement trust database. No provider
exposes a permission to ignore validation errors. Chromium-style trust
policy, CT and browser revocation behavior have not been established.

Do not promote the browser's same-origin or CORS authorization to a grant
for a new peer. The hosted adapters cannot sandbox native dependencies,
loader paths, resolver behavior or filesystem access. Protect the host,
configuration, trust files, keys, certificates, capture inputs and output.

## Requirements for wider deployment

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

Keep QUIC-specific keying, packet protection, transport parameters, loss
recovery and stream control inside the maintained implementation. The
application owns peer selection, monotonic deadlines and network authority.
Test certificate, proxy and protocol-negotiation behavior independently for
each transport before enabling automatic selection.
