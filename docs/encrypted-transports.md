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
| [MQTT 3.1.1 and 5](../hosted/mqtt/) | OpenSSL 3 over a caller-approved numeric destination. DNS SAN and system or replacement trust. | Dedicated MQTT service only. Offers `mqtt` and accepts an absent ALPN. Independent topic grants and one clean session. |
| [DNS over TLS](../hosted/dot/) | [OpenSSL over a connected flow](../hosted/tls_flow/) with system or replacement trust. | One granted numeric endpoint and authenticated name. ALPN `dot` only, no cleartext fallback. |
| [DNS over QUIC](../hosted/doq/) | [quiche](../hosted/http3/quic.omg) with an explicit trust file. | One authorized resolver and a new bidirectional stream per question. ALPN `doq` only. |
| [Routed HTTPS](../hosted/routed_https/) | Explicit numeric DoH or DoT peer, dual-stack TCP dialer and OpenSSL 3 memory BIOs. Separate system or replacement trust for each service. | Single origin and endpoint grants. SNI, SAN and Host retain the original DNS identity. HTTP/1.1 only on the winning socket. |
| [HTTP/3](../hosted/http3/) | quiche 0.30.2 with BoringSSL, TLS 1.3 and an additional PEM bundle | Caller pins IPv4 or IPv6 endpoints and authorizes any alternative port separately. Only h3 is offered. Consumer refusal cancels a stream. No automatic retry on another transport. |
| [HTTP/2 WebSockets](../hosted/wss_browser/http2/) | OpenSSL 3 memory BIOs, TLS 1.3, system roots or replacement PEM, ALPN `h2` | Require peer permission for extended CONNECT. Same-origin cookies need a separate grant. Charge HTTP/2 DATA and encrypted bytes independently. |
| [HTTP/3 WebSockets](../hosted/http3/websocket/) | quiche with the HTTP/3 profile above | Explicit source and destination grants. The browser requires a profile created with extended roots. No TCP fallback. |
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

## What the Cathedral guest still needs

The [isolated gateway](../examples/resources/gateway/) authorizes a
single loopback HTTPS resource on Linux. The guest sends a fixed GET
over cleartext TCP and receives a body or a 502. Only Linux verifies
the upstream certificate. The guest cannot authenticate the gateway.
Use the [guest provider assessment](../examples/cathedral/tls.md) for
the measured link and runtime constraints.

The [lab bundle](../examples/cathedral/bundle.env) selects a monotonic
clock, bootstrap channels, shared pages and a single device provider.
At [Cathedral 65172782](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/libraries/user-runtime/kernel.omg)
the application has no dedicated entropy source or trusted UTC service.
The browser fixture's synthetic epoch cannot establish certificate validity.
The guest ELF uses the Cathedral gate ABI. Its Linux target label alone
cannot supply Linux syscalls, a dynamic loader or libssl.

| Deployment step | Evidence required |
| --- | --- |
| Add a maintained TLS provider | Package a freestanding implementation for the guest or an authenticated, explicitly trusted guest service. Verify the platform bindings, allocator limits and failure behavior independently. |
| Supply trust and time | Give the provider a read-only trust configuration, authenticated service name, secure randomness and a reliable certificate-validation clock. Keep handshake deadlines on the monotonic clock. |
| Bind identity to the channel | Authorize the destination before dialing. Associate the origin, service name, route and grant generation with the handshake. A DNS answer cannot replace the authenticated name. |
| Preserve the request boundary | The [current broker](../examples/cathedral/service/broker.omg) validates cleartext request bytes. Keep that check before encryption in a trusted provider. Treat ciphertext as opaque. Release no response bytes before verification. |
| Exercise failure and cleanup | Test wrong-name and wrong-issuer peers, expired certificates, missing entropy or time, stalled handshakes, changed grants and partial writes. Require denial without plaintext fallback and verify reclamation. |

The [hosted memory-BIO adapter](../hosted/tls_flow/) illustrates driving
the provider over an existing flow. The guest needs bounded bidirectional
writes for the handshake and shutdown before it can use that pattern.
The current [socket pump](../examples/cathedral/service/pump.omg) sends one
request and deliberately drops its first segment for the lab.

For [WebSocket](../clients/websocket/), even a cleartext client needs fresh
random opening nonces and masking keys. The current challenge provider
also targets [Linux OpenSSL](https://github.com/CathedralOS/Cryptography/tree/e6ad2034c5e8664fd2fe853d2a2391d1247908c0e4db604ff2260905786712c8/openssl).
The guest's [EventSource example](../examples/events/) exercises incremental
delivery and reconnection without requiring these host facilities. It
establishes no peer authentication.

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
