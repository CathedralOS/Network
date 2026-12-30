# Network release gates

The initial library is a foundation. A release claim requires working consumers and independent evidence. Each PR should identify the gate it advances, the tested platform, exact reproducer, unresolved limits and any extra authority it grants. Use only local fixtures or authorized captures. Track supported profiles separately from features still in development.

| Area | Initial evidence | Evidence required for release |
| --- | --- | --- |
| Capture ingestion | 1 MiB offline CLI, PCAP and PCAPNG readers | Streaming both formats, bounded memory with files above 4 GiB, section and time handling, local capture with explicit consent and drop counters |
| Investigation | 77 numeric fields, existence/equality predicates, JSON Lines | Composable typed filters, protocol trees and spans, conversations, statistics, follow stream, search, export, explanations for gaps and ambiguous interpretation |
| Independent analyzer | tcpdump on one two-frame DNS capture | Repeatable TShark comparisons across protocols, link types, capture sizes, truncation, reordering, malformed data and timestamps. Record deviations, RSS and throughput |
| IP service | Ethernet, ARP, ICMP, IPv4 and IPv6 wire primitives | IPv4 and IPv6 reassembly, bounded neighbor cache and discovery, routes, PMTU handling, address configuration, expiry and integration with a real provider |
| TCP | Stop-and-wait endpoint model and passive observation | Sliding windows, out-of-order reception, RTT and retransmission, congestion and loss recovery, flow control, independent peer interop under adverse schedules |
| Name resolution | DNS wire, single-answer client and observation | Multiple addresses, aliases, expiry, negative caching, safe truncation fallback, cancellation, scoped resolution and controlled peer tests |
| Browser fetch | HTTP/1.1 parser, socket fixture, WebSocket framing | Chromatic navigates a permitted origin, redirects and subresources through the service. Test URL and IDNA, cookies, cache partitioning, proxy, content coding, CORS, redirect policy, deadlines, cancellation, pooling and concurrent v4/v6 connections |
| Protected transports | TLS outer record metadata | Maintained providers, trust and hostname validation, ALPN, certificate failures, full WebSocket opening and messaging, HTTP/2 multiplexing and HPACK, QUIC and HTTP/3 against independent peers |
| Cathedral | Adapter using native Frame | Guest provider deployment, revocation and quotas, interoperability with a separate host and verifiable guest logs |

## Consumer boundaries

[Chromatic's plan](https://github.com/CathedralOS/Chromatic/blob/7874758debb22d057dfe9bce32eed8360fac44522456d86576eec99e9ab40e9f/docs/plan.md)
already defines URL records, canonical hosts, resolution and origin semantics.
Keep its offline parser and rendering entry point free of ambient network access.
A separate hosted navigation boundary should request transport for an authorized
origin, recheck redirects, and expose bounded events and body bytes to the engine.
Test actual rendering and authority refusal, including cancellation on navigation.

Cathedral owns device access, authenticated caller identity and grants. Keep
DNS lookup and endpoint selection distinct from sending on a fixed channel.
Packet observation has no inherent send rights. Cryptographic operations
belong in [Cryptography](https://github.com/CathedralOS/Cryptography) behind
documented provider boundaries. Select browser policy in the consumer.
