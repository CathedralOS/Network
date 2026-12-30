# Network release evidence and open work

The table tracks **specific workflows**. Each release claim needs a
consumer, an independent comparison, refusal behavior and a resource
limit. Use synthetic or authorized inputs. Report omitted packets,
conflicts and unsupported data even when other output is available.

## Capture analysis

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Ingest large files and pipes | [Both formats](../benchmarks/capture/) stream more than 4 GiB with a final selected record at packet 65,537. The mixed PCAP benchmark checks 327,680 TSV rows per run on 1,015,808 small packets with repeated tuples and periodic TShark resets. | Independent high-cardinality workloads, corrupt blocks and sustained output pressure |
| Collect traffic | [Opt-in loopback](../tools/capture/) filters a numeric port with packet and time limits. A [disconnected Linux guest](../tests/guest/) exercises a live echo, drop counters and independent payload decoding. [Rotation and replay](../tools/segments/) support bounded files and time-order merging across binary and decimal interface clocks. | Authorized device selection, long-running capture rings, multi-interface collection and overload accounting |
| Filter and inspect | [TShark comparison](../tests/differential/) covers 197 mapped names across 65 rows at [e149d9d](https://github.com/CathedralOS/Network/commit/e149d9d0e4d253fa9c3ede4704d66c3c4fafae68). Compare spans, checksums, typed sets and ranges, TSV projections and byte search. [Source-linked UDP extensions](../analysis/dissector/) expose NTP and STUN fields. [Filtered capture export](../tools/inspect/) preserves packet timing and interface scope. | Far wider protocol and field catalog, stable extension interface, richer typed expressions, retaining selected non-packet capture metadata |
| Trace a conversation | [Bidirectional evidence](../analysis/conversations/) retains sequence gaps and disputed bytes. Complete SYN-to-FIN streams export through 1 MiB per direction. [Stream analysis](../analysis/streams/) compares HTTP, WebSocket and TLS framing, four TLS hellos, DNS over TCP and 16 HTTP/2 frames including 26 HPACK fields with TShark. [Sequence timing and HTTP/1 object export](../tools/inspect/) have independent comparisons. | Longer and midstream flows, HTTP/2 and compressed object export, additional application dispatch, explicit resource accounting across reassembly and follow, time-series search |
| Summarize | [Statistics](../analysis/statistics/) report clocks, interface counts, size buckets, errors and protocol paths. Compare TShark protocol hierarchies and filtered three-second intervals. [Conversations](../analysis/conversations/) include endpoint counters with explicit overflow above 4096 flows. | More endpoint and service statistics, latency distributions and error explanations across layers |

The CLI implements its own expression language. A field match on this
corpus does not imply compatibility with Wireshark display filters, plugin
APIs or its dissector library. For a reproducible comparison see
[verification](verification.md). Include the raw input provenance, version
and normalization rule with any new baseline.

## Userspace and browser

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Resolve a name | [DNS client](../clients/dns/) handles aliases, multiple addresses, negative caching and explicit TCP fallback against [dnsmasq](../examples/resolver/). [DNS over HTTPS](../hosted/doh/) verifies Unbound with authenticated HTTP/2 POST. [DNS over TLS](../hosted/dot/) requires the approved numeric endpoint, DNS SAN and dot ALPN. [DNSSEC](../hosted/dnssec/) validates positive and negative address answers through libunbound. [Routed HTTPS](../hosted/routed_https/) intersects answers with endpoint grants, races IPv4 and IPv6 and uses the winning socket for TLS. | Manage trust anchor rollover. |
| Navigate | [Chromatic](https://github.com/CathedralOS/Chromatic/pull/116) renders pinned HTTPS documents and up to eight linked stylesheets with caller pins and optional integrity metadata. A Python HTTP/2 peer responds in reverse order and the PNG matches inline CSS. [The HTTP/3 consumer](https://github.com/CathedralOS/Chromatic/pull/123) uses pinned documents and parallel stylesheets over either loopback family. [Session](../hosted/navigation/) handles redirects, private cookies, four cached representations and 304 revalidation. [Resource groups](../tests/resources/) fetch up to eight same-origin URLs with per-request limits. [Ordered pages](../tests/pool/) share a transport pool for one caller-controlled sequence. [Endpoint pinning](../tests/pinned_pool/) preserves origin identity over a granted IPv4 or IPv6 peer, optionally checked with [DNSSEC](../hosted/validated_navigation/). | Wider cache, active revocation, backpressure and cancellation at the consumer |
| Enforce policy | Strict [URLs](../protocols/url/), [IDNA](../hosted/idna/), [public suffixes](../hosted/psl/), [HSTS](../hosted/hsts/) and [credentialed CORS](../hosted/cors/) with explicit OPTIONS permission. | Connect all policies at every browser entry point. Extend [offline URL and IDNA comparisons](../tests/url_interop/) to Fetch and review stricter refusals. Keep credentials partitioned through redirects and revocation. |
| Protected HTTP | [HTTP/1.1 and HTTP/2](../hosted/http/) verify local peers, negotiate protocols, tunnel GETs through a granted proxy, send incremental POST and PUT bodies under backpressure, multiplex GETs and stream gzip, Brotli and deflate bytes after decoding to a cancellable consumer. [HTTP/3](../hosted/http3/) exchanges data with ngtcp2 across both initial flow-control windows, with eight streams on IPv4 and three on IPv6. Ordered headers, independent stream cancellation and an [explicit alternative port](../clients/alt_svc/) have live peer tests. | Asynchronous application scheduling, proxy policy across navigations, connection coalescing policy, HTTP/3 uploads and cross-transport session policy |
| WebSocket | [Opening and messaging](../clients/websocket/) tested against websocketd with fragmentation, control frames and close. [Secure client](../hosted/wss/) tested with same-origin TLS, cancellation and deadline. | Browser integration, backpressure, compression negotiation and wider independent suites |
| Peer connectivity | [STUN Binding](../clients/stun/) checks IPv4 and IPv6 mapped ports against coturn. [Authenticated transactions](../clients/stun_auth/) use provider MACs. [ICE Lite](../clients/ice_lite/) handles nomination with aioice. [TURN](../clients/turn/) checks allocation, permissions, refresh, relay and deletion against coturn. | Full ICE, consent freshness, relay security and IPv6 TURN |

## IP service and operating system

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Admit an address | [DHCPv4 and IPv6 proposals](../stack/configuration/) include conflict probes, route installation and expiry. An [isolated live TAP](../tests/tcp_linux/) acquires addresses from dnsmasq via DHCPv4 and IPv6 RA before HTTP. [DHCP renewal and rebinding](../tests/tcp_linux/leases.md) and [SLAAC lifetimes](../stack/configuration/) include scoped withdrawal. Two-router failover is a deterministic test. | Live multi-router tests, privacy addressing and authenticated configuration |
| Deliver a datagram | [IPv4 and IPv6 reassembly](../stack/reassembly/), [neighbors](../stack/neighbor/), [routing](../stack/routing/) and [PMTU](../stack/pmtu/) feed bounded service profiles. [Cathedral](../integrations/cathedral/) exercises actual Frame values. An isolated [historical guest](../tests/cathedral_guest/) completes UDP through VirtIO with captured evidence. A [second boot test](../tests/cathedral_http/) retrieves a response after deliberately dropping the first TCP data segment. [Newer userspace](../tests/cathedral_guest/userspace.md) boots on the older kernel with compatibility edits. | OS broker deployment, quotas, revocation during queued work, interface churn and deployment on current Cathedral |
| Deliver a byte stream | [Windowed TCP](../endpoints/tcp_window/) exercises loss, zero windows, sequence wrap and dual-stack SACK against smoltcp transcripts. [Linux](../tests/tcp_linux/) serves HTTP on both IP families through a deliberate drop and zero-window recovery. A [listener](../tests/tcp_linux/listener.md) enforces quotas. [Three concurrent streams](../tests/tcp_linux/bulk.md) delivered 16 MiB each on each IP family with repeated loss and a stalled reader. | More congestion and recovery scenarios, larger windows and long duration tests |

Cathedral owns authenticated identity, device access and grants. Keep
endpoint selection distinct from sending on a fixed channel. Packet
observation confers no sending rights. Shared cryptographic operations
belong in [Cryptography](https://github.com/CathedralOS/Cryptography)
behind documented provider boundaries. The browser owns user and page
policy. Its default renderer must remain usable without network access.
