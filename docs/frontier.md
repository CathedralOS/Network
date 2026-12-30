# Network release evidence and open work

The table tracks **specific workflows**. Each release claim needs a
consumer, an independent comparison, refusal behavior and a resource
limit. Use synthetic or authorized inputs. Report omitted packets,
conflicts and unsupported data even when other output is available.

## Capture analysis

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Ingest large files and pipes | [Both formats](../benchmarks/capture/) stream more than 4 GiB with a final selected record at packet 65,537. The comparison checks reader RSS, position and timestamp. | Mixed traffic at high packet rates, small packets, corrupt blocks, rotated files and sustained output pressure |
| Collect traffic | [Opt-in loopback](../tools/capture/) filters a numeric port with packet and time limits. A [disconnected Linux guest](../tests/guest/) exercises a live echo, drop counters and independent payload decoding. | Authorized device selection, multi-interface clocks, capture rings and overload accounting |
| Filter and inspect | [TShark comparison](../tests/differential/) checks 84 field names across 48 rows. Compare link and protocol spans, checksum status, two compound predicates, TSV projections and byte search. | Far wider protocol and field catalog, stable extension interface, richer typed expressions, export of filtered capture files |
| Trace a conversation | [Bidirectional evidence](../analysis/conversations/) retains sequence gaps and disputed bytes. Complete SYN-to-FIN streams export through 1 MiB per direction. [Stream analysis](../analysis/streams/) compares eight application units against TShark. | Longer and midstream flows, additional application dispatch, explicit resource accounting across reassembly and follow, time-series search |
| Summarize | [Statistics](../analysis/statistics/) report clocks, interface counts, size buckets, errors and protocol paths. Eight inputs compared to TShark protocol hierarchies. | More endpoint and service statistics, latency distributions and error explanations across layers |

The CLI implements its own expression language. A field match on this
corpus does not imply compatibility with Wireshark display filters, plugin
APIs or its dissector library. For a reproducible comparison see
[verification](verification.md). Include the raw input provenance, version
and normalization rule with any new baseline.

## Userspace and browser

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Resolve a name | [DNS client](../clients/dns/) handles aliases, multiple addresses, negative caching and explicit TCP fallback against [dnsmasq](../examples/resolver/). [DNS over HTTPS](../hosted/doh/) verifies Unbound with authenticated HTTP/2 POST. | Connect the [dual-stack dialer](../hosted/racing/) to resolver and browser sessions. Add DNS over TLS and DNSSEC validation via maintained providers. |
| Navigate | [Chromatic](https://github.com/CathedralOS/Chromatic/pull/99) renders pinned HTTPS documents and linked CSS. [Session](../hosted/navigation/) handles redirects, private cookies, four cached representations and 304 revalidation. [Resource groups](../tests/resources/) fetch up to eight same-origin URLs with per-request limits. [Ordered pages](../tests/pool/) share one transport pool across navigations. | Wider cache, active revocation, backpressure and cancellation at the consumer |
| Enforce policy | Strict [URLs](../protocols/url/), [IDNA](../hosted/idna/), [public suffixes](../hosted/psl/), [HSTS](../hosted/hsts/) and [credentialed CORS](../hosted/cors/) with explicit OPTIONS permission. | Connect all policies at every browser entry point. Exercise Fetch and URL interoperability against web-platform tests. Keep credentials partitioned through redirects and revocation. |
| Protected HTTP | [HTTP/1.1 and HTTP/2](../hosted/http/) verify local peers, negotiate protocols, tunnel GETs through a granted proxy, send bounded POST and PUT bodies, multiplex GETs and stream decoded bytes to a cancellable consumer. [HTTP/3](../hosted/http3/) exchanges data with ngtcp2 across both initial flow-control windows. | Incremental upload sources, asynchronous application scheduling, proxy policy across navigations, connection coalescing policy, IPv6 QUIC, multiple HTTP/3 streams and audited alternate services |
| WebSocket | [Opening and messaging](../clients/websocket/) tested against websocketd with fragmentation, control frames and close. [Secure client](../hosted/wss/) tested with same-origin TLS, cancellation and deadline. | Browser integration, backpressure, compression negotiation and wider independent suites |
| Peer connectivity | [STUN Binding](../clients/stun/) checks IPv4 and IPv6 mapped ports against coturn. | Authenticated transactions, ICE connectivity checks and authorized relay allocations |

## IP service and operating system

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Admit an address | [DHCPv4 and IPv6 proposals](../stack/configuration/) include conflict probes, route installation and expiry. | Live lease renewal, multiple routers, privacy addressing and failover |
| Deliver a datagram | [IPv4 and IPv6 reassembly](../stack/reassembly/), [neighbors](../stack/neighbor/), [routing](../stack/routing/) and [PMTU](../stack/pmtu/) feed bounded service profiles. [Cathedral](../integrations/cathedral/) exercises actual Frame values. | OS broker deployment, quotas, revocation during queued work, interface churn and real guest traffic |
| Deliver a byte stream | [Windowed TCP](../endpoints/tcp_window/) exercises loss, zero windows, sequence wrap and dual-stack SACK against smoltcp transcripts. | Live independent TCP peers, more congestion and recovery scenarios, larger windows, multi-connection listening and long duration tests |

Cathedral owns authenticated identity, device access and grants. Keep
endpoint selection distinct from sending on a fixed channel. Packet
observation confers no sending rights. Shared cryptographic operations
belong in [Cryptography](https://github.com/CathedralOS/Cryptography)
behind documented provider boundaries. The browser owns user and page
policy. Its default renderer must remain usable without network access.
