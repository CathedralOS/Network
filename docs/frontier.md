# Network release evidence and open work

Start with the [reproduction commands](verification.md) for a pinned
revision or [follow an event](architecture.md) to its implementation.
The table tracks **specific workflows**. Each release claim needs a
consumer, an independent comparison, refusal behavior and a resource
limit. Use synthetic or authorized inputs. Report omitted packets,
conflicts and unsupported data even when other output is available.

## Capture analysis

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Ingest large files and pipes | [Both formats](../tests/benchmarks/capture/) stream more than 4 GiB with a final selected record at packet 65,537. The mixed PCAP benchmark checks 327,680 TSV rows per run on 1,015,808 small packets with repeated tuples and periodic TShark resets. | Independent high-cardinality workloads, corrupt blocks and sustained output pressure |
| Collect traffic | [Capture](../tools/capture/) selects one loopback port or a numeric endpoint on one or two named links. [Isolated tests](../tools/capture/isolated.mk) check IPv4 and IPv6 against TShark. PCAPNG includes interface names and final statistics, including the empty capture case. [Isolated guest](../tests/guest/) checks live echo and drop reporting. | More than two interfaces, clock alignment and long-running overload tests |
| Retain and compare | [Segments](../tools/segments/) rotates and evicts files, replays 128 segments and merges recordings across clock resolutions. [Comparison](../tests/benchmarks/capture/) reads two inputs larger than 4 GiB without keeping the captures resident. | Recovery across process restarts, alignment when packets disappear and disk-pressure policy |
| Filter packet evidence | [Numeric comparisons](../tests/differential/fields.tsv) map 197 packet fields. Check repeated occurrences, aggregates, offsets and lengths with [TShark](../tests/differential/query.mk). [PCAPNG metadata](../tests/differential/metadata.mk) includes interface counters. | Wider protocol coverage, typed comparisons between fields, preserving additional non-packet blocks in subsets |
| Extend dissection | [UDP extensions](../analysis/dissector/) link NTP and STUN at build time. [QUIC evidence](../analysis/quic/) reports visible long-header fields. | Additional protocols, documented extension compatibility, independent malformed inputs |
| Trace a conversation | [TCP follow](../analysis/conversations/) records gaps and disputed bytes. Complete directions export up to 1 MiB each. [HTTP/1 and HTTP/2 object indexing](../analysis/streams/) preserves payload parts and refuses incomplete streams. Compare interleaved streams with [TShark](../tests/differential/http2-objects.mk). | Longer or midstream flows, compressed export, more memory-pressure tests |
| Search application events | [Stream queries](../tests/differential/events.mk) cover TLS, HTTP, HTTP/2, DNS, MQTT and WebSocket. [MQTT](../analysis/streams/) covers all 14 control types. [TLS benchmark](../tests/benchmarks/capture/) checks record boundaries and packet provenance. | Cross-stream time windows, more application protocols and joins between request and response evidence |
| Summarize | [Statistics](../analysis/statistics/) report clocks, interface counts, size buckets, errors and protocol paths. Compare TShark protocol hierarchies and filtered three-second intervals. [Field counts](../analysis/statistics/frequency.omg) distinguish occurrences, rows and packets. [Conversations](../analysis/conversations/) include endpoint counters with explicit overflow above 4096 flows. | More endpoint and service statistics, latency distributions and error explanations across layers |

The CLI implements its own expression language. A field match on this
corpus does not imply compatibility with Wireshark display filters, plugin
APIs or its dissector library. For a reproducible comparison see
[verification](verification.md). Include the raw input provenance, version
and normalization rule with any new baseline.

## Userspace and browser

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Resolve a name | [DNS client](../clients/dns/) exercises caching and explicit TCP fallback against dnsmasq. [DoH](../hosted/doh/) and [DoT](../hosted/dot/) authenticate a specified resolver. [DNSSEC](../hosted/dnssec/) uses libunbound. [Validated navigation](../hosted/validated_navigation/) selects among allowed addresses before opening a browser pool. | Consumer-controlled cancellation during resolution, trust anchor rollover and broader browser integration |
| Navigate | [Chromatic’s live origin](https://github.com/CathedralOS/Chromatic/pull/136) checks pinned addresses, AbortSignal and revocation. [Linked CSS](https://github.com/CathedralOS/Chromatic/pull/139) uses same-origin fetches. [QUIC navigation](https://github.com/CathedralOS/Chromatic/pull/155) checks content coding and cookie and HSTS state on failure. | Redirect policy across origins, wider cache, sharing a profile between workers |
| Schedule work | [Session](../hosted/navigation/) retains four cached representations and revalidates on 304. [Scheduled resources](../tests/scheduled/) independently cancel HTTP/2 requests during a shared session. | Fair scheduling across origins, cancellation throughout body delivery and persistent transport reuse across groups |
| Enforce policy | Strict [URLs](../protocols/url/), [IDNA](../hosted/idna/), [public suffixes](../hosted/psl/), [HSTS](../hosted/hsts/) and [CORS](../hosted/cors/) with explicit OPTIONS permission. The active page pins preflight and GET to one address and omits credentials. | Connect all policies at every browser entry point. Extend [offline URL and IDNA comparisons](../tests/url_interop/) to Fetch and review stricter refusals. Keep credentials partitioned through redirects and revocation. |
| Protected HTTP | [HTTP/1.1 and HTTP/2](../hosted/http/) verify local peers, tunnel GETs through a granted proxy and stream uploads and decoded responses. [Retry checks](../tests/http_retry/) count actual requests after 421. [Browser streaming](../tests/browser_stream/) checks POST and PUT against nginx. | Proxy policy across navigations, coalescing policy and more independent servers |
| QUIC | [HTTP/3](../hosted/http3/) uses quiche against ngtcp2 and nginx. Tests cover both loopback families, flow control, uploads on concurrent streams and individual cancellation. [Alt-Svc](../clients/alt_svc/) retains the authenticated origin. | Connection migration, cross-transport retry safety, shared long-lived browser pools |
| WebSocket | [Browser upgrades](../hosted/wss_browser/) bind the peer, origin and URL, checking cookie changes at 101. [Chromatic messaging](https://github.com/CathedralOS/Chromatic/pull/146) uses a separate credential-free worker with bounded queues. | Shared browser profile in the consumer, compression negotiation and wider conformance suites |
| Receive events | [EventSource](../hosted/eventsource/) checks authenticated reconnect, cookie rotation, approved path changes, resume ID isolation and revocation against [nginx](../tests/eventsource/). | Chromatic integration, longer subscriptions and consumer-driven backpressure |
| Publish and subscribe | [MQTT 3.1.1](../clients/mqtt/) exchanges QoS 0, 1 and 2 messages against Mosquitto with independent topic grants and short reads. | Long-lived reconnects, secure transport integration, retained state and MQTT 5 |
| Peer connectivity | [STUN Binding](../clients/stun/) checks IPv4 and IPv6 mapped ports against coturn. [Authenticated transactions](../clients/stun_auth/) use provider MACs. [ICE Lite](../clients/ice_lite/) handles nomination with aioice. [TURN](../clients/turn/) checks allocation, permissions, refresh, relay and deletion against coturn. | Full ICE, consent freshness, relay security and IPv6 TURN |

## IP service and operating system

| Workflow | Tested evidence | Open work |
| --- | --- | --- |
| Admit an address | [DHCPv4 and IPv6 proposals](../stack/configuration/) include conflict probes, route installation and expiry. An [isolated live TAP](../tests/tcp_linux/) acquires addresses from dnsmasq via DHCPv4 and IPv6 RA before HTTP. [DHCP renewal and rebinding](../tests/tcp_linux/leases.md) and [SLAAC lifetimes](../stack/configuration/) include scoped withdrawal. Two-router failover is a deterministic test. | Live multi-router tests, privacy addressing and authenticated configuration |
| Deliver a datagram | [Reassembly](../stack/reassembly/), [neighbors](../stack/neighbor/), [routing](../stack/routing/) and [PMTU](../stack/pmtu/) feed the [shared transport](../stack/transport/). [Shared sockets](../tests/tcp_linux/sockets.md) exercise several owners with Linux peers. | Interface churn, longer queue and revocation tests, larger deployments |
| Run inside Cathedral | The [two-task guest](../examples/cathedral/) uses Cathedral 65172782 without rewriting platform sources. DNS and HTTP pass through authenticated broker conversations. Tests reject a stale page, an unauthorized address and changed payload bytes. The [optional Chromatic entry](../examples/chromatic/) follows a same-origin redirect, scopes a cookie to the stylesheet and checks nginx’s 304 validator before applying a CSS color. [Events](../examples/events/) resume against nginx. The [concurrent guest](../examples/concurrent/) delivers the fast reply while a slow socket is pending. [DNS loss](../examples/cathedral/README.md#drop-dns-replies) has a separate retry budget. | Guest TLS, application integration beyond the fixture, stock packaging with one compiler revision. Five host utilities still need an older compiler and the lab adjusts a build recipe. |
| Deliver a byte stream | [Windowed TCP](../stack/endpoints/tcp_window/) exercises loss, zero windows, sequence wrap and dual-stack SACK against smoltcp transcripts. [Linux](../tests/tcp_linux/) serves HTTP on both IP families through a deliberate drop and zero-window recovery. A [listener](../tests/tcp_linux/listener.md) enforces quotas. [Three concurrent streams](../tests/tcp_linux/bulk.md) delivered 16 MiB each on each IP family with repeated loss and a stalled reader. | More congestion and recovery scenarios, larger windows and long duration tests |

Cathedral owns authenticated identity, device access and grants. Keep
endpoint selection distinct from sending on a fixed channel. Packet
observation confers no sending rights. Shared cryptographic operations
belong in [Cryptography](https://github.com/CathedralOS/Cryptography)
behind documented provider boundaries. The browser owns user and page
policy. Its default renderer must remain usable without network access.
